//! NVMe namespaces with controller-wide serialization and explicit write authorization.
use crate::arch::irq;
use crate::drivers::{Driver, ProbeError};
use crate::mm::dma::{DmaLimit, DmaOwner, DmaRun};
use crate::pci::{DeviceInfo, DeviceResources};
use crate::sync::SleepMutex;
use crate::virtio::{Doorbell, MissedRule, Wake};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering, fence};
use lumen_bcache::{BlockDevice, BlockError, BlockInfo};
use lumen_nvme::{self as wire, Command, Identify, Ring};
use lumen_pci::PciAddr;

pub const DRIVER: Driver = Driver { name: "nvme", matches, probe };
const MAX: usize = 4;
/// Command timeout in nanoseconds (30 s, a floor).
const TIMEOUT: u64 = 30_000_000_000;
static CLAIMED: [AtomicBool; MAX] = [const { AtomicBool::new(false) }; MAX];
// Published controllers have a permanent Arc reference: shutdown never takes a lock.
static CONTROLLERS: [AtomicPtr<Controller>; MAX] = [const { AtomicPtr::new(core::ptr::null_mut()) }; MAX];
static BELLS: [Doorbell; MAX] = [const { Doorbell::new() }; MAX];
fn on_irq<const I: usize>() {
    BELLS[I].ring();
}
const HANDLERS: [fn(); MAX] = [on_irq::<0>, on_irq::<1>, on_irq::<2>, on_irq::<3>];

#[derive(Clone, Copy)]
struct Registers(usize);
impl Registers {
    fn read(self, off: usize) -> u32 {
        // SAFETY: probe validates the mapped BAR through the last doorbell; all offsets are aligned.
        unsafe { core::ptr::read_volatile((self.0 + off) as *const u32) }
    }
    fn write(self, off: usize, value: u32) {
        // SAFETY: same mapped BAR and aligned register bounds as read; device owns these registers.
        unsafe { core::ptr::write_volatile((self.0 + off) as *mut u32, value) }
    }
    fn write64(self, off: usize, value: u64) {
        self.write(off, value as u32);
        self.write(off + 4, (value >> 32) as u32);
    }
    fn ready(self, want: bool, timeout: u64, addr: PciAddr, failure: &str) -> Result<(), &'static str> {
        let deadline = crate::time::now_ns().saturating_add(timeout);
        let why = loop {
            let status = self.read(0x1c);
            if want && status & 2 != 0 {
                break "controller fatal status";
            }
            if (status & 1 != 0) == want {
                return Ok(());
            }
            if crate::time::now_ns() >= deadline {
                break if want { "ready bit stuck at 0" } else { "ready bit stuck at 1" };
            }
            core::hint::spin_loop();
        };
        log::error!(target: "nvme", "{addr}: {why}; {failure}");
        Err(why)
    }
    fn disable(self, timeout: u64, addr: PciAddr, failure: &str) -> Result<(), &'static str> {
        if self.read(0x14) & 1 != 0 {
            // CFS before RDY=1 makes clearing EN unsafe. Return early so
            // retirement leaks the runs instead of risking reuse during DMA.
            if self.read(0x1c) & 1 == 0 {
                self.ready(true, timeout, addr, failure)?;
            }
            self.write(0x14, self.read(0x14) & !1);
        }
        // Once EN is clear, wait for RDY=0 even on CFS.
        self.ready(false, timeout, addr, failure)
    }
}

struct Access {
    gate: wire::Gate,
    writable: bool,
}

struct Runtime {
    res: Option<DeviceResources>,
    addr: PciAddr,
    #[cfg(feature = "ktest")]
    timeout_next: bool,
    #[cfg(feature = "ktest")]
    wait_bell: Option<&'static Doorbell>,
    probe_failure: Option<String>,
    regs: Registers,
    timeout: u64,
    stride: u8,
    slot: usize,
    // Admin SQ/CQ, I/O SQ/CQ, bounce, PRP list, Identify.
    runs: [Option<DmaRun>; 7],
    rings: [Ring; 2],
    cid: u16,
    submissions: u64,
}
impl Runtime {
    fn run(&self, i: usize) -> &DmaRun {
        self.runs[i].as_ref().expect("live controller owns its runs")
    }
    fn retire(&mut self, why: String, failure: &str) {
        let stopped = self.regs.disable(self.timeout, self.addr, failure).is_ok();
        let mut leaked = 0;
        for run in self.runs.iter_mut().filter_map(Option::take) {
            if stopped {
                // No device_done: DMA independently stops bus mastering before reuse.
                drop(run);
            } else {
                run.leak_for_failed_device("NVMe disable not confirmed");
                leaked += 1;
            }
        }
        if !stopped {
            log::error!(target: "nvme", "{}: disable not confirmed; {leaked} runs leaked", self.addr);
        }
        drop(self.res.take());
        // During probe PCI has no binding to update. Return the reason
        // through the probe result instead, including failures in GPT scans.
        if !crate::pci::failed_after_bind(self.addr, DRIVER.name, why.clone()) {
            self.probe_failure = Some(why);
        }
    }

    fn fail(&mut self, access: &Access, why: core::fmt::Arguments<'_>) -> BlockError {
        if access.gate.fail() {
            log::error!(target: "nvme", "{}: {why}; controller failed", self.addr);
            self.retire(format!("{why}"), "controller failed");
        }
        BlockError::Io
    }

    fn execute(&mut self, access: &Access, command: Command, p1: u64, p2: u64) -> Result<(), BlockError> {
        let gate = &access.gate;
        if gate.failed() {
            return Err(BlockError::Io);
        }
        if !access.writable && matches!(command, Command::Write { .. } | Command::Flush { .. }) {
            return Err(BlockError::ReadOnly);
        }
        let q = usize::from(!command.admin());
        let cid = self.cid;
        self.cid = wire::next_cid(cid);
        let words = command.encode(cid, p1, p2);
        let op = command.name();
        let sq = self.run(q * 2).as_mut_ptr().cast::<[u32; 16]>();
        #[cfg(feature = "ktest")]
        let inject = core::mem::take(&mut self.timeout_next);
        #[cfg(not(feature = "ktest"))]
        let inject = false;
        {
            let _off = irq::push_off();
            let tail = usize::from(self.rings[q].tail);
            if !gate.submit(
                || {
                    // SAFETY: exclusive during bring-up or under the request lock. The tail is
                    // within the 64-entry SQ page and the previous command has completed.
                    unsafe { core::ptr::write_volatile(sq.add(tail), words) };
                    fence(Ordering::SeqCst);
                },
                || {
                    self.rings[q].submitted();
                    if !inject {
                        self.regs.write(wire::doorbell(q as u16, false, self.stride), u32::from(self.rings[q].tail));
                        self.submissions += 1;
                    }
                },
            ) {
                return Err(BlockError::Io);
            }
        }
        let deadline = crate::time::now_ns().saturating_add(if inject { 1_000_000 } else { TIMEOUT });
        let bell = &BELLS[self.slot];
        #[cfg(feature = "ktest")]
        let bell = self.wait_bell.unwrap_or(bell);
        #[cfg(feature = "ktest")]
        let mut defer_first_poll = self.wait_bell.is_some();
        let mut rule = MissedRule::default();
        loop {
            let seen = bell.rings();
            if gate.failed() {
                return Err(BlockError::Io);
            }
            let cq = self.run(q * 2 + 1).as_mut_ptr().cast::<u32>();
            // SAFETY: head is within the 64-entry CQ; volatile status is the device's completion publication.
            let word = unsafe { core::ptr::read_volatile(cq.add(usize::from(self.rings[q].head) * 4 + 3)) };
            // Let the silent wait happen even if QEMU completed before the first poll.
            #[cfg(feature = "ktest")]
            let word =
                if core::mem::take(&mut defer_first_poll) { u32::from(!self.rings[q].phase) << 16 } else { word };
            match self.rings[q].completion(u32::from_le(word), cid) {
                Ok(Some((sct, sc))) => {
                    fence(Ordering::Acquire);
                    if rule.answered(seen) {
                        bell.note_missed_for("nvme", Some(self.addr));
                    }
                    {
                        let _off = irq::push_off();
                        if !gate.submit(
                            || {},
                            || {
                                self.rings[q].completed();
                                self.regs
                                    .write(wire::doorbell(q as u16, true, self.stride), u32::from(self.rings[q].head));
                            },
                        ) {
                            return Err(BlockError::Io);
                        }
                    }
                    if sct != 0 || sc != 0 {
                        if command.admin() {
                            self.probe_failure = Some(format!("command {op} failed: status {sct:#x}/{sc:#04x}"));
                        }
                        log::warn!(target: "nvme", "{}: command {op} failed: status {sct:#x}/{sc:#04x}", self.addr);
                        return Err(BlockError::Io);
                    }
                    return Ok(());
                }
                Err(_) => return Err(self.fail(access, format_args!("command {op}: unexpected completion id"))),
                Ok(None) => {}
            }
            if self.regs.read(0x1c) & 2 != 0 {
                return Err(self.fail(access, format_args!("command {op}: controller fatal status")));
            }
            let now = crate::time::now_ns();
            if now >= deadline {
                return Err(self.fail(access, format_args!("command {op} timed out")));
            }
            match bell.wait_after(seen, deadline.min(now.saturating_add(100_000_000))) {
                Wake::CannotBlock => core::hint::spin_loop(),
                wake => rule.blocked(seen, wake),
            }
        }
    }
    fn admin(&mut self, access: &Access, command: Command, page: u64) -> Result<(), ProbeError> {
        self.execute(access, command, page, 0).map_err(|_| {
            unusable(self.probe_failure.take().unwrap_or_else(|| format!("command {} failed", command.name())))
        })
    }
    fn identify(&mut self, access: &Access, kind: Identify) -> Result<[u8; 4096], ProbeError> {
        self.admin(access, Command::Identify(kind), self.run(6).phys())?;
        let mut bytes = [0; 4096];
        // SAFETY: completed Identify returned ownership of this private page during bring-up.
        unsafe {
            core::ptr::copy_nonoverlapping(self.run(6).as_mut_ptr(), bytes.as_mut_ptr(), bytes.len());
        }
        Ok(bytes)
    }
    fn prps(&mut self, bytes: usize) -> (u64, u64) {
        let p = wire::prps(self.run(4).phys(), 0, bytes, self.run(5).phys()).expect("bounded transfer");
        // SAFETY: request lock owns PRP page, no command in flight, at most 32 entries.
        unsafe {
            core::ptr::copy_nonoverlapping(p.list.as_ptr(), self.run(5).as_mut_ptr().cast(), p.entries);
        }
        (p.first, p.second)
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        if self.runs.iter().any(Option::is_some) {
            self.retire(String::from("controller bring-up failed"), "not used");
        }
    }
}
struct Controller {
    regs: Registers,
    addr: PciAddr,
    access: Access,
    notified: AtomicBool,
    serial: String,
    limit: usize,
    rtd3e: u32,
    state: SleepMutex<Runtime>,
}
struct Namespace {
    controller: Arc<Controller>,
    nsid: u32,
    info: BlockInfo,
}

fn matches(d: &DeviceInfo) -> bool {
    (d.class, d.subclass, d.prog_if) == (1, 8, 2)
}
fn unusable(why: impl core::fmt::Display) -> ProbeError {
    ProbeError::Unusable(format!("{why}"))
}
fn probe(res: DeviceResources) -> Result<(), ProbeError> {
    let Some(slot) =
        CLAIMED.iter().position(|s| s.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok())
    else {
        log::warn!(target: "nvme", "{}: more than 4 NVMe controllers; this one is not used", res.info().addr);
        return Err(ProbeError::NotMine);
    };
    let result = bring_up(res, slot);
    if result.is_err() && CONTROLLERS[slot].load(Ordering::Acquire).is_null() {
        CLAIMED[slot].store(false, Ordering::Release);
    }
    result
}
fn bring_up(mut res: DeviceResources, slot: usize) -> Result<(), ProbeError> {
    let addr = res.info().addr;
    let bar = res.bar(0).ok_or_else(|| unusable("no register BAR"))?;
    let base = bar.virt_of(bar.phys().as_u64(), 0x1000).ok_or_else(|| unusable("short register BAR"))?;
    let regs = Registers(base.as_u64() as usize);
    if regs.read(0x1c) & 2 != 0 {
        log::error!(target: "nvme", "{addr}: controller fatal status; not used");
        return Err(unusable("controller fatal status"));
    }
    let vs = regs.read(8);
    if !wire::supported_version(vs) {
        return Err(unusable("NVMe version before 1.0"));
    }
    let cap = wire::Cap::parse(u64::from(regs.read(0)) | (u64::from(regs.read(4)) << 32));
    let timeout = cap.timeout_ns;
    regs.disable(timeout, addr, "not used").map_err(unusable)?;
    if regs.read(0x1c) & 2 != 0 {
        log::error!(target: "nvme", "{addr}: controller fatal status; not used");
        return Err(unusable("controller fatal status"));
    }
    if !cap.supported {
        return Err(unusable("NVM, 4 KiB pages and 64 queue entries required"));
    }
    let stride = cap.stride;
    if bar.size() < (wire::doorbell(1, true, stride) + 4) as u64 {
        return Err(unusable("short doorbell BAR"));
    }
    let mut runs: [Option<DmaRun>; 7] = core::array::from_fn(|_| None);
    // While EN is clear even the programmed admin pages are invisible to DMA.
    let setup = (|| {
        for (i, run) in runs.iter_mut().enumerate() {
            *run = Some(
                DmaRun::alloc(if i == 4 { 32 } else { 1 }, DmaLimit::Any, DmaOwner::Device(addr))
                    .map_err(|e| unusable(format!("DMA: {e:?}")))?,
            );
        }
        regs.write(0x24, 63 | (63 << 16));
        regs.write64(0x28, runs[0].as_ref().unwrap().phys());
        regs.write64(0x30, runs[1].as_ref().unwrap().phys());
        res.interrupt(HANDLERS[slot]).map_err(unusable)
    })();
    let irq = setup.inspect_err(|_| {
        for run in runs.iter_mut().flatten() {
            run.device_done();
        }
    })?;
    let mut rt = Runtime {
        res: Some(res),
        addr,
        #[cfg(feature = "ktest")]
        timeout_next: false,
        #[cfg(feature = "ktest")]
        wait_bell: None,
        probe_failure: None,
        regs,
        timeout,
        stride,
        slot,
        runs,
        rings: [Ring::default(); 2],
        cid: 0,
        submissions: 0,
    };
    regs.write(0x14, wire::ENABLE);
    regs.ready(true, timeout, addr, "not used").map_err(unusable)?;
    irq.unmask().map_err(unusable)?;
    let mut access = Access { gate: wire::Gate::default(), writable: false };
    let bytes = rt.identify(&access, Identify::Controller)?;
    let info = wire::controller(&bytes).ok_or_else(|| unusable("bad controller Identify"))?;
    let serial = String::from_utf8_lossy(info.serial).into_owned();
    access.writable = wire::writable(crate::cmdline::value("lumen.writable"), info.serial);
    let mut ids = Vec::new();
    if wire::active_list_supported(vs) {
        let active = rt.identify(&access, Identify::ActiveList)?;
        let (nsids, len, ignored) = wire::active_namespaces(&active).ok_or_else(|| unusable("bad active list"))?;
        ids.extend_from_slice(&nsids[..len]);
        if ignored > 0 {
            log::warn!(target: "nvme", "{addr}: {ignored} namespaces past the first 4 ignored");
        }
    } else {
        ids.extend(wire::fallback_namespaces(info.namespaces));
        if info.namespaces > 4 {
            log::warn!(target: "nvme", "{addr}: {} namespaces past the first 4 ignored", info.namespaces - 4);
        }
    }
    let mut namespaces = Vec::new();
    for nsid in ids {
        let bytes = rt.identify(&access, Identify::Namespace(nsid))?;
        let Some(ns) = wire::namespace(&bytes) else {
            log::warn!(target: "nvme", "{addr} n{nsid}: invalid LBA format; skipped");
            continue;
        };
        if ns.sectors == 0 {
            continue;
        }
        if !ns.supported() {
            log::warn!(target: "nvme", "{addr} n{nsid}: LBA format {}+{} not supported; skipped", ns.bytes, ns.metadata);
            continue;
        }
        namespaces.push((nsid, ns));
    }
    rt.admin(&access, Command::NumberOfQueues, 0)?;
    rt.admin(&access, Command::CreateCq { vector: irq.table_entry() }, rt.run(3).phys())?;
    rt.admin(&access, Command::CreateSq, rt.run(2).phys())?;
    // Identify is complete and no command retains its address.
    if let Some(mut identify) = rt.runs[6].take() {
        identify.device_done();
    }
    let limit = wire::transfer_limit(info.mdts);
    log::info!(
        target: "nvme", "{addr}: {} serial {serial}, {} namespace(s), MDTS {} KiB",
        String::from_utf8_lossy(info.model), namespaces.len(), limit / 1024
    );
    let controller = Arc::new(Controller {
        regs,
        addr,
        access,
        notified: AtomicBool::new(false),
        serial,
        limit,
        rtd3e: info.rtd3e,
        state: SleepMutex::new(rt),
    });
    // Keep a permanent reference before registering: partial registration must retain shutdown access too.
    CONTROLLERS[slot].store(Arc::into_raw(controller.clone()).cast_mut(), Ordering::Release);
    for (nsid, ns) in namespaces {
        if controller.access.gate.failed() {
            break;
        }
        log::info!(target: "nvme", "{addr} n{nsid}: {} sectors of {}, {}", ns.sectors, ns.bytes, if controller.access.writable { "writable" } else { "read-only" });
        let dev = Arc::new(Namespace {
            controller: controller.clone(),
            nsid,
            info: BlockInfo {
                sector_size: ns.bytes,
                sector_count: ns.sectors,
                read_only: !controller.access.writable,
                flush_supported: info.volatile_cache,
            },
        });
        if let Err(e) =
            super::register(super::BlkKind::Nvme, super::BlkAddr { pci: addr, namespace: nsid, partition: 0 }, dev)
        {
            if controller.access.gate.fail() {
                log::error!(target: "nvme", "{addr} n{nsid}: {e}; controller failed");
                controller.state.lock().retire(format!("{e}"), "controller failed");
            }
            return Err(unusable(e));
        }
    }
    // A GPT scan may have retired the device. Published entries stay registered
    // with stable ids and report Io, but PCI must not bind a failed controller.
    if controller.access.gate.failed() {
        let why = controller.state.lock().probe_failure.take();
        return Err(unusable(why.as_deref().unwrap_or("controller failed during registration")));
    }
    Ok(())
}
impl Namespace {
    fn validate(&self, lba: u64, len: usize) -> Result<(), BlockError> {
        if self.controller.access.gate.failed() {
            return Err(BlockError::Io);
        }
        let size = self.info.sector_size as usize;
        if len == 0 || !len.is_multiple_of(size) {
            return Err(BlockError::Unaligned);
        }
        if lba.checked_add((len / size) as u64).is_none_or(|end| end > self.info.sector_count) {
            return Err(BlockError::OutOfRange);
        }
        Ok(())
    }
}
impl super::RegisteredBlock for Namespace {
    fn is_failed(&self) -> bool {
        self.controller.access.gate.failed()
    }
    fn serial(&self) -> Option<String> {
        Some(self.controller.serial.clone())
    }
}
impl BlockDevice for Namespace {
    fn info(&self) -> BlockInfo {
        self.info
    }
    fn read_sectors(&self, mut lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.validate(lba, buf.len())?;
        let c = &self.controller;
        let mut rt = c.state.lock();
        if c.access.gate.failed() {
            return Err(BlockError::Io);
        }
        for chunk in buf.chunks_mut(c.limit) {
            let blocks = (chunk.len() / self.info.sector_size as usize) as u16;
            let (p1, p2) = rt.prps(chunk.len());
            rt.execute(&c.access, Command::Read { nsid: self.nsid, lba, blocks }, p1, p2)?;
            // SAFETY: command completed, request lock owns bounce, chunk is disjoint caller memory.
            unsafe {
                core::ptr::copy_nonoverlapping(rt.run(4).as_mut_ptr(), chunk.as_mut_ptr(), chunk.len());
            }
            lba += u64::from(blocks);
        }
        Ok(())
    }
    fn write_sectors(&self, mut lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.controller.access.gate.failed() {
            return Err(BlockError::Io);
        }
        if self.info.read_only {
            return Err(BlockError::ReadOnly);
        }
        self.validate(lba, buf.len())?;
        let c = &self.controller;
        let mut rt = c.state.lock();
        if c.access.gate.failed() {
            return Err(BlockError::Io);
        }
        for chunk in buf.chunks(c.limit) {
            let blocks = (chunk.len() / self.info.sector_size as usize) as u16;
            // SAFETY: request lock owns bounce, previous command completed, chunk fits the run.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), rt.run(4).as_mut_ptr(), chunk.len());
            }
            let (p1, p2) = rt.prps(chunk.len());
            rt.execute(&c.access, Command::Write { nsid: self.nsid, lba, blocks }, p1, p2)?;
            lba += u64::from(blocks);
        }
        Ok(())
    }
    fn flush(&self) -> Result<(), BlockError> {
        let c = &self.controller;
        if c.access.gate.failed() {
            return Err(BlockError::Io);
        }
        if self.info.read_only || !self.info.flush_supported {
            return Ok(());
        }
        c.state.lock().execute(&c.access, Command::Flush { nsid: self.nsid }, 0, 0)
    }
}
/// With interrupts off, notify every healthy controller using registers only.
pub fn shutdown_notice() {
    for slot in &CONTROLLERS {
        let ptr = slot.load(Ordering::Acquire);
        if ptr.is_null() {
            continue;
        }
        // SAFETY: a Release-published permanent Arc keeps every controller alive forever.
        let c = unsafe { &*ptr };
        notify(c);
    }
}
fn notify(c: &Controller) {
    let drain = crate::time::now_ns().saturating_add(1_000_000_000);
    let Some(drained) = c.access.gate.shut(|| crate::time::now_ns() >= drain) else {
        return;
    };
    if !drained {
        log::warn!(target: "nvme", "{}: submission still active at shutdown; notifying anyway", c.addr);
    }
    c.notified.store(true, Ordering::Release);
    c.regs.write(0x14, (c.regs.read(0x14) & !(3 << 14)) | (1 << 14));
    let deadline = crate::time::now_ns().saturating_add(wire::shutdown_ns(c.rtd3e));
    while c.regs.read(0x1c) & (3 << 2) != 2 << 2 && crate::time::now_ns() < deadline {
        core::hint::spin_loop();
    }
    if c.regs.read(0x1c) & (3 << 2) == 2 << 2 {
        log::info!(target: "nvme", "{}: shut down", c.addr);
    } else {
        log::warn!(target: "nvme", "{}: shutdown not confirmed", c.addr);
    }
}
pub fn power_off_returned() {
    for (i, slot) in CONTROLLERS.iter().enumerate() {
        let ptr = slot.load(Ordering::Acquire);
        if ptr.is_null() {
            continue;
        }
        // SAFETY: same permanent publication as shutdown_notice.
        let c = unsafe { &*ptr };
        if c.notified.load(Ordering::Acquire) {
            BELLS[i].ring();
            log::error!(target: "nvme", "{}: power-off returned after shutdown; controller failed", c.addr);
        }
    }
}

#[cfg(feature = "ktest")]
fn find(role: wire::KtestDisk) -> Option<Namespace> {
    for slot in &CONTROLLERS {
        let ptr = slot.load(Ordering::Acquire);
        if ptr.is_null() {
            continue;
        }
        // SAFETY: published permanent Arc; cloned only after acquiring publication.
        let c = unsafe { &*ptr };
        let Some(id) = c.state.lock().res.as_ref().map(DeviceResources::info) else { continue };
        if !role.matches(id.vendor, id.device, &c.serial) {
            continue;
        }
        let entry = super::devices().into_iter().find(|e| e.kind == super::BlkKind::Nvme && e.addr.pci == c.addr)?;
        // SAFETY: ptr is an Arc::into_raw reference that remains live permanently.
        unsafe {
            Arc::increment_strong_count(ptr);
        }
        // SAFETY: the extra strong count above belongs to this new Arc.
        let controller = unsafe { Arc::from_raw(ptr) };
        return Some(Namespace { controller, nsid: entry.addr.namespace, info: entry.dev.info() });
    }
    None
}
#[cfg(feature = "ktest")]
fn test_pair() -> Result<(Namespace, Namespace), &'static str> {
    // Find BOTH before returning anything usable by a writing test; never fall back to another disk.
    let rw = find(wire::KtestDisk::Writable).ok_or("missing QEMU 1b36:0010 serial lumen-ktest")?;
    let ro = find(wire::KtestDisk::ReadOnly).ok_or("missing QEMU 1b36:0010 serial lumen-ktest-ro")?;
    Ok((rw, ro))
}
crate::ktest!(
    fn identify() {
        use crate::{kassert, kassert_eq};
        let (rw, ro) = test_pair()?;
        kassert_eq!(rw.info.sector_size, 512);
        kassert!(rw.info.sector_count >= 2048);
        kassert!(!rw.info.read_only);
        kassert!(ro.info.read_only);
        kassert!(ro.info.flush_supported && rw.info.flush_supported);
        kassert_eq!(rw.controller.limit, 16384);
        let first = crate::cmdline::value_in("lumen.writable= lumen.writable=lumen-ktest", "lumen.writable");
        kassert!(!wire::writable(first, b"lumen-ktest"));
        kassert!(BELLS[rw.controller.state.lock().slot].rings() > 0);
        let partition = super::PartitionDevice { parent: Arc::new(rw), start: 8, len: 8 };
        kassert_eq!(super::RegisteredBlock::serial(&partition).as_deref(), Some("lumen-ktest"));
        Ok(())
    }
);
#[cfg(feature = "ktest")]
fn round_trip(bytes: usize) -> Result<(), &'static str> {
    use crate::{kassert, kassert_eq};
    let (rw, _) = test_pair()?;
    let mut original = alloc::vec![0;bytes];
    rw.read_sectors(256, &mut original).map_err(|_| "original read")?;
    let pattern: Vec<u8> = (0..bytes).map(|i| ((i * 31) ^ (i >> 8) ^ (i >> 14) ^ 0x5a) as u8).collect();
    let before = rw.controller.state.lock().submissions;
    rw.write_sectors(256, &pattern).map_err(|_| "write")?;
    let written = rw.controller.state.lock().submissions - before;
    rw.flush().map_err(|_| "flush")?;
    let flushed = rw.controller.state.lock().submissions - before - written;
    let mut got = alloc::vec![0;bytes];
    let before = rw.controller.state.lock().submissions;
    rw.read_sectors(256, &mut got).map_err(|_| "read back")?;
    let read = rw.controller.state.lock().submissions - before;
    // Restore before assertions so even a bad split doesn't leave the scratch image changed.
    rw.write_sectors(256, &original).map_err(|_| "restore")?;
    rw.flush().map_err(|_| "restore flush")?;
    kassert_eq!(written, bytes.div_ceil(16384) as u64);
    kassert_eq!(read, written);
    kassert_eq!(flushed, 1);
    kassert_eq!(&got, &pattern);
    for boundary in (16384..bytes).step_by(16384) {
        kassert_eq!(&got[boundary - 1..boundary + 1], &pattern[boundary - 1..boundary + 1]);
    }
    kassert!(!rw.controller.access.gate.failed());
    kassert_eq!(rw.read_sectors(u64::MAX, &mut [0; 512]), Err(BlockError::OutOfRange));
    kassert_eq!(rw.write_sectors(rw.info.sector_count, &[0; 512]), Err(BlockError::OutOfRange));
    kassert_eq!(rw.read_sectors(0, &mut [0; 511]), Err(BlockError::Unaligned));
    Ok(())
}
crate::ktest!(
    fn read_write_read() {
        round_trip(512)
    }
);
crate::ktest!(
    fn mdts_split_64k() {
        round_trip(65536)
    }
);
crate::ktest!(
    fn read_only_refuses_without_submission() {
        use crate::kassert_eq;
        let (_, ro) = test_pair()?;
        let before = {
            let rt = ro.controller.state.lock();
            (rt.rings[1].tail, rt.submissions)
        };
        kassert_eq!(ro.write_sectors(256, &[0xaa; 512]), Err(BlockError::ReadOnly));
        kassert_eq!(ro.write_sectors(u64::MAX, &[]), Err(BlockError::ReadOnly));
        ro.flush().map_err(|_| "read-only flush")?;
        let after = {
            let mut rt = ro.controller.state.lock();
            // Exercise the controller guard independently of the namespace check.
            // Use an out-of-range LBA even on this guarded scratch device.
            let write = Command::Write { nsid: ro.nsid, lba: ro.info.sector_count, blocks: 1 };
            let (p1, p2) = rt.prps(512);
            kassert_eq!(rt.execute(&ro.controller.access, write, p1, p2), Err(BlockError::ReadOnly));
            kassert_eq!(
                rt.execute(&ro.controller.access, Command::Flush { nsid: ro.nsid }, 0, 0),
                Err(BlockError::ReadOnly)
            );
            (rt.rings[1].tail, rt.submissions)
        };
        kassert_eq!(after, before);
        Ok(())
    }
);

crate::ktest!(
    fn read_only_large_transfers() {
        use crate::{kassert, kassert_eq};
        let (_, ro) = test_pair()?;
        for size in [128 * 1024, 8192] {
            let mut buf = alloc::vec![0xa5;size];
            let before = {
                let rt = ro.controller.state.lock();
                // SAFETY: the request lock excludes in-flight DMA and size fits the bounce run.
                // Poison every page so a short DMA cannot pass by copying stale zeros.
                unsafe {
                    core::ptr::write_bytes(rt.run(4).as_mut_ptr(), 0xa5, size);
                    core::ptr::write_bytes(rt.run(5).as_mut_ptr(), 0xa5, wire::PAGE);
                }
                rt.submissions
            };
            ro.read_sectors(256, &mut buf).map_err(|_| "large read")?;
            kassert_eq!(ro.controller.state.lock().submissions - before, 1);
            kassert!(buf.iter().all(|&byte| byte == 0));
        }
        Ok(())
    }
);
crate::ktest!(
    fn lost_interrupt() {
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicU64;
        static CLOCK: AtomicU64 = AtomicU64::new(0);
        static SILENT: Doorbell = Doorbell::ktest_with_clock(|deadline| CLOCK.store(deadline, Ordering::Relaxed));
        let (_, ro) = test_pair()?;
        let before = {
            let mut rt = ro.controller.state.lock();
            rt.wait_bell = Some(&SILENT);
            rt.submissions
        };
        let result = ro.read_sectors(256, &mut [0; 512]);
        let after = {
            let mut rt = ro.controller.state.lock();
            rt.wait_bell = None;
            rt.submissions
        };
        kassert_eq!(result, Ok(()));
        kassert_eq!(after - before, 1);
        kassert!(CLOCK.load(Ordering::Relaxed) > 0);
        kassert_eq!(SILENT.missed(), 1);
        let mut log = alloc::vec![0; crate::klog::RING_BYTES];
        let (n, _) = crate::klog::copy_recent(&mut log);
        let line = format!(
            "WARN  nvme: {}: the device answered but its interrupt never came (said once)\n",
            ro.controller.addr
        );
        kassert!(core::str::from_utf8(&log[..n]).unwrap_or("").contains(&line));
        Ok(())
    }
);
crate::ktest!(
    fn timeout_retires_controller() {
        use super::RegisteredBlock;
        use crate::{kassert, kassert_eq, pci};
        let ns = find(wire::KtestDisk::Failure).ok_or("missing QEMU 1b36:0010 serial lumen-ktest-fail")?;
        let c = &ns.controller;
        kassert!(ns.info.read_only && !ns.is_failed());
        kassert!(matches!(pci::binding(c.addr), Some(pci::Binding::Bound("nvme"))));
        kassert_eq!(crate::mm::dma::outstanding_runs_of_function(c.addr), 6);
        c.state.lock().timeout_next = true;
        kassert_eq!(ns.read_sectors(0, &mut [0; 512]), Err(BlockError::Io));
        kassert!(ns.is_failed());
        kassert_eq!(ns.read_sectors(0, &mut [0; 512]), Err(BlockError::Io));
        kassert_eq!(ns.write_sectors(0, &[0; 512]), Err(BlockError::Io));
        kassert_eq!(ns.flush(), Err(BlockError::Io));
        kassert!(c.state.lock().res.is_none());
        kassert!(c.state.lock().runs.iter().all(Option::is_none));
        kassert_eq!(crate::mm::dma::outstanding_runs_of_function(c.addr), 0);
        kassert!(
            matches!(pci::binding(c.addr), Some(pci::Binding::Failed("nvme",why)) if why == "command READ timed out")
        );
        kassert_eq!(pci::ktest_command(c.addr, None) & lumen_pci::command::BUS_MASTER, 0);
        {
            let _off = irq::push_off();
            notify(c);
        }
        kassert!(!c.notified.load(Ordering::Acquire));
        Ok(())
    }
);
