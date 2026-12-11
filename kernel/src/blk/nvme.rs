//! NVMe namespaces with controller-wide serialization and explicit write authorization.
use crate::drivers::{Driver, ProbeError};
use crate::mm::dma::{DmaLimit, DmaOwner, DmaRun};
use crate::pci::{DeviceInfo, DeviceResources};
use crate::sync::SleepMutex;
use crate::virtio::Doorbell;
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering, fence};
use lumen_bcache::{BlockDevice, BlockError, BlockInfo};
use lumen_nvme::{self as wire, Command, Identify, Ring};
use lumen_pci::PciAddr;

pub const DRIVER: Driver = Driver { name: "nvme", matches, probe };
const MAX: usize = 4;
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
    fn ready(self, want: bool, timeout: u64, addr: PciAddr) -> bool {
        let deadline = crate::time::now_ns().saturating_add(timeout);
        loop {
            let status = self.read(0x1c);
            if status & 2 != 0 {
                log::error!(target: "nvme", "{addr}: controller fatal status; not used");
                return false;
            }
            if (status & 1 != 0) == want {
                return true;
            }
            if crate::time::now_ns() >= deadline {
                log::error!(target: "nvme", "{addr}: ready bit stuck at {}; not used", u8::from(!want));
                return false;
            }
            core::hint::spin_loop();
        }
    }
    fn disable(self, timeout: u64, addr: PciAddr) -> bool {
        if self.read(0x14) & 1 != 0 {
            if self.read(0x1c) & 1 == 0 && !self.ready(true, timeout, addr) {
                return false;
            }
            self.write(0x14, self.read(0x14) & !1);
        }
        // Even CFS must not shorten the disable deadline: RDY alone proves
        // whether DMA runs may enter the allocator's independent stop path.
        let deadline = crate::time::now_ns().saturating_add(timeout);
        loop {
            if self.read(0x1c) & 1 == 0 {
                return true;
            }
            if crate::time::now_ns() >= deadline {
                log::error!(target: "nvme", "{addr}: ready bit stuck at 1; not used");
                return false;
            }
            core::hint::spin_loop();
        }
    }
}

// The seven runs are admin SQ/CQ, I/O SQ/CQ, bounce, PRP list, Identify.
struct Runtime {
    res: DeviceResources,
    regs: Registers,
    timeout: u64,
    stride: u8,
    slot: usize,
    runs: [Option<DmaRun>; 7],
    rings: [Ring; 2],
    cid: u16,
    submissions: u64,
}
impl Runtime {
    fn run(&self, i: usize) -> &DmaRun {
        self.runs[i].as_ref().expect("live controller owns its runs")
    }
    fn retire(&mut self) {
        let stopped = self.regs.disable(self.timeout, self.res.info().addr);
        for run in &mut self.runs {
            if let Some(run) = run.take() {
                if stopped {
                    // No device_done: DMA's failure path independently stops bus mastering before reuse.
                    drop(run);
                } else {
                    run.leak_for_failed_device("NVMe disable not confirmed");
                }
            }
        }
    }
    fn execute(&mut self, failed: &AtomicBool, command: Command, p1: u64, p2: u64) -> Result<(), BlockError> {
        if failed.load(Ordering::Acquire) {
            return Err(BlockError::Io);
        }
        let q = usize::from(!command.admin());
        let cid = self.cid;
        self.cid = self.cid.wrapping_add(1);
        let words = command.encode(cid, p1, p2);
        let op = words[0] & 255;
        let sq = self.run(q * 2).as_mut_ptr().cast::<[u32; 16]>();
        // SAFETY: exclusive request lock; tail is within the 64-entry SQ page, and prior command completed.
        unsafe {
            core::ptr::write_volatile(sq.add(usize::from(self.rings[q].tail)), words);
        }
        self.rings[q].submitted();
        fence(Ordering::SeqCst);
        if failed.load(Ordering::Acquire) {
            return Err(BlockError::Io);
        }
        self.regs.write(wire::doorbell(q as u16, false, self.stride), u32::from(self.rings[q].tail));
        self.submissions += 1;
        let deadline = crate::time::now_ns().saturating_add(TIMEOUT);
        loop {
            let seen = BELLS[self.slot].rings();
            if failed.load(Ordering::Acquire) {
                return Err(BlockError::Io);
            }
            let cq = self.run(q * 2 + 1).as_mut_ptr().cast::<u32>();
            // SAFETY: head is within the 64-entry CQ; volatile status is the device's completion publication.
            let word = unsafe { core::ptr::read_volatile(cq.add(usize::from(self.rings[q].head) * 4 + 3)) };
            match self.rings[q].completion(u32::from_le(word), cid) {
                Ok(Some((sct, sc))) => {
                    fence(Ordering::Acquire);
                    self.rings[q].completed();
                    self.regs.write(wire::doorbell(q as u16, true, self.stride), u32::from(self.rings[q].head));
                    if sct != 0 || sc != 0 {
                        log::warn!(target: "nvme", "{}: command {op} failed: status {sct}/{sc}", self.res.info().addr);
                        return Err(BlockError::Io);
                    }
                    return Ok(());
                }
                Err(_) => {
                    failed.store(true, Ordering::Release);
                    log::error!(target: "nvme", "{}: unexpected completion id; controller failed", self.res.info().addr);
                    self.retire();
                    return Err(BlockError::Io);
                }
                Ok(None) => {}
            }
            if self.regs.read(0x1c) & 2 != 0 || crate::time::now_ns() >= deadline {
                failed.store(true, Ordering::Release);
                if self.regs.read(0x1c) & 2 != 0 {
                    log::error!(target: "nvme", "{}: controller fatal status; not used", self.res.info().addr);
                } else {
                    log::error!(target: "nvme", "{}: command {op} timed out; controller failed", self.res.info().addr);
                }
                self.retire();
                return Err(BlockError::Io);
            }
            let _ = BELLS[self.slot].wait_after(seen, deadline);
        }
    }
    fn identify(&mut self, failed: &AtomicBool, kind: Identify) -> Result<[u8; 4096], BlockError> {
        self.execute(failed, Command::Identify(kind), self.run(6).phys(), 0)?;
        let mut bytes = [0; 4096];
        // SAFETY: completed Identify returned ownership; the locked buffer is one page.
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
            self.retire();
        }
    }
}
struct Controller {
    regs: Registers,
    addr: PciAddr,
    failed: AtomicBool,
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
    let cap = u64::from(regs.read(0)) | (u64::from(regs.read(4)) << 32);
    let timeout = ((cap >> 24) & 255) * 500_000_000;
    if !regs.disable(timeout, addr) {
        return Err(unusable("controller disable failed"));
    }
    if regs.read(0x1c) & 2 != 0 {
        log::error!(target: "nvme", "{addr}: controller fatal status; not used");
        return Err(unusable("controller fatal status"));
    }
    if cap & (1 << 37) == 0 || (cap >> 48) & 15 != 0 || cap & 65535 < 63 {
        return Err(unusable("NVM, 4 KiB pages and 64 queue entries required"));
    }
    let stride = ((cap >> 32) & 15) as u8;
    if bar.size() < (wire::doorbell(1, true, stride) + 4) as u64 {
        return Err(unusable("short doorbell BAR"));
    }
    let mut runs: [Option<DmaRun>; 7] = core::array::from_fn(|_| None);
    for (i, run) in runs.iter_mut().enumerate() {
        *run = Some(
            DmaRun::alloc(if i == 4 { 32 } else { 1 }, DmaLimit::Any, DmaOwner::Device(addr))
                .map_err(|e| unusable(format!("DMA: {e:?}")))?,
        );
    }
    regs.write(0x24, 63 | (63 << 16));
    regs.write64(0x28, runs[0].as_ref().unwrap().phys());
    regs.write64(0x30, runs[1].as_ref().unwrap().phys());
    // Still disabled: an interrupt setup error cannot leave DMA active.
    let irq = res.interrupt(HANDLERS[slot]).map_err(unusable)?;
    let mut rt =
        Runtime { res, regs, timeout, stride, slot, runs, rings: [Ring::default(); 2], cid: 0, submissions: 0 };
    regs.write(0x14, wire::ENABLE);
    if !regs.ready(true, timeout, addr) {
        return Err(unusable("controller enable failed"));
    }
    irq.unmask().map_err(unusable)?;
    let failed = AtomicBool::new(false);
    let bytes = rt.identify(&failed, Identify::Controller).map_err(unusable)?;
    let info = wire::controller(&bytes).ok_or_else(|| unusable("bad controller Identify"))?;
    let serial = String::from_utf8(info.serial.to_vec()).map_err(|_| unusable("non-UTF8 serial"))?;
    let writable = wire::writable(crate::cmdline::value("lumen.writable"), info.serial);
    let mut ids = Vec::new();
    if wire::active_list_supported(vs) {
        let active = rt.identify(&failed, Identify::ActiveList).map_err(unusable)?;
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
        let bytes = rt.identify(&failed, Identify::Namespace(nsid)).map_err(unusable)?;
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
    rt.execute(&failed, Command::NumberOfQueues, 0, 0).map_err(unusable)?;
    rt.execute(&failed, Command::CreateCq { vector: irq.table_entry() }, rt.run(3).phys(), 0).map_err(unusable)?;
    rt.execute(&failed, Command::CreateSq, rt.run(2).phys(), 0).map_err(unusable)?;
    // Identify is complete and no command retains its address.
    if let Some(mut identify) = rt.runs[6].take() {
        identify.device_done();
    }
    let mdts = if info.mdts == 0 {
        String::from("none")
    } else {
        format!("{} KiB", (4096u64.checked_shl(u32::from(info.mdts)).unwrap_or(u64::MAX)) / 1024)
    };
    log::info!(target: "nvme", "{addr}: {} serial {serial}, {} namespace(s), MDTS {mdts}", String::from_utf8_lossy(info.model), namespaces.len());
    let controller = Arc::new(Controller {
        regs,
        addr,
        failed,
        notified: AtomicBool::new(false),
        serial,
        limit: wire::transfer_limit(info.mdts),
        rtd3e: info.rtd3e,
        state: SleepMutex::new(rt),
    });
    // Keep a permanent reference before registering: partial registration must retain shutdown access too.
    CONTROLLERS[slot].store(Arc::into_raw(controller.clone()).cast_mut(), Ordering::Release);
    for (nsid, ns) in namespaces {
        log::info!(target: "nvme", "{addr} n{nsid}: {} sectors of {}, {}", ns.sectors, ns.bytes, if writable { "writable" } else { "read-only" });
        let dev = Arc::new(Namespace {
            controller: controller.clone(),
            nsid,
            info: BlockInfo {
                sector_size: ns.bytes,
                sector_count: ns.sectors,
                read_only: !writable,
                flush_supported: info.volatile_cache,
            },
        });
        if let Err(e) =
            super::register(super::BlkKind::Nvme, super::BlkAddr { pci: addr, namespace: nsid, partition: 0 }, dev)
        {
            controller.failed.store(true, Ordering::Release);
            controller.state.lock().retire();
            return Err(unusable(e));
        }
    }
    Ok(())
}
impl Namespace {
    fn validate(&self, lba: u64, len: usize) -> Result<(), BlockError> {
        if self.controller.failed.load(Ordering::Acquire) {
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
        self.controller.failed.load(Ordering::Acquire)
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
        if c.failed.load(Ordering::Acquire) {
            return Err(BlockError::Io);
        }
        for chunk in buf.chunks_mut(c.limit) {
            let blocks = (chunk.len() / self.info.sector_size as usize) as u16;
            let (p1, p2) = rt.prps(chunk.len());
            rt.execute(&c.failed, Command::Read { nsid: self.nsid, lba, blocks }, p1, p2)?;
            // SAFETY: command completed, request lock owns bounce, chunk is disjoint caller memory.
            unsafe {
                core::ptr::copy_nonoverlapping(rt.run(4).as_mut_ptr(), chunk.as_mut_ptr(), chunk.len());
            }
            lba += u64::from(blocks);
        }
        Ok(())
    }
    fn write_sectors(&self, mut lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.controller.failed.load(Ordering::Acquire) {
            return Err(BlockError::Io);
        }
        if self.info.read_only {
            return Err(BlockError::ReadOnly);
        }
        self.validate(lba, buf.len())?;
        let c = &self.controller;
        let mut rt = c.state.lock();
        if c.failed.load(Ordering::Acquire) {
            return Err(BlockError::Io);
        }
        for chunk in buf.chunks(c.limit) {
            let blocks = (chunk.len() / self.info.sector_size as usize) as u16;
            // SAFETY: request lock owns bounce, previous command completed, chunk fits the run.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), rt.run(4).as_mut_ptr(), chunk.len());
            }
            let (p1, p2) = rt.prps(chunk.len());
            rt.execute(&c.failed, Command::Write { nsid: self.nsid, lba, blocks }, p1, p2)?;
            lba += u64::from(blocks);
        }
        Ok(())
    }
    fn flush(&self) -> Result<(), BlockError> {
        let c = &self.controller;
        if c.failed.load(Ordering::Acquire) {
            return Err(BlockError::Io);
        }
        if self.info.read_only || !self.info.flush_supported {
            return Ok(());
        }
        c.state.lock().execute(&c.failed, Command::Flush { nsid: self.nsid }, 0, 0)
    }
}
/// With interrupts off, notify every healthy controller using registers only.
pub fn shutdown_notice() {
    for slot in &CONTROLLERS {
        let ptr = slot.load(Ordering::Acquire);
        if ptr.is_null() {
            continue;
        }
        // SAFETY: a Release-published permanent Arc keeps every controller alive until reset.
        let c = unsafe { &*ptr };
        if c.failed.swap(true, Ordering::AcqRel) {
            continue;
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
}
pub fn power_off_returned() {
    for slot in &CONTROLLERS {
        let ptr = slot.load(Ordering::Acquire);
        if ptr.is_null() {
            continue;
        }
        // SAFETY: same permanent publication as shutdown_notice.
        let c = unsafe { &*ptr };
        if c.notified.load(Ordering::Acquire) {
            log::error!(target: "nvme", "{}: power-off returned after shutdown; controller failed", c.addr);
        }
    }
}

#[cfg(feature = "ktest")]
fn test_pair() -> Result<(Namespace, Namespace), &'static str> {
    fn find(role: wire::KtestDisk) -> Option<Namespace> {
        for slot in &CONTROLLERS {
            let ptr = slot.load(Ordering::Acquire);
            if ptr.is_null() {
                continue;
            }
            // SAFETY: published permanent Arc; cloned only after acquiring publication.
            let c = unsafe { &*ptr };
            let id = c.state.lock().res.info();
            if !role.matches(id.vendor, id.device, &c.serial) {
                continue;
            }
            let entry =
                super::devices().into_iter().find(|e| e.kind == super::BlkKind::Nvme && e.addr.pci == c.addr)?;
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
    let mut got = alloc::vec![0;bytes];
    let before = rw.controller.state.lock().submissions;
    rw.read_sectors(256, &mut got).map_err(|_| "read back")?;
    let read = rw.controller.state.lock().submissions - before;
    // Restore before assertions so even a bad split doesn't leave the scratch image changed.
    rw.write_sectors(256, &original).map_err(|_| "restore")?;
    rw.flush().map_err(|_| "restore flush")?;
    kassert_eq!(written, bytes.div_ceil(16384) as u64);
    kassert_eq!(read, written);
    kassert_eq!(&got, &pattern);
    for boundary in (16384..bytes).step_by(16384) {
        kassert_eq!(&got[boundary - 1..boundary + 1], &pattern[boundary - 1..boundary + 1]);
    }
    kassert!(!rw.controller.failed.load(Ordering::Acquire));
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
            let rt = ro.controller.state.lock();
            (rt.rings[1].tail, rt.submissions)
        };
        kassert_eq!(after, before);
        Ok(())
    }
);
