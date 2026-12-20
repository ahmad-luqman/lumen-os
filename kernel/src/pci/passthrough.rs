//! Boot claims for trusted no-IOMMU functions. Never wait under the PCI
//! registry, ECAM, or the group lock. Publish only after reset finishes.
use super::{
    Bar, ConfigSpace, DeviceInfo, PciAddr, command, device, devices, map_bar, mapped_bar, sample_ecam, with_ecam,
};
use crate::{
    arch::idt,
    boot, cmdline,
    mm::dma::{self, DmaRun},
    sync::SpinLock,
    time,
    virtio::Doorbell,
};
use crate::{
    linux::{errno, evfd::EventFd},
    mm, sched,
    sync::SleepMutex,
};
use alloc::sync::Arc;
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use limine::memory_map::{Entry, EntryType};
use lumen_mm::PhysFrame;
use lumen_pci::{cap::id, msix, reg};
use lumen_vfio::InspectionError::{Quarantined, Refused};
use lumen_vfio::{Command, Function, GROUPS, InspectionError, InterruptCaps, Release, Selection, VECTORS};
use lumen_vfio::{ConfigFilter, IrqState, Layout, Model, abi, irq};

const PCIE: u8 = 0x10;
const DECODE: u16 = command::MEMORY_SPACE | command::INTX_DISABLE;
type Reason = &'static str;

#[derive(Clone, Copy)]
struct Claim {
    info: &'static DeviceInfo,
    state: Release,
    hardware: Option<Hardware<'static>>,
    vectors: [u8; VECTORS],
    claims: u64,
    releases: u64,
    open: bool,
    releasing: bool,
    bound: usize,
    /// Successful VFIO BAR mmaps since Group::open, including mappings later unmapped.
    user_maps: u64,
    shadow: Option<PhysFrame>,
}

static CLAIMS: SpinLock<[Option<Claim>; GROUPS]> = SpinLock::new([None; GROUPS]);
enum Block {
    Missing,
    Free(DmaRun),
    Held(DmaRun),
    Leaked,
}
static BLOCK: SpinLock<Block> = SpinLock::new(Block::Missing);

impl Block {
    fn finish(&mut self, state: Release) {
        if state.keeps_block()
            && matches!(self, Self::Free(_) | Self::Held(_))
            && let Self::Free(run) | Self::Held(run) = core::mem::replace(self, Self::Leaked)
        {
            run.leak_for_failed_device("passthrough quarantine");
        }
    }
}

pub(super) fn quarantine(group: usize) -> Option<Reason> {
    match CLAIMS.lock().get(group)?.as_ref()?.state {
        Release::Free => None,
        Release::Quarantined(why) => Some(why),
    }
}

pub fn init() {
    let Some(entries) = cmdline::value("lumen.passthrough") else { return };
    for (group, entry) in entries.split(',').enumerate() {
        if let Err(why) = select(group, entry) {
            log::warn!(target: "passthrough", "{entry}: {why}; ignored");
        }
    }
    let claims = *CLAIMS.lock();
    if claims.iter().all(Option::is_none) {
        return;
    }
    let result = lumen_vfio::memory_mib(cmdline::value("lumen.passthrough_mem"))
        .ok_or(lumen_vfio::DMA_SIZE_ERROR)
        .and_then(dma::passthrough_block);
    match result {
        Ok(run) => {
            let mut block = Block::Free(run);
            for c in claims.iter().flatten() {
                block.finish(c.state)
            }
            *BLOCK.lock() = block;
        }
        Err(why) => log::error!(target: "passthrough", "cannot reserve DMA block: {why}"),
    }
}

/// Boot enumeration seeds identity and BAR0. Mixed inspection replaces
/// identity with ECAM reads and records MSI-X fields only as read. Missing,
/// unreadable or inapplicable fields are unknown. BAR sizing requires writes,
/// so the AX211 BAR0 decode always comes from enumeration.
#[derive(Clone, Copy, Default)]
pub(super) struct Snapshot {
    id: Option<(u16, u16)>,
    class: Option<[u8; 4]>,
    subsystem: Option<(u16, u16)>,
    boot_bar0: Option<Bar>,
    entries: Option<u16>,
    table: Option<msix::Location>,
    pba: Option<msix::Location>,
}

impl Snapshot {
    pub(super) fn enumerated(d: &DeviceInfo) -> Self {
        Self {
            id: Some((d.vendor, d.device)),
            class: Some([d.class, d.subclass, d.prog_if, d.revision]),
            subsystem: Some(d.subsystem),
            boot_bar0: d.bars[0],
            ..Self::default()
        }
    }

    fn check_identity(&mut self, d: &DeviceInfo, e: &mut impl ConfigSpace) -> Result<(), InspectionError> {
        let pair = |v: u32| (v != u32::MAX).then_some((v as u16, (v >> 16) as u16));
        self.id = pair(e.read(d.addr, reg::ID));
        let class = e.read(d.addr, reg::CLASS);
        self.class = (class != u32::MAX).then_some(class.to_be_bytes());
        self.subsystem = pair(e.read(d.addr, reg::SUBSYSTEM));
        if self.id.is_none() || self.class.is_none() || self.subsystem.is_none() {
            return Err(Quarantined("unreadable identity"));
        }
        let expected = Self::enumerated(d);
        if self.id != expected.id || self.class != expected.class || self.subsystem != expected.subsystem {
            return Err(Refused("identity mismatch"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Summary {
    addr: PciAddr,
    snapshot: Snapshot,
    result: Result<(), InspectionError>,
}

static INSPECTED: SpinLock<[Option<Summary>; GROUPS]> = SpinLock::new([None; GROUPS]);

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn field<T>(
            f: &mut fmt::Formatter<'_>,
            label: &str,
            value: Option<T>,
            show: impl FnOnce(&mut fmt::Formatter<'_>, T) -> fmt::Result,
        ) -> fmt::Result {
            f.write_str(label)?;
            match value {
                Some(v) => show(f, v),
                None => f.write_str("unknown"),
            }
        }

        let s = self.snapshot;
        let pair = |f: &mut fmt::Formatter<'_>, (vendor, device): (u16, u16)| write!(f, "{vendor:04x}:{device:04x}");
        write!(f, "layout {}", self.addr)?;
        field(f, " ", s.id, pair)?;
        field(f, " class=", s.class, |f, [class, sub, prog, _]| write!(f, "{class:02x}{sub:02x}:{prog:02x}"))?;
        field(f, " rev=", s.class, |f, [_, _, _, rev]| write!(f, "{rev:02x}"))?;
        field(f, " sub=", s.subsystem, pair)?;
        let bar = match s.boot_bar0 {
            Some(Bar::Memory { size, is_64, prefetchable, .. }) => Some((size, is_64, prefetchable)),
            _ => None,
        };
        // A0 requires bar0= on success, when check_snapshot has confirmed
        // the address and flags. On failure, label the boot decode explicitly.
        let label = if self.result.is_err() && bar.is_some() { " boot_bar0=" } else { " bar0=" };
        field(f, label, bar, |f, (size, wide, prefetch)| {
            write!(f, "{size:#x} {} {}", if wide { 64 } else { 32 }, if prefetch { "p" } else { "np" })
        })?;
        field(f, " msix_entries=", s.entries, |f, n| write!(f, "{n}"))?;
        for (label, location) in [(" msix_table=", s.table), (" msix_pba=", s.pba)] {
            field(f, label, location, |f, loc| write!(f, "{}:{:#x}", loc.bir, loc.offset))?;
        }
        match self.result {
            Ok(()) => f.write_str(" claim=ok"),
            Err(Refused(why)) => write!(f, " claim=refused:{why}"),
            Err(Quarantined(why)) => write!(f, " claim=quarantined:{why}"),
        }
    }
}

/// Print the mixed-model layout lines saved at boot, then the live [`report`].
pub fn shell_report(out: &mut dyn fmt::Write) -> fmt::Result {
    let inspected = *INSPECTED.lock();
    for summary in inspected.iter().flatten() {
        writeln!(out, "{summary}")?;
    }
    report(out)
}

fn select(group: usize, entry: &str) -> Result<(), Reason> {
    let key = Selection::parse(group, entry).ok_or("invalid entry or more than four functions")?;
    let info = device(key.addr);
    let preflight = || {
        let d = info.ok_or("no such BDF")?;
        let model = key.check(d)?;
        check_ranges(d, devices(), boot::MEMMAP.get_response().ok_or("no boot map")?.entries())?;
        Ok((d, model))
    };
    let (snapshot, result) = match preflight() {
        Ok((d, model)) => super::claim_passthrough(group, d, model),
        Err(why) => (info.map(Snapshot::enumerated).unwrap_or_default(), Err(why)),
    };
    // No registry or ECAM guard survives claim_passthrough. Never log or
    // take INSPECTED from inside either lock.
    publish(group, key, snapshot, result)
}

fn publish(group: usize, key: Selection, snapshot: Snapshot, result: Result<Release, Reason>) -> Result<(), Reason> {
    if let Some(summary) = record(key, snapshot, result)? {
        INSPECTED.lock()[group] = Some(summary);
        if matches!(summary.result, Err(Refused(_))) {
            log::warn!(target: "passthrough", "{summary}");
        }
    }
    Ok(())
}

/// Build a summary for each mixed opt-in. Only a dedicated or
/// unknown model's refusal falls through to the generic warning in init.
fn record(key: Selection, snapshot: Snapshot, outcome: Result<Release, Reason>) -> Result<Option<Summary>, Reason> {
    if !matches!(key.model().map(|m| m.layout), Some(Layout::Mixed { .. })) {
        return outcome.map(|_| None);
    }
    let result = match outcome {
        Ok(Release::Free) => Ok(()),
        Ok(Release::Quarantined(why)) => Err(Quarantined(why)),
        Err(why) => Err(Refused(why)),
    };
    Ok(Some(Summary { addr: key.addr, snapshot, result }))
}

fn check_ranges(d: &DeviceInfo, all: &[DeviceInfo], map: &[&Entry]) -> Result<(), Reason> {
    lumen_vfio::check_bars(
        d,
        all,
        map.iter().filter(|e| e.entry_type != EntryType::RESERVED).map(|e| (e.base, e.length)),
    )
}

/// The first write of the claim and of every reset.
fn stop_dma(addr: PciAddr) -> bool {
    with_ecam(|e| clear_master(e, addr))
}

pub(super) fn clear_master(e: &mut super::Ecam, addr: PciAddr) -> bool {
    let before = Command::try_from(e.read16(addr, reg::COMMAND));
    // Even an unresponsive function may still be issuing DMA. Try all-off
    // when no bits can be preserved, but never clear the original fault.
    let value = before.map_or(0, Command::without_master);
    let written = e.raw_write(addr, reg::COMMAND, u32::from(value));
    let after = e.read16(addr, reg::COMMAND);
    before.is_ok() && written && after & command::BUS_MASTER == 0
}

#[derive(Clone, Copy)]
pub(super) struct Hardware<'a> {
    info: &'a DeviceInfo,
    model: &'static Model,
    pcie: u16,
    header: u8,
    dev_caps: u32,
    msix: msix::Capability,
    interrupts: InterruptCaps,
    bars: [u32; 6],
    flrs: u64,
}

impl<'a> Hardware<'a> {
    fn inspect(
        info: &'a DeviceInfo,
        model: &'static Model,
        e: &mut impl ConfigSpace,
    ) -> (Snapshot, Result<Self, InspectionError>) {
        let mut snapshot = Snapshot::enumerated(info);
        let result = Self::read_config(info, model, e, &mut snapshot);
        (snapshot, result)
    }

    fn read_config(
        info: &'a DeviceInfo,
        model: &'static Model,
        e: &mut impl ConfigSpace,
        snapshot: &mut Snapshot,
    ) -> Result<Self, InspectionError> {
        let addr = info.addr;
        let mixed = matches!(model.layout, Layout::Mixed { .. });
        let header = e.read8(addr, reg::HEADER_TYPE + 2);
        if mixed {
            if header & 0x7f != 0 {
                snapshot.subsystem = None;
                if header == u8::MAX {
                    return Err(Quarantined("unreadable header"));
                }
                return Err(Refused("not a type-0 header"));
            }
            snapshot.check_identity(info, e)?;
        }
        let pcie =
            info.caps.find(PCIE).filter(|c| c.offset <= 0xf4).ok_or(Refused("no PCIe capability"))?.offset as u16;
        if mixed {
            let value = e.read(addr, pcie);
            if value == u32::MAX {
                return Err(Quarantined("unreadable PCIe capability"));
            }
            if value as u8 != PCIE {
                return Err(Refused("no PCIe capability"));
            }
        }
        let cap = info.caps.find(id::MSIX).ok_or(Refused("no MSI-X capability"))?;
        let msi = if let Some(msi) = info.caps.find(id::MSI) {
            let value = e.read(addr, msi.offset.into());
            let readable = value >> 16 != 0xffff;
            let is_msi = value as u8 == id::MSI;
            if mixed && readable && !is_msi {
                return Err(Refused("invalid MSI capability"));
            }
            if !readable || !is_msi {
                return Err(Quarantined("unreadable MSI capability"));
            }
            Some((msi.offset, (value >> 16) as u16))
        } else {
            None
        };
        let interrupts = InterruptCaps::new(msi, Some(cap.offset)).ok_or(Refused("short interrupt capability"))?;
        let dev_caps = e.read(addr, pcie + 4);
        let fault = Quarantined("unreadable MSI-X capability");
        let msix = if mixed {
            let at = u16::from(cap.offset);
            let word = e.read(addr, at);
            let control = (word >> 16) as u16;
            if control == u16::MAX {
                return Err(fault);
            }
            if word as u8 != id::MSIX {
                return Err(Refused("no MSI-X capability"));
            }
            snapshot.entries = Some((control & msix::CONTROL_TABLE_SIZE) + 1);
            let location = |v| (v != u32::MAX).then(|| msix::Location::from_dword(v));
            snapshot.table = location(e.read(addr, at + 4));
            snapshot.pba = location(e.read(addr, at + 8));
            msix::Capability {
                offset: cap.offset,
                control,
                table: snapshot.table.ok_or(fault)?,
                pba: snapshot.pba.ok_or(fault)?,
            }
        } else {
            let msix = msix::Capability::read(e, addr, cap).map_err(|_| fault)?;
            if msix.control == u16::MAX {
                return Err(fault);
            }
            msix
        };
        let bars = read_bars(e, addr);
        lumen_vfio::check_snapshot(model.layout, &info.bars, &bars)?;
        let no_vfs = lumen_vfio::no_vfs(|at| e.read(addr, at));
        let msix = lumen_vfio::check_capabilities(model.layout, header, dev_caps, no_vfs, msix, &info.bars)?;
        Ok(Self { info, model, pcie, header, dev_caps, msix, interrupts, bars, flrs: 0 })
    }

    /// Policy can refuse only during read-only preflight. The first write
    /// attempts to stop DMA even on a read fault. Revalidate so a changed
    /// or disappearing device can never fall back to native probing.
    pub(super) fn prepare<C: ConfigSpace>(
        info: &'a DeviceInfo,
        model: &'static Model,
        e: &mut C,
        stop: impl FnOnce(&mut C, PciAddr) -> bool,
    ) -> (Snapshot, Result<Self, InspectionError>) {
        let (snapshot, before) = Self::inspect(info, model, e);
        if matches!(before, Err(Refused(_))) {
            return (snapshot, before);
        }
        if !stop(e, info.addr) {
            return (snapshot, Err(Quarantined("bus master")));
        }
        let Ok(before) = before else { return (snapshot, before) };
        let (snapshot, after) = Self::inspect(info, model, e);
        let result = match after {
            Err(Quarantined(why) | Refused(why)) => Err(Quarantined(why)),
            Ok(hw)
                if before.bars != hw.bars
                    || before.msix != hw.msix
                    || before.interrupts != hw.interrupts
                    || (matches!(model.layout, Layout::Mixed { .. })
                        && (before.header != hw.header || before.dev_caps != hw.dev_caps)) =>
            {
                Err(Quarantined("configuration changed"))
            }
            Ok(hw) => Ok(hw),
        };
        (snapshot, result)
    }

    fn bars_restored(&self) -> Option<bool> {
        let bars = sample_ecam(self.info.addr, |e| read_bars(e, self.info.addr))?;
        (!bars.contains(&u32::MAX)).then_some(bars == self.bars)
    }
}

fn read_bars(e: &mut impl ConfigSpace, addr: PciAddr) -> [u32; 6] {
    core::array::from_fn(|i| e.read(addr, reg::BAR0 + 4 * i as u16))
}

fn memory_bars(info: &DeviceInfo) -> impl Iterator<Item = usize> {
    info.bars.iter().enumerate().filter_map(|(i, bar)| bar.as_ref().is_some_and(Bar::is_memory).then_some(i))
}

fn write_control(e: &mut super::Ecam, addr: PciAddr, at: u16, mask: u16, bits: u16) -> bool {
    let header = e.read(addr, at);
    let value = msix::with_control(header, ((header >> 16) as u16 & !mask) | bits);
    header != u32::MAX && e.raw_write(addr, at, value) && {
        let read = e.read16(addr, at + 2);
        read != u16::MAX && read & mask == bits
    }
}

impl Function for Hardware<'_> {
    fn stop_dma(&mut self) -> bool {
        stop_dma(self.info.addr)
    }
    fn disable_irqs(&mut self) -> bool {
        let addr = self.info.addr;
        with_ecam(|e| {
            for cap in self.info.caps.iter() {
                let mask = match cap.id {
                    id::MSI => 1,
                    id::MSIX => msix::CONTROL_ENABLE,
                    _ => continue,
                };
                if !write_control(e, addr, u16::from(cap.offset), mask, 0) {
                    return false;
                }
            }
            true
        })
    }
    fn flr(&mut self) -> bool {
        let d = self.info;
        let at = self.pcie + 8;
        if !with_ecam(|e| {
            let ctl = e.read16(d.addr, at);
            // The upper half is Device Status (W1C).
            ctl != u16::MAX && e.raw_write(d.addr, at, u32::from(ctl) | 1 << 15)
        }) {
            return false;
        }
        let start = time::now_ns();
        time::sleep(100_000_000);
        loop {
            let elapsed = time::now_ns().saturating_sub(start);
            if elapsed >= 100_000_000
                && with_ecam(|e| e.read(d.addr, reg::ID)) == u32::from(d.vendor) | (u32::from(d.device) << 16)
            {
                self.flrs += 1;
                return true;
            }
            if elapsed >= 1_000_000_000 {
                return false;
            }
            time::sleep(1_000_000);
        }
    }
    fn restore_bars(&mut self) -> bool {
        let addr = self.info.addr;
        with_ecam(|e| {
            // No decoding while only half of a 64-bit BAR is restored.
            e.raw_write(addr, reg::COMMAND, 0)
                && e.read16(addr, reg::COMMAND) & 7 == 0
                && self
                    .bars
                    .iter()
                    .enumerate()
                    .all(|(i, &saved)| saved != u32::MAX && e.raw_write(addr, reg::BAR0 + 4 * i as u16, saved))
        }) && self.bars_restored() == Some(true)
    }
    fn enable_memory(&mut self) -> bool {
        let addr = self.info.addr;
        with_ecam(|e| e.raw_write(addr, reg::COMMAND, u32::from(DECODE)) && e.read16(addr, reg::COMMAND) == DECODE)
    }
}

static PENDING: [[AtomicU64; VECTORS]; GROUPS] = [const { [const { AtomicU64::new(0) }; VECTORS] }; GROUPS];
static BELLS: [Doorbell; GROUPS] = [const { Doorbell::new() }; GROUPS];

fn interrupt<const G: usize, const I: usize>() {
    PENDING[G][I].fetch_add(1, Ordering::Release);
    BELLS[G].ring();
}

const fn handlers<const G: usize>() -> [fn(); VECTORS] {
    [
        interrupt::<G, 0>,
        interrupt::<G, 1>,
        interrupt::<G, 2>,
        interrupt::<G, 3>,
        interrupt::<G, 4>,
        interrupt::<G, 5>,
        interrupt::<G, 6>,
        interrupt::<G, 7>,
    ]
}
const HANDLERS: [[fn(); VECTORS]; GROUPS] = [handlers::<0>(), handlers::<1>(), handlers::<2>(), handlers::<3>()];

fn claim_vectors(group: usize, vectors: &mut [u8; VECTORS]) -> Result<(), idt::NoMsiVector> {
    for (vector, handler) in vectors.iter_mut().zip(HANDLERS[group]) {
        *vector = idt::claim_msi_vector(handler)?;
    }
    Ok(())
}

pub(super) enum Prepared<'a> {
    Ready(Hardware<'a>),
    Quarantined(Reason),
}

pub(super) fn reserve<'a>(
    group: usize,
    slot: &mut super::SlotState,
    result: Result<Hardware<'a>, InspectionError>,
) -> Result<Prepared<'a>, Reason> {
    let owned = match result {
        Err(Refused(why)) => return Err(why),
        Err(Quarantined(why)) => Prepared::Quarantined(why),
        Ok(hw) => Prepared::Ready(hw),
    };
    *slot = super::SlotState::Passthrough(group);
    Ok(owned)
}

pub(super) fn claim(group: usize, info: &'static DeviceInfo, prepared: Prepared<'static>) -> Release {
    let mut mapping_error = None;
    let (state, hardware) = match prepared {
        Prepared::Ready(mut hw) => {
            mapping_error = memory_bars(info).find_map(|i| map_bar(info.addr, i).err());
            let state =
                if mapping_error.is_some() { Release::Quarantined("BAR mapping") } else { Release::run(&mut hw) };
            (state, Some(hw))
        }
        Prepared::Quarantined(why) => (Release::Quarantined(why), None),
    };
    let mut c = Claim {
        info,
        state,
        hardware,
        vectors: [0; VECTORS],
        claims: 0,
        releases: 0,
        open: false,
        releasing: false,
        bound: 0,
        user_maps: 0,
        shadow: None,
    };
    if claim_vectors(group, &mut c.vectors).is_err() && c.state == Release::Free {
        c.state = Release::Quarantined("no MSI vector");
    }
    match c.state {
        Release::Free => c.claims += 1,
        Release::Quarantined(why) => match mapping_error {
            Some(error) => log::error!(target: "passthrough", "quarantined: {why}: {error}"),
            None => log::error!(target: "passthrough", "{} quarantined: {why}", info.addr),
        },
    }
    CLAIMS.lock()[group] = Some(c);
    c.state
}

fn flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "1",
        Some(false) => "0",
        None => "unknown",
    }
}

fn register_bit(value: u16, mask: u16) -> Option<bool> {
    (value != u16::MAX).then_some(value & mask != 0)
}

fn msix_enabled(header: u32) -> Option<bool> {
    if header as u8 != id::MSIX {
        return None;
    }
    register_bit((header >> 16) as u16, msix::CONTROL_ENABLE)
}

/// A fresh hardware sample for procfs and [`shell_report`]. A quarantined
/// function may no longer decode MMIO, so never read its table.
pub fn report(out: &mut dyn fmt::Write) -> fmt::Result {
    let claims = *CLAIMS.lock();
    let (block, mib) = match &*BLOCK.lock() {
        Block::Free(run) => ("free", run.len() >> 20),
        Block::Held(run) => ("held", run.len() >> 20),
        Block::Missing => ("unavailable", 0),
        Block::Leaked => ("leaked", 0),
    };
    for (group, claim) in claims.into_iter().enumerate() {
        let Some(c) = claim else { continue };
        let addr = c.info.addr;
        write!(out, "noiommu-{group} {addr} state=")?;
        match c.state {
            Release::Free if c.releasing => out.write_str("releasing")?,
            Release::Free if c.open => out.write_str("open")?,
            Release::Free => out.write_str("free")?,
            Release::Quarantined(why) => write!(out, "quarantined:{why}")?,
        }
        let (cmd, enabled) = sample_ecam(addr, |e| {
            let cmd = e.read16(addr, reg::COMMAND);
            let enabled = c.info.caps.find(id::MSIX).and_then(|cap| msix_enabled(e.read(addr, cap.offset.into())));
            (cmd, enabled)
        })
        .unwrap_or((u16::MAX, None));
        write!(out, " bus_master={} msix={} unmasked=", flag(register_bit(cmd, command::BUS_MASTER)), flag(enabled))?;
        let mapped = memory_bars(c.info).all(|i| mapped_bar(addr, i).is_ok());
        let restored = c.hardware.and_then(|hw| hw.bars_restored());
        if let Some(hw) = c.hardware
            && enabled.is_some()
            && restored == Some(true)
            && c.state == Release::Free
            && register_bit(cmd, command::MEMORY_SPACE) == Some(true)
            && let Ok(table) = super::msix::table(addr, hw.msix)
            && let Some(count) = sample_table(group, &table)
        {
            write!(out, "{count} table={:#x} pba={:#x}", hw.msix.table.offset, hw.msix.pba.offset)?;
        } else {
            out.write_str("unknown")?
        }
        if c.open {
            write!(out, " bound={} user_maps={}", c.bound, c.user_maps)?;
        }
        write!(out, " vectors={:?} delivered=", c.vectors)?;
        for (i, count) in PENDING[group].iter().enumerate() {
            if i != 0 {
                out.write_char(',')?
            }
            write!(out, "{}", count.load(Ordering::Acquire))?;
        }
        writeln!(
            out,
            " claims={} releases={} flrs={} mapped={} restored={} block={block} mib={mib}",
            c.claims,
            c.releases,
            c.hardware.map_or(0, |hw| hw.flrs),
            u8::from(mapped),
            flag(restored)
        )?;
    }
    Ok(())
}

#[cfg(feature = "ktest")]
const fn test_device() -> DeviceInfo {
    let mut bars = [None; 6];
    bars[0] = Some(Bar::Memory { phys: 0x10000, size: 0x8000, is_64: true, prefetchable: false });
    DeviceInfo {
        addr: PciAddr::new(0, 0, 5, 0).unwrap(),
        vendor: 0x1b36,
        device: 0x10,
        class: 1,
        subclass: 8,
        prog_if: 2,
        revision: 1,
        subsystem: (0, 0),
        bars,
        caps: lumen_pci::CapList::EMPTY,
        irq_pin: 0,
        buses: None,
    }
}

crate::ktest!(
    fn opt_in_parsing_and_identity() {
        use crate::{kassert, kassert_eq};
        use lumen_vfio::memory_mib;
        let mut d = test_device();
        let key = Selection::parse(3, "0000:00:05.0@1B36:0010").ok_or("entry")?;
        kassert_eq!(key.check(&d)?.layout, Layout::Dedicated);
        kassert!(Selection::parse(4, "0000:00:05.0@1b36:0010").is_none());
        for bad in [
            "",
            "00:05.0@1b36:0010",
            "0000:00:20.0@1b36:0010",
            "0000:00:05.8@1b36:0010",
            "0000:00:05.0",
            "0000:00:05.0@+b36:0010",
            "0000:00:05.0@1b36:0010,",
        ] {
            kassert!(Selection::parse(0, bad).is_none());
        }
        kassert_eq!(memory_mib(None), Some(128));
        kassert_eq!(memory_mib(Some("16")), Some(16));
        kassert_eq!(memory_mib(Some("512")), Some(512));
        for bad in ["", "15", "513", "16M", "+16", "-1"] {
            kassert!(memory_mib(Some(bad)).is_none());
        }
        kassert!(key.check(&DeviceInfo { addr: PciAddr::new(0, 0, 6, 0).unwrap(), ..d }).is_err());
        kassert_eq!(key.check(&DeviceInfo { vendor: 0x1234, ..d }), Err("BDF or ID mismatch"));
        d.device += 1;
        kassert_eq!(key.check(&d), Err("BDF or ID mismatch"));
        let other = Selection { id: (d.vendor, d.device), ..key };
        kassert_eq!(other.check(&d), Err("protected storage"));
        d.class = 2;
        kassert_eq!(other.check(&d), Err("unvalidated model"));
        for class in [3, 6] {
            kassert_eq!(key.check(&DeviceInfo { class, ..test_device() }), Err("display or bridge"));
        }
        kassert_eq!(key.check(&DeviceInfo { prog_if: 1, ..test_device() }), Err("unvalidated class or layout"));
        Ok(())
    }
);

crate::ktest!(
    fn capability_and_msix_page_refusals() {
        use crate::kassert;
        let d = test_device();
        let cap = msix::Capability {
            offset: 0x40,
            control: 64,
            table: msix::Location { bir: 0, offset: 0x1000 },
            pba: msix::Location { bir: 0, offset: 0x4000 },
        };
        let ok = |header, bits, vfs, cap| {
            lumen_vfio::check_capabilities(Layout::Dedicated, header, bits, Ok(vfs), cap, &d.bars).is_ok()
        };
        let flr = 1 << 28;
        kassert!(ok(0x80, flr, true, cap));
        kassert!(!ok(1, flr, true, cap));
        kassert!(!ok(2, flr, true, cap));
        for bits in [0, 1 << 27, u32::MAX] {
            kassert!(!ok(0, bits, true, cap));
        }
        let clean = lumen_vfio::no_vfs(|at| match at {
            0x100 => 0x10010,
            0x110 => 1,
            _ => 0,
        });
        kassert!(!ok(0, flr, clean.map_err(|_| "bad VF capability")?, cap));
        for offset in [8, 0x1180, 0x8000] {
            let bad = msix::Location { bir: 0, offset };
            kassert!(!ok(0, flr, true, msix::Capability { table: bad, ..cap }));
            kassert!(!ok(0, flr, true, msix::Capability { pba: bad, ..cap }));
        }
        kassert!(!ok(0, flr, true, msix::Capability { pba: cap.table, ..cap }));
        Ok(())
    }
);

crate::ktest!(
    fn bar_overlap_refusals() {
        use crate::{kassert, kassert_eq};
        let d = test_device();
        let mut other = DeviceInfo { addr: PciAddr::new(0, 0, 4, 0).unwrap(), ..d };
        kassert_eq!(check_ranges(&d, &[d, other], &[]), Err("BAR overlaps another function"));
        other.bars[0] = Some(Bar::Memory { phys: 0x14000, size: 4096, is_64: false, prefetchable: false });
        kassert_eq!(check_ranges(&d, &[d, other], &[]), Err("BAR overlaps another function"));
        other.bars[0] = Some(Bar::Memory { phys: 0x18000, size: 4096, is_64: false, prefetchable: false });
        let reserved = Entry { base: 0x10000, length: 1, entry_type: EntryType::RESERVED };
        let adjacent = Entry { base: 0xf000, length: 4096, entry_type: EntryType::USABLE };
        kassert!(check_ranges(&d, &[d, other], &[&reserved, &adjacent]).is_ok());
        for entry_type in [
            EntryType::USABLE,
            EntryType::FRAMEBUFFER,
            EntryType::BOOTLOADER_RECLAIMABLE,
            EntryType::ACPI_NVS,
            EntryType::ACPI_RECLAIMABLE,
            EntryType::BAD_MEMORY,
            EntryType::EXECUTABLE_AND_MODULES,
        ] {
            for base in [0xffff, 0x17fff] {
                let bad = Entry { base, length: 2, entry_type };
                kassert_eq!(check_ranges(&d, &[d], &[&reserved, &bad]), Err("BAR overlaps boot memory"));
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn raw_config_writes_are_checked_and_bypass_driver_guards() {
        use super::{Ecam, EcamRegion, Region};
        use crate::{kassert, kassert_eq};
        let mut words = alloc::vec![0u32; 1024];
        let addr = PciAddr::new(0, 0, 0, 0).ok_or("addr")?;
        let virt = lumen_mm::VirtAddr::new(words.as_mut_ptr() as u64).ok_or("address")?;
        let mcfg = EcamRegion::new(0x100000, 0, 0, 0).map_err(|_| "region")?;
        let mut ecam = Ecam { regions: alloc::vec![Region { mcfg, virt }] };
        // Synthetic function with an MSI -> MSI-X capability chain.
        words[0] = 0x00101b36;
        words[1] = (u32::from(lumen_pci::STATUS_CAP_LIST) << 16) | 0x406;
        words[0x34 / 4] = 0x40;
        words[0x40 / 4] = 0x5005;
        words[0x50 / 4] = 0x11;
        // The test maps only one function. Return an absent vendor for
        // the rest of the bus when enumerating its real guard ranges.
        struct One<'a>(&'a mut Ecam);
        impl ConfigSpace for One<'_> {
            fn read(&mut self, addr: PciAddr, at: u16) -> u32 {
                if addr.function_offset() == 0 { self.0.read(addr, at) } else { u32::MAX }
            }
            fn write(&mut self, addr: PciAddr, at: u16, value: u32) {
                assert_eq!(addr.function_offset(), 0);
                self.0.write(addr, at, value)
            }
        }
        let mut caps = lumen_pci::CapList::EMPTY;
        lumen_pci::enumerate(&mut One(&mut ecam), 0, 0..=0, |d| caps = d.caps);
        kassert!(clear_master(&mut ecam, addr));
        kassert_eq!(words[1], 0x402);
        for at in [0x40, 0x50] {
            kassert!(caps.interrupt_cap_at(&mut ecam, addr, at).is_some());
            let value = ecam.read(addr, at) | 0x80000000;
            kassert!(ecam.raw_write(addr, at, value));
            kassert_eq!(ecam.read(addr, at), value);
        }
        for at in [1, 0x41, 4096, u16::MAX] {
            kassert!(!ecam.raw_write(addr, at, 0));
        }
        kassert!(!ecam.raw_write(PciAddr::new(0, 1, 0, 0).unwrap(), 0, 0));
        let offsets = InterruptCaps::new(Some((0x40, 0)), Some(0x50)).ok_or("cap offsets")?;
        let mut filter = lumen_vfio::ConfigFilter::new([0; 6], &[None; 6], offsets);
        kassert_eq!(filter.write(0x3f, &[255; 24], 0), Ok(None));
        let cmd = filter.write(3, &[0, 4, 0], DECODE).map_err(|_| "command")?.ok_or("master write")?;
        kassert!(ecam.raw_write(addr, reg::COMMAND, cmd));
        kassert_eq!(words[1], 0x406);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
struct Failed {
    flr: bool,
}
#[cfg(feature = "ktest")]
impl Function for Failed {
    fn stop_dma(&mut self) -> bool {
        true
    }
    fn disable_irqs(&mut self) -> bool {
        true
    }
    fn flr(&mut self) -> bool {
        self.flr
    }
    fn restore_bars(&mut self) -> bool {
        false
    }
    fn enable_memory(&mut self) -> bool {
        true
    }
}

crate::ktest!(
    fn failed_flr_quarantines_and_keeps_frames() {
        // A deliberate one-page leak, charged to the fake device so the
        // single boot slot stays available to other tests in either order.
        let owner = dma::DmaOwner::Device(PciAddr::new(0, 0x80, 31, 4).ok_or("addr")?);
        let mut run = DmaRun::alloc(1, dma::DmaLimit::Below4G, owner).map_err(|_| "test block")?;
        let frame = lumen_mm::PhysFrame::from_u64(run.phys()).ok_or("frame")?;
        run.device_done(); // The fake sees no address. An ordinary drop would free the page.
        static DEVICE: DeviceInfo = test_device();
        if !matches!(*BLOCK.lock(), Block::Missing) || CLAIMS.lock().iter().any(Option::is_some) {
            return Err("test requires a boot without PCI passthrough");
        }
        *BLOCK.lock() = Block::Free(run);
        CLAIMS.lock()[3] = Some(Claim {
            info: &DEVICE,
            state: Release::Free,
            hardware: None,
            vectors: [0; VECTORS],
            claims: 1,
            releases: 0,
            open: false,
            releasing: false,
            bound: 0,
            user_maps: 0,
            shadow: None,
        });
        let result = (|| {
            let lease = Lease::take().map_err(|_| "take block")?;
            let group = Group::open(3).map_err(|_| "open group")?;
            let state = Release::run(&mut Failed { flr: false });
            crate::kassert_eq!(state, Release::Quarantined("FLR"));
            finish_release(3, state, None);
            crate::kassert!(!lease.valid());
            crate::kassert_eq!(Lease::take().err(), Some(errno::EIO));
            drop(group);
            drop(lease);
            crate::kassert_eq!(Lease::take().err(), Some(errno::EIO));
            crate::kassert_eq!(Group::open(3).err(), Some(lumen_vfs::VfsError::Io));
            crate::kassert!(matches!(*BLOCK.lock(), Block::Leaked));
            Ok(())
        })();
        CLAIMS.lock()[3] = None;
        let block = core::mem::replace(&mut *BLOCK.lock(), Block::Missing);
        drop(block);
        result?;
        crate::kassert!(crate::mm::frame::is_allocated(frame));
        Ok(())
    }
);

#[cfg(feature = "ktest")]
struct Fake {
    words: [u32; 128],
    addr: PciAddr,
    writes: usize,
}
#[cfg(feature = "ktest")]
impl ConfigSpace for Fake {
    fn read(&mut self, addr: PciAddr, at: u16) -> u32 {
        if addr == self.addr { self.words[usize::from(at / 4)] } else { u32::MAX }
    }
    fn write(&mut self, _: PciAddr, at: u16, value: u32) {
        self.writes += 1;
        self.words[usize::from(at / 4)] = value;
    }
}
#[cfg(feature = "ktest")]
fn test_model(d: &DeviceInfo) -> &'static Model {
    Selection { addr: d.addr, id: (d.vendor, d.device) }.check(d).expect("test model")
}

#[cfg(feature = "ktest")]
fn fake_config() -> (DeviceInfo, Fake) {
    let mut d = test_device();
    let mut e = Fake { words: [0; 128], addr: d.addr, writes: 0 };
    e.words[0] = 0x00101b36;
    e.words[1] = (u32::from(lumen_pci::STATUS_CAP_LIST) << 16) | 0x406;
    e.words[0x10 / 4] = 0x10004;
    e.words[0x34 / 4] = 0x40;
    e.words[0x40 / 4] = 0x5010;
    e.words[0x44 / 4] = 1 << 28;
    e.words[0x50 / 4] = 0x406011; // MSI-X followed by MSI.
    e.words[0x60 / 4] = 0x800005;
    e.words[0x54 / 4] = 0x2000;
    e.words[0x58 / 4] = 0x3000;
    lumen_pci::enumerate(&mut e, 0, 0..=0, |info| d.caps = info.caps);
    e.writes = 0;
    (d, e)
}

#[cfg(feature = "ktest")]
fn ax211_config() -> (DeviceInfo, Fake) {
    let (mut d, mut e) = fake_config();
    d.addr = PciAddr::new(0, 0, 0x14, 3).unwrap();
    d.vendor = 0x8086;
    d.device = 0x7a70;
    d.class = 2;
    d.subclass = 0x80;
    d.prog_if = 0;
    d.revision = 0x11;
    d.subsystem = (0x8086, 0x94);
    d.irq_pin = 4;
    d.bars[0] = Some(Bar::Memory { phys: 0x10000, size: 0x4000, is_64: true, prefetchable: false });
    e.addr = d.addr;
    e.words[0] = 0x7a708086;
    e.words[1] = (u32::from(lumen_pci::STATUS_CAP_LIST) << 16) | 0x406;
    e.words[0x08 / 4] = 0x02800011;
    e.words[0x2c / 4] = 0x00948086;
    e.words[0x3c / 4] = 4 << 8;
    e.words[0x50 / 4] = 0xf6011;
    (d, e)
}

crate::ktest!(
    fn mixed_msix_claim() {
        use super::SlotState;
        use crate::{kassert, kassert_eq};

        let (d, mut e) = ax211_config();
        let model = test_model(&d);
        let stop = |e: &mut Fake, addr| {
            e.write_command(addr, DECODE);
            true
        };
        let free = SlotState::Free { declined_by: None };
        let baseline = e.words;
        let mut slot = free.clone();
        let (snapshot, result) = Hardware::prepare(&d, model, &mut e, stop);
        let result = reserve(0, &mut slot, result);
        kassert!(matches!(result, Ok(Prepared::Ready(hw)) if hw.msix.table_size() == 16 && hw.model == model));
        kassert_eq!(slot, SlotState::Passthrough(0));
        kassert_eq!(e.writes, 1);
        let line = |snapshot, result| alloc::format!("{}", Summary { addr: d.addr, snapshot, result });
        kassert_eq!(
            line(snapshot, Ok(())),
            "layout 0000:00:14.3 8086:7a70 class=0280:00 rev=11 sub=8086:0094 bar0=0x4000 64 np \
             msix_entries=16 msix_table=0:0x2000 msix_pba=0:0x3000 claim=ok"
        );
        kassert_eq!(
            line(Snapshot::enumerated(&d), Err(Refused("already claimed"))),
            "layout 0000:00:14.3 8086:7a70 class=0280:00 rev=11 sub=8086:0094 boot_bar0=0x4000 64 np \
             msix_entries=unknown msix_table=unknown msix_pba=unknown claim=refused:already claimed"
        );
        kassert_eq!(
            line(Snapshot::default(), Err(Refused("no such BDF"))),
            "layout 0000:00:14.3 unknown class=unknown rev=unknown sub=unknown bar0=unknown \
             msix_entries=unknown msix_table=unknown msix_pba=unknown claim=refused:no such BDF"
        );

        for (at, value, reason) in [
            (0, 0x7a718086, "identity mismatch"),
            (8, 0x02800010, "identity mismatch"),
            (8, 0x02000011, "identity mismatch"),
            (0x0c, 0x00010000, "not a type-0 header"),
            (0x2c, 0x00958086, "identity mismatch"),
            (0x10, 0x1000c, "BAR changed"),
            (0x18, 0x20000, "BAR changed"),
            (0x40, 0x5001, "no PCIe capability"),
            (0x44, 0, "no FLR"),
            (0x60, 0x800001, "invalid MSI capability"),
            (0x50, 0x76011, "unexpected MSI-X layout"),
            (0x54, 0x1000, "unexpected MSI-X layout"),
            (0x54, 0x2002, "unexpected MSI-X layout"),
            (0x58, 0x3007, "unexpected MSI-X layout"),
            (0x58, 0, "unexpected MSI-X layout"),
        ] {
            let mut slot = free.clone();
            e.words = baseline;
            e.words[at / 4] = value;
            e.writes = 0;
            let (snapshot, result) = Hardware::prepare(&d, model, &mut e, stop);
            let refused = reserve(0, &mut slot, result);
            kassert_eq!(refused.err(), Some(reason));
            kassert_eq!(e.writes, 0);
            kassert_eq!(slot, free);
            if at == 0x0c {
                kassert!(line(snapshot, Err(Refused(reason))).contains(" sub=unknown "));
            }
            if reason == "BAR changed" {
                kassert!(line(snapshot, Err(Refused(reason))).contains(" boot_bar0=0x4000 64 np "));
            }
            if at == 0x50 {
                kassert_eq!(
                    line(snapshot, Err(Refused(reason))),
                    "layout 0000:00:14.3 8086:7a70 class=0280:00 rev=11 sub=8086:0094 boot_bar0=0x4000 64 np \
                     msix_entries=8 msix_table=0:0x2000 msix_pba=0:0x3000 claim=refused:unexpected MSI-X layout"
                );
            }
            // A change after the first write may never return to native probing.
            e.words = baseline;
            let (snapshot, result) = Hardware::prepare(&d, model, &mut e, |e, addr| {
                stop(e, addr);
                e.words[at / 4] = value;
                true
            });
            let result = reserve(0, &mut slot, result);
            kassert!(matches!(result, Ok(Prepared::Quarantined(why)) if why == reason));
            kassert_eq!(slot, SlotState::Passthrough(0));
            kassert_eq!(e.writes, 1);
            if at == 0x54 {
                kassert_eq!(snapshot.table, Some(msix::Location::from_dword(value)));
                kassert!(
                    line(snapshot, Err(Quarantined(reason))).ends_with("claim=quarantined:unexpected MSI-X layout")
                );
            }
        }
        for (at, value) in [(0x0c, 0x00800000), (0x44, (1 << 28) | 1), (0x50, 0x400f6011)] {
            e.words = baseline;
            let (_, result) = Hardware::prepare(&d, model, &mut e, |e, addr| {
                stop(e, addr);
                e.words[at / 4] = value;
                true
            });
            kassert!(matches!(result, Err(Quarantined("configuration changed"))));
        }
        for at in [0, 8, 0x0c, 0x10, 0x2c, 0x40, 0x50, 0x54, 0x58, 0x60] {
            e.words = baseline;
            e.words[at / 4] = u32::MAX;
            e.writes = 0;
            let (snapshot, result) = Hardware::prepare(&d, model, &mut e, stop);
            kassert!(matches!(result, Err(Quarantined(_))));
            kassert_eq!(e.writes, 1);
            if at == 0x0c {
                kassert!(matches!(result, Err(Quarantined("unreadable header"))));
                kassert_eq!(snapshot.subsystem, None);
            }
            if at == 0x58 {
                kassert_eq!(snapshot.pba, None);
                kassert_eq!(snapshot.table, Some(msix::Location { bir: 0, offset: 0x2000 }));
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn unreadable_command_still_disables_dma_and_quarantines() {
        use super::{Binding, Ecam, EcamRegion, Region, SlotState};
        use crate::{kassert, kassert_eq};
        let (mut d, mut fake) = fake_config();
        // Only function zero is backed by the synthetic ECAM page.
        d.addr = PciAddr::new(0, 0, 0, 0).ok_or("addr")?;
        fake.words[1] = u32::MAX;
        let mut words = alloc::vec![0u32; 1024];
        words[..fake.words.len()].copy_from_slice(&fake.words);
        let virt = lumen_mm::VirtAddr::new(words.as_mut_ptr() as u64).ok_or("address")?;
        let mcfg = EcamRegion::new(0x100000, 0, 0, 0).map_err(|_| "region")?;
        let mut e = Ecam { regions: alloc::vec![Region { mcfg, virt }] };
        let (_, result) = Hardware::prepare(&d, test_model(&d), &mut e, clear_master);
        kassert_eq!(words[1], 0);
        let mut slot = SlotState::Free { declined_by: None };
        kassert!(matches!(reserve(1, &mut slot, result), Ok(Prepared::Quarantined("bus master"))));
        kassert_eq!(slot.binding(), Binding::Passthrough(1));
        Ok(())
    }
);

crate::ktest!(
    fn inspection_faults_keep_the_passthrough_binding() {
        use super::{Binding, SlotState};
        use crate::{kassert, kassert_eq};
        let (d, mut e) = fake_config();
        let baseline = e.words;
        for (next, reason) in [(0, "no PCIe capability"), (0x10, "no MSI-X capability")] {
            let mut missing = d;
            e.words = baseline;
            e.words[1] |= u32::from(lumen_pci::STATUS_CAP_LIST) << 16;
            e.words[0x40 / 4] = next;
            lumen_pci::enumerate(&mut e, 0, 0..=0, |info| missing.caps = info.caps);
            let (_, result) = Hardware::prepare(&missing, test_model(&missing), &mut e, |_, _| {
                panic!("absent capability wrote config")
            });
            kassert!(matches!(result, Err(Refused(why)) if why == reason));
        }
        e.words = baseline;
        let free = SlotState::Free { declined_by: None };
        let mut slot = free.clone();
        e.words[0x44 / 4] = 0;
        let (_, refused) = Hardware::prepare(&d, test_model(&d), &mut e, |_, _| panic!("policy refusal wrote config"));
        kassert!(matches!(reserve(0, &mut slot, refused), Err("no FLR")));
        kassert_eq!(slot, free);
        for (offset, value, why) in [
            (0x44, u32::MAX, "unreadable PCIe capability"),
            (0x50, u32::MAX, "unreadable MSI-X capability"),
            (0x54, u32::MAX, "unreadable MSI-X capability"),
            (0x58, u32::MAX, "unreadable MSI-X capability"),
            (0x60, u32::MAX, "unreadable MSI capability"),
            (0x60, 0x1800005, "configuration changed"),
            (0x100, u32::MAX, "unreadable extended capability"),
            (0x10, u32::MAX, "unreadable BAR"),
            (0x10, 0x18004, "BAR changed"),
            (0x14, 1, "BAR changed"),
            (0x44, 0, "no FLR"),
        ] {
            e.words = baseline;
            let mut slot = free.clone();
            let (_, result) = Hardware::prepare(&d, test_model(&d), &mut e, |e, addr| {
                e.write_command(addr, DECODE);
                e.words[offset / 4] = value;
                true
            });
            kassert_eq!(e.words[1], u32::from(DECODE));
            kassert!(matches!(reserve(2, &mut slot, result), Ok(Prepared::Quarantined(reason)) if reason == why));
            kassert_eq!(slot.binding(), Binding::Passthrough(2));
        }
        e.words = baseline;
        e.words[0x44 / 4] = u32::MAX;
        let (_, failed) = Hardware::prepare(&d, test_model(&d), &mut e, |e, addr| {
            e.write_command(addr, DECODE);
            true
        });
        kassert!(matches!(failed, Err(Quarantined("unreadable PCIe capability"))));
        kassert_eq!(e.words[1], u32::from(DECODE));
        Ok(())
    }
);

#[cfg(feature = "ktest")]
fn report_claim(state: Release) -> Claim {
    static DEVICE: DeviceInfo = DeviceInfo { addr: PciAddr::new(0xffff, 0, 5, 0).unwrap(), ..test_device() };
    Claim {
        info: &DEVICE,
        state,
        hardware: None,
        vectors: [0; VECTORS],
        claims: 0,
        releases: 0,
        open: false,
        releasing: false,
        bound: 0,
        user_maps: 0,
        shadow: None,
    }
}

crate::ktest!(
    fn mixed_msix_record() {
        use crate::{kassert, kassert_eq, klog};
        use alloc::string::String;

        let (d, mut e) = ax211_config();
        let key = Selection { addr: d.addr, id: (d.vendor, d.device) };
        let (snapshot, result) = Hardware::inspect(&d, test_model(&d), &mut e);
        result.map_err(|_| "inspect")?;
        let state = Release::Quarantined("FLR");
        let saved = core::mem::replace(&mut *INSPECTED.lock(), [None; GROUPS]);
        let prior = CLAIMS.lock()[3].replace(report_claim(state));
        let checked = (|| {
            // Count only complete lines written since the previous check, even
            // if boot logged the same refusal or the ring has wrapped.
            let mut log = alloc::vec![0; klog::RING_BYTES];
            let (_, mut mark) = klog::with_line_lock(|| klog::copy_recent(&mut []));
            let mut check_warnings = |expected: Option<Summary>| {
                let (n, written) = klog::with_line_lock(|| klog::copy_recent(&mut log));
                let start = n.checked_sub((written - mark) as usize).ok_or("lost log lines")?;
                mark = written;
                let text = core::str::from_utf8(&log[start..n]).map_err(|_| "log encoding")?;
                let mut warnings = text.lines().filter_map(|line| line.split_once("WARN  passthrough: ").map(|p| p.1));
                let expected = expected.map(|summary| alloc::format!("{summary}"));
                kassert_eq!(warnings.next(), expected.as_deref());
                kassert_eq!(warnings.count(), 0);
                Ok(())
            };
            // Neither BDF exists. Exercise the real store and WARN without touching PCI.
            kassert_eq!(select(0, "ffff:00:14.3@8086:7a70"), Ok(()));
            let refused = INSPECTED.lock()[0].ok_or("missing refusal")?;
            kassert_eq!(refused.result, Err(Refused("no such BDF")));
            check_warnings(Some(refused))?;
            let nvme = "ffff:00:05.0@1b36:0010";
            kassert_eq!(select(1, nvme), Err("no such BDF"));
            let dedicated = Selection::parse(1, nvme).ok_or("NVMe selection")?;
            kassert_eq!(publish(1, dedicated, Snapshot::default(), Ok(state)), Ok(()));
            publish(2, key, snapshot, Ok(Release::Free))?;
            publish(3, key, snapshot, Ok(state))?;
            check_warnings(None)?;
            let slots = *INSPECTED.lock();
            kassert!(slots[1].is_none());
            kassert_eq!(slots[2].ok_or("missing success")?.result, Ok(()));
            kassert_eq!(slots[3].ok_or("missing quarantine")?.result, Err(Quarantined("FLR")));

            let mut shell = String::new();
            shell_report(&mut shell).map_err(|_| "shell report")?;
            let mut lines = shell.lines();
            kassert_eq!(lines.next(), Some(alloc::format!("{refused}").as_str()));
            kassert!(lines.next().is_some_and(|line| line.ends_with(" claim=ok")));
            let quarantine = lines.next().ok_or("missing quarantine")?;
            kassert!(quarantine.ends_with(" claim=quarantined:FLR") && !quarantine.contains("claim=ok"));
            kassert!(
                lines.next().is_some_and(|line| line.starts_with("noiommu-3 ffff:00:05.0 state=quarantined:FLR "))
            );
            Ok(())
        })();
        CLAIMS.lock()[3] = prior;
        *INSPECTED.lock() = saved;
        checked
    }
);

crate::ktest!(
    fn quarantine_reports_the_reset_failure() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{DevId, FileSystem};
        // No ECAM mapping for this made-up segment. Read through the same
        // procfs inode and Binding display used by the shell.
        let fs = crate::vfs::procfs::Procfs::new(DevId::makedev(0, 140));
        let status =
            fs.root_inode().lookup(b"lumen").and_then(|dir| dir.lookup(b"passthrough")).map_err(|_| "status")?;
        for header in [0, 0x80000005, 0xffff0011, u32::MAX] {
            kassert_eq!(flag(msix_enabled(header)), "unknown");
        }
        kassert_eq!(flag(msix_enabled(0x80000011)), "1");
        kassert_eq!(flag(msix_enabled(0x11)), "0");
        kassert_eq!(flag(register_bit(u16::MAX, command::BUS_MASTER)), "unknown");
        for (flr, why) in [(false, "FLR"), (true, "BAR restore")] {
            let state = Release::run(&mut Failed { flr });
            let prior = CLAIMS.lock()[3].replace(report_claim(state));
            let mut bytes = [0; 1024];
            let result = status.read_at(0, &mut bytes);
            let driver = alloc::format!("{}", super::Binding::Passthrough(3));
            CLAIMS.lock()[3] = prior;
            let n = result.map_err(|_| "read status")?;
            let line = core::str::from_utf8(&bytes[..n]).map_err(|_| "status encoding")?;
            kassert!(line.starts_with(&alloc::format!(
                "noiommu-3 ffff:00:05.0 state=quarantined:{why} bus_master=unknown msix=unknown unmasked=unknown "
            )));
            kassert_eq!(driver, alloc::format!("passthrough (quarantined: {why})"));
        }
        Ok(())
    }
);

crate::ktest!(
    fn boot_vectors_register_eight_distinct_handlers() {
        use crate::{kassert, kassert_eq};
        let claimed: [bool; 256] = core::array::from_fn(|v| idt::msi_claimed(v as u8));
        let mut vectors = [0; VECTORS];
        claim_vectors(3, &mut vectors).map_err(|_| "out of vectors")?;
        kassert_eq!(vectors.len(), 8);
        for (i, &v) in vectors.iter().enumerate() {
            kassert!(!claimed[usize::from(v)]);
            kassert!(!vectors[..i].contains(&v));
            // msi_claimed looks up the installed handler in MSI_HANDLERS.
            kassert!(idt::msi_claimed(v));
        }
        Ok(())
    }
);

fn sample_table(group: usize, table: &super::msix::Table) -> Option<usize> {
    // Release announces itself under this lock before it can turn decoding off.
    let claims = CLAIMS.lock();
    let c = claims[group]?;
    if c.releasing || c.state.keeps_block() {
        return None;
    }
    table.unmasked()
}

pub fn groups() -> [bool; GROUPS] {
    if matches!(*BLOCK.lock(), Block::Missing) {
        return [false; GROUPS];
    }
    CLAIMS.lock().map(|c| c.is_some())
}

/// A unique open of a claimed group. The release worker retains this
/// ownership until the final hardware readback.
pub struct Group(usize);

impl Group {
    pub fn open(index: usize) -> Result<Self, lumen_vfs::VfsError> {
        use lumen_vfs::VfsError;
        let mut claims = CLAIMS.lock();
        let claim = claims.get_mut(index).and_then(Option::as_mut).ok_or(VfsError::NoDev)?;
        if claim.state.keeps_block() {
            return Err(VfsError::Io);
        }
        if claim.open {
            return Err(VfsError::Busy);
        }
        claim.user_maps = 0;
        claim.open = true;
        Ok(Self(index))
    }

    pub fn addr(&self) -> PciAddr {
        CLAIMS.lock()[self.0].unwrap().info.addr
    }

    /// Only the exclusive holder of the group's live attachment can start.
    /// The worker consumes that reservation through the final reset readback.
    pub(crate) fn start(token: crate::vfs::vfio::SessionToken) -> Result<Device, u32> {
        let group = token.claim().0;
        let c = CLAIMS.lock()[group].unwrap();
        if c.state.keeps_block() {
            return Err(errno::EIO);
        }
        let hw = c.hardware.ok_or(errno::EIO)?;
        // SAFETY: the exclusive token outlives the previous session and
        // its final shootdown. The claim keeps the same real MSI-X layout.
        let shadow = unsafe { prepare_shadow(hw.msix, c.shadow) }?;
        if c.shadow.is_none() {
            let frame = *shadow.frame.lock();
            CLAIMS.lock()[group].as_mut().unwrap().shadow = Some(frame);
        }
        let apic = u8::try_from(crate::smp::online_lapic_id(0).ok_or(errno::EIO)?).map_err(|_| errno::EIO)?;
        let session = Arc::new(Session {
            group,
            hw,
            shadow,
            messages: c.vectors.map(|v| msix::Message::fixed(apic, v)),
            update: SleepMutex::new(()),
            irq: SpinLock::new(Interrupts {
                routing: Routing::Verified(None),
                filter: ConfigFilter::new(hw.bars, &hw.info.bars, hw.interrupts),
            }),
            closing: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            release: sched::WaitQueue::new(),
            worker: SpinLock::new(None),
        });
        let seen = core::array::from_fn(|i| PENDING[group][i].load(Ordering::Acquire));
        let irq = session.clone();
        let name = ["vfio-irq/0", "vfio-irq/1", "vfio-irq/2", "vfio-irq/3"][group];
        let worker = sched::spawn(name, move || irq.deliver(seen)).map_err(|_| errno::ENOMEM)?;
        *session.worker.lock() = Some(worker);
        let owner = session.clone();
        // A failed spawn drops its closure before returning. Keep the
        // reservation here too until the IRQ worker has been joined.
        let reservation = Arc::new(token);
        let token = reservation.clone();
        match sched::spawn("vfio-release", move || {
            owner.release.wait_until(|| owner.closing.load(Ordering::Acquire));
            owner.reset();
            drop(token);
        }) {
            Ok(handle) => drop(handle),
            Err(_) => {
                session.join();
                return Err(errno::ENOMEM);
            }
        }
        Ok(Device(session))
    }
}

crate::ktest!(
    fn bar_maps_reset_on_reopen() {
        use crate::kassert_eq;
        let prior = CLAIMS.lock()[3].replace(report_claim(Release::Free));
        let result = (|| {
            let first = Group::open(3).map_err(|_| "open")?;
            CLAIMS.lock()[3].as_mut().ok_or("claim")?.user_maps = 2;
            kassert_eq!(Group::open(3).err(), Some(lumen_vfs::VfsError::Busy));
            let maps = CLAIMS.lock()[3].ok_or("claim")?.user_maps;
            kassert_eq!(maps, 2);
            drop(first);
            let _second = Group::open(3).map_err(|_| "reopen")?;
            let maps = CLAIMS.lock()[3].ok_or("claim")?.user_maps;
            kassert_eq!(maps, 0);
            Ok(())
        })();
        CLAIMS.lock()[3] = prior;
        result
    }
);

impl Drop for Group {
    fn drop(&mut self) {
        CLAIMS.lock()[self.0].as_mut().unwrap().open = false;
    }
}

/// A container's exclusive lease. A quarantined run remains allocated even
/// after this token and all of the container's mappings go away.
pub struct Lease {
    phys: u64,
    len: u64,
}
impl Lease {
    pub fn extent(&self) -> (u64, u64) {
        (self.phys, self.len)
    }

    pub fn take() -> Result<Self, u32> {
        let (lease, ptr) = {
            let mut block = BLOCK.lock();
            match &*block {
                Block::Free(_) => {}
                Block::Held(_) => return Err(errno::EBUSY),
                _ => return Err(errno::EIO),
            }
            let Block::Free(run) = core::mem::replace(&mut *block, Block::Missing) else { unreachable!() };
            let lease = Self { phys: run.phys(), len: run.len() as u64 };
            let ptr = run.as_mut_ptr();
            *block = Block::Held(run);
            (lease, ptr)
        };
        // SAFETY: the boot allocation is permanently reserved. A Free block
        // has no aliases in userspace and all previous resets have completed.
        unsafe { ptr.write_bytes(0, lease.len as usize) };
        Ok(lease)
    }
    pub fn valid(&self) -> bool {
        matches!(*BLOCK.lock(), Block::Held(_))
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let (ptr, len) = {
            let block = BLOCK.lock();
            let Block::Held(run) = &*block else { return }; // Quarantine keeps the frames.
            (run.as_mut_ptr(), run.len())
        };
        debug_assert_eq!(len as u64, self.len);
        debug_assert_eq!(crate::arch::irq::depth(), 0, "DMA wipe under a spin lock");
        // SAFETY: the last lease reference outlives all mappings and
        // resets. Held excludes another take until this entire run is clear.
        unsafe { ptr.write_bytes(0, len) };
        let mut block = BLOCK.lock();
        if matches!(*block, Block::Held(_))
            && let Block::Held(run) = core::mem::replace(&mut *block, Block::Missing)
        {
            *block = Block::Free(run);
        }
    }
}

crate::ktest!(
    fn unset_after_container_close_wipes_unlocked() {
        use crate::{kassert, kassert_eq, linux::process, vfs::vfio::File};
        use lumen_vfio::abi::{NOIOMMU, SET_CONTAINER, SET_IOMMU, UNSET_CONTAINER};

        with_test_block(|| {
            CLAIMS.lock()[3] = Some(report_claim(Release::Free));
            let result = process::in_test_process(|_| -> crate::ktest::TestResult {
                let group = File::open(Some(3)).map_err(|_| "group")?;
                let container = File::open(None).map_err(|_| "container")?;
                let file = process::KernelFile::vfio_device(container).map_err(|_| "description")?;
                let fd = process::install_current_fd(file, false).map_err(|_| "install")?;
                let arg = process::KTEST_USER_VA;
                crate::user::copy_to_user(arg, &fd.to_le_bytes()).map_err(|_| "container fd")?;
                kassert_eq!(group.ioctl(SET_CONTAINER, arg), Ok(0));
                let container = process::current_io_file(fd).and_then(|f| f.vfio()).ok_or("fd")?;
                kassert_eq!(container.ioctl(SET_IOMMU, NOIOMMU), Ok(0));
                drop(container);
                process::close_current_fd(fd).map_err(|_| "close container")?;
                {
                    let block = BLOCK.lock();
                    let Block::Held(run) = &*block else { return Err("released before detach") };
                    // SAFETY: CPU-only fixture, no device or mappings, held by this group alone.
                    unsafe { run.as_mut_ptr().write_bytes(0xa5, run.len()) };
                }
                // Lease::drop asserts zero IRQ-off depth at the wipe itself.
                kassert_eq!(group.ioctl(UNSET_CONTAINER, 0), Ok(0));
                let block = BLOCK.lock();
                let Block::Free(run) = &*block else { return Err("still held after detach") };
                // SAFETY: BLOCK protects the initialized fixture from reuse until the check finishes.
                let bytes = unsafe { core::slice::from_raw_parts(run.as_mut_ptr(), run.len()) };
                kassert!(bytes.iter().all(|&b| b == 0));
                Ok(())
            });
            CLAIMS.lock()[3] = None;
            result?
        })
    }
);

crate::ktest!(
    fn dma_release_zeroes() {
        with_test_block(|| {
            let lease = Lease::take().map_err(|_| "lease")?;
            let (ptr, len) = {
                let block = BLOCK.lock();
                let Block::Held(run) = &*block else { return Err("not held") };
                (run.as_mut_ptr(), run.len())
            };
            // SAFETY: exclusive CPU-only test lease, no device or mappings.
            unsafe { ptr.write_bytes(0xa5, len) };
            drop(lease);
            let block = BLOCK.lock();
            let Block::Free(run) = &*block else { return Err("not returned") };
            crate::kassert_eq!((run.as_mut_ptr(), run.len()), (ptr, len));
            // SAFETY: the fixture owns the initialized run, still under
            // BLOCK. Inspect before a second take could hide a missed wipe.
            let bytes = unsafe { core::slice::from_raw_parts(ptr, len) };
            crate::kassert!(bytes.iter().all(|&byte| byte == 0));
            Ok(())
        })
    }
);

type Bindings = irq::Active<Arc<EventFd>>;
type Update = irq::Prepared<Arc<EventFd>>;
enum Routing {
    Verified(Option<Bindings>),
    Unverified,
}

impl Routing {
    fn active(&self) -> Result<Option<&Bindings>, u32> {
        match self {
            Self::Verified(active) => Ok(active.as_ref()),
            Self::Unverified => Err(errno::EIO),
        }
    }

    fn msix(&mut self, table: &impl irq::MsixTable, change: Option<Update>) -> Result<(), u32> {
        let result = match (self.active()?, &change) {
            (None, Some(next)) => irq::enable_msix(table, next.active()),
            (Some(old), Some(next)) => irq::rebind_msix(table, old, next),
            (Some(old), None) => irq::disable_msix(table, old),
            (None, None) => return Ok(()),
        };
        self.publish(result, change)
    }

    fn publish(&mut self, result: Result<(), irq::UpdateError>, change: Option<Update>) -> Result<(), u32> {
        match result {
            Ok(()) => {
                *self = Self::Verified(change.map(Update::into_active));
                Ok(())
            }
            Err(irq::UpdateError::Reverted) => Err(errno::EIO),
            Err(irq::UpdateError::Unverified) => {
                *self = Self::Unverified;
                Err(errno::EIO)
            }
        }
    }
}

struct Interrupts {
    routing: Routing,
    filter: ConfigFilter,
}

struct Shadow {
    frame: SpinLock<PhysFrame>,
    #[cfg(feature = "ktest")]
    probe: Option<ShadowProbe>,
}

/// Start a session with zeroed shadow pages in table-first order.
///
/// # Safety
/// A reused run must cover the same rounded spans and be exclusively
/// owned, with no remaining translations from an earlier session.
unsafe fn prepare_shadow(cap: msix::Capability, previous: Option<PhysFrame>) -> Result<Shadow, u32> {
    let len = abi::shadow_regions(cap).iter().map(|r| r.2).sum::<u64>();
    let frame = match previous {
        Some(frame) => frame,
        None => mm::frame::alloc_contiguous((len / abi::PAGE) as usize, 1).ok_or(errno::ENOMEM)?,
    };
    // SAFETY: fresh allocator RAM or the caller's exclusive run, both
    // contiguous and covered by the direct map for all len bytes.
    unsafe { mm::phys_to_virt(frame.start()).as_mut_ptr::<u8>().write_bytes(0, len as usize) };
    Ok(Shadow {
        frame: SpinLock::new(frame),
        #[cfg(feature = "ktest")]
        probe: None,
    })
}

struct Session {
    group: usize,
    hw: Hardware<'static>,
    shadow: Shadow,
    messages: [msix::Message; VECTORS],
    update: SleepMutex<()>,
    irq: SpinLock<Interrupts>,
    closing: AtomicBool,
    release: sched::WaitQueue,
    stop: AtomicBool,
    worker: SpinLock<Option<sched::JoinHandle>>,
}

/// Only descriptions and device VMAs own a Device. Worker references
/// point at its inner session so they cannot delay the last-use notification.
pub struct Device(Arc<Session>);
impl Drop for Device {
    fn drop(&mut self) {
        CLAIMS.lock()[self.0.group].as_mut().unwrap().releasing = true;
        self.0.closing.store(true, Ordering::Release);
        self.0.release.wake_all();
    }
}

crate::ktest!(
    fn pending_interrupts_follow_rebind() {
        use crate::kassert_eq;
        // Seed an active route without touching ECAM, then run rebinds
        // through the production adapter down to the RAM-backed entries.
        use irq::MsixTable;
        if CLAIMS.lock()[3].is_some() {
            return Err("test requires idle group");
        }
        let (d, mut e) = fake_config();
        let hw = Hardware::inspect(&d, test_model(&d), &mut e).1.map_err(|_| "inspect")?;
        let table = Table {
            hw: &hw,
            messages: &[msix::Message::fixed(0, 64); VECTORS],
            hardware: super::msix::Table::ram(hw.msix),
        };
        kassert_eq!(table.entry_count(), hw.msix.table_size());
        crate::kassert!(table.mask(0, false) && table.mask(1, false));
        let events = [EventFd::new(0, false), EventFd::new(0, false), EventFd::new(0, false)];
        let caps = InterruptCaps::new(None, Some(0x50)).ok_or("caps")?;
        let irq = SpinLock::new(Interrupts {
            routing: Routing::Verified(None),
            filter: ConfigFilter::new([0; 6], &[None; 6], caps),
        });
        let bind = |fds: &[i32]| {
            let r = irq::SetIrqs {
                argsz: 28,
                flags: irq::DATA_EVENTFD | irq::TRIGGER,
                index: irq::MSIX,
                start: 0,
                count: fds.len() as u32,
            };
            let payload: alloc::vec::Vec<u8> = fds.iter().flat_map(|fd| fd.to_le_bytes()).collect();
            let mut state = irq.lock();
            let next = r
                .prepare(2, state.routing.active()?.cloned(), &payload, |n| {
                    events.get(n as usize).cloned().ok_or(irq::Error::BadFd)
                })
                .map_err(|_| errno::EBADF)?
                .ok_or(errno::EINVAL)?;
            if state.routing.active()?.is_none() {
                state.routing = Routing::Verified(Some(next.into_active()));
                return Ok(());
            }
            state.routing.msix(&table, Some(next))
        };
        let mut seen = core::array::from_fn(|i| PENDING[3][i].load(Ordering::Acquire));
        let mut check = || {
            interrupt::<3, 0>();
            interrupt::<3, 1>();
            interrupt::<3, 1>();
            deliver_pending(3, &irq, &mut seen);
            crate::kassert_eq!(events[0].read_u64(true), Err(errno::EAGAIN));
            crate::kassert_eq!(events[1].read_u64(true), Ok(2));
            crate::kassert_eq!(events[2].read_u64(true), Ok(1));
            Ok(())
        };
        kassert_eq!(bind(&[0, 1]), Ok(()));
        kassert_eq!(bind(&[2]), Ok(()));
        check()?;
        kassert_eq!(bind(&[0, 99]), Err(errno::EBADF));
        check()?;
        table.hardware.fail_unmasks(1);
        kassert_eq!(bind(&[0]), Err(errno::EIO));
        check()?;
        kassert_eq!(table.hardware.unmasked(), Some(2));
        table.hardware.fail_unmasks(2);
        kassert_eq!(bind(&[0]), Err(errno::EIO));
        kassert_eq!(bind(&[0]), Err(errno::EIO));
        Ok(())
    }
);

fn deliver_pending(group: usize, irq: &SpinLock<Interrupts>, seen: &mut [u64; VECTORS]) {
    for (i, last) in seen.iter_mut().enumerate() {
        let count = PENDING[group][i].load(Ordering::Acquire);
        let delta = count.wrapping_sub(*last);
        if delta == 0 {
            continue;
        }
        *last = count;
        let event = irq.lock().routing.active().ok().flatten().and_then(|a| a.bindings()[i].clone());
        if let Some(event) = event {
            event.signal(delta);
        }
    }
}

impl Session {
    fn deliver(&self, mut seen: [u64; VECTORS]) {
        let bell = &BELLS[self.group];
        loop {
            let rings = bell.rings();
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            deliver_pending(self.group, &self.irq, &mut seen);
            let _ = bell.wait_after(rings, u64::MAX);
        }
    }
    fn join(&self) {
        let handle = self.worker.lock().take();
        if let Some(handle) = handle {
            self.stop.store(true, Ordering::Release);
            BELLS[self.group].ring();
            handle.join();
        }
    }

    fn reset(&self) {
        let mut reset = Reset { session: self, hw: self.hw };
        let result = Release::run(&mut reset);
        // Release stops at a failed COMMAND readback. Retire the software
        // handler even in that case, without attempting another reset.
        self.join();
        finish_release(self.group, result, Some(reset.hw));
    }
}

fn finish_release(group: usize, result: Release, hardware: Option<Hardware<'static>>) {
    if result.keeps_block() {
        BLOCK.lock().finish(result);
    }
    let mut claims = CLAIMS.lock();
    let c = claims[group].as_mut().unwrap();
    c.state = result;
    c.hardware = hardware;
    c.releases += 1;
    c.releasing = false;
    c.bound = 0;
    let addr = c.info.addr;
    drop(claims);
    if let Release::Quarantined(why) = result {
        log::error!(target: "passthrough", "{addr} quarantined: {why}");
    }
}

struct Reset<'a> {
    session: &'a Session,
    hw: Hardware<'static>,
}
impl Function for Reset<'_> {
    fn stop_dma(&mut self) -> bool {
        self.hw.stop_dma()
    }
    fn disable_irqs(&mut self) -> bool {
        let mut irq = self.session.irq.lock();
        // A failed transaction may have left either index enabled. In
        // that case go straight to the verified hardware shutdown and FLR.
        let ok = (matches!(irq.routing, Routing::Unverified) || self.session.disable(&mut irq).is_ok())
            && self.hw.disable_irqs();
        drop(irq);
        self.session.join();
        ok
    }
    fn flr(&mut self) -> bool {
        self.hw.flr()
    }
    fn restore_bars(&mut self) -> bool {
        self.hw.restore_bars()
    }
    fn enable_memory(&mut self) -> bool {
        self.hw.enable_memory()
    }
}

impl Device {
    pub(crate) fn record_bar_map(&self) {
        CLAIMS.lock()[self.0.group].as_mut().expect("open device keeps its claim").user_maps += 1;
    }

    pub fn bars(&self) -> &[Option<Bar>; 6] {
        &self.0.hw.info.bars
    }
    pub fn layout(&self) -> Layout {
        self.0.hw.model.layout
    }
    pub fn irq_count(&self, index: u32) -> Result<u32, u32> {
        let hw = self.0.hw;
        abi::irq_count(index, hw.interrupts.msi().is_some(), hw.msix.table_size()).ok_or(errno::EINVAL)
    }
    pub fn irq_info(&self, argsz: u32, index: u32) -> Result<[u32; 4], u32> {
        let hw = self.0.hw;
        abi::irq_info(argsz, index, hw.interrupts.msi().is_some(), hw.msix.table_size()).ok_or(errno::EINVAL)
    }
    pub fn set_irqs(
        &self,
        request: irq::SetIrqs,
        payload: &[u8],
        resolve: impl FnMut(i32) -> Result<Arc<EventFd>, irq::Error>,
    ) -> Result<(), u32> {
        let count = self.irq_count(request.index)?;
        let _update = self.0.update.lock();
        let active = self.0.irq.lock().routing.active()?.cloned();
        let next = request.prepare(count, active, payload, resolve).map_err(|e| match e {
            irq::Error::BadFd => errno::EBADF,
            irq::Error::NotTy => errno::ENOTTY,
            irq::Error::Fault => errno::EFAULT,
            irq::Error::Invalid => errno::EINVAL,
        })?;
        let mut irq = self.0.irq.lock();
        let result = match next {
            None => self.0.disable(&mut irq),
            Some(next) => self.0.bind(&mut irq, next),
        };
        let active = irq.routing.active();
        let unverified = active.is_err();
        let bound = active.ok().flatten().map_or(0, |a| a.bindings().iter().flatten().count());
        drop(irq);
        CLAIMS.lock()[self.0.group].as_mut().unwrap().bound = bound;
        if unverified {
            log::error!(target: "passthrough", "{} IRQ rollback failed, refusing updates until release", self.0.hw.info.addr);
        }
        result
    }
    /// Page lookup repeats admission even for an already registered object.
    pub fn page(&self, pos: u64) -> Option<(PhysFrame, bool)> {
        self.0.hw.page(&self.0.shadow, pos)
    }
    /// Check the entire positional request before the caller copies any bytes.
    pub fn check_transfer(&self, pos: u64, len: u64, ptr: u64) -> Result<(), u32> {
        self.0.hw.check_transfer(pos, len, ptr)
    }
    pub fn transfer(
        &self,
        pos: u64,
        bytes: &mut [u8],
        write: bool,
        copy_out: impl FnOnce(&[u8]) -> Result<(), u32>,
    ) -> Result<(), u32> {
        let len = bytes.len() as u64;
        let (index, off) =
            abi::Region::access(self.bars(), self.layout(), pos, len, false).map_err(|_| errno::EINVAL)?;
        let addr = self.0.hw.info.addr;
        if index == abi::CONFIG {
            // Serialize config accesses through copyout. A fault even on the
            // last user page must leave every one-shot sizing latch intact.
            // Never touch user memory under the IRQ or ECAM spin locks.
            let _update = self.0.update.lock();
            let mut irq = self.0.irq.lock();
            if write {
                return with_ecam(|e| {
                    let value =
                        irq.filter.write(off as u16, bytes, e.read16(addr, reg::COMMAND)).map_err(|_| errno::EIO)?;
                    if let Some(value) = value
                        && !e.raw_write(addr, reg::COMMAND, value)
                    {
                        return Err(errno::EIO);
                    }
                    Ok(())
                });
            }
            let state = match irq.routing.active()? {
                Some(a) if a.index() == irq::MSIX => IrqState::MsiX { function_mask: false },
                Some(a) if a.bindings()[0].is_some() || self.0.msi_maskable() => IrqState::Msi(self.0.messages[0]),
                _ => IrqState::Off,
            };
            let mut filter = irq.filter.clone();
            with_ecam(|e| filter.read(off as u16, bytes, state, |at| e.read(addr, at)));
            drop(irq);
            copy_out(bytes)?;
            self.0.irq.lock().filter = filter;
            return Ok(());
        }
        BarWindow::claimed(self, index).transfer_bar(&self.0.shadow, off, bytes, write)?;
        if write { Ok(()) } else { copy_out(bytes) }
    }
}

impl Hardware<'_> {
    fn bar_target(&self, index: u32, off: u64, len: u64) -> Result<abi::BarTarget, u32> {
        let Some(Some(Bar::Memory { size, .. })) = self.info.bars.get(index as usize) else {
            return Err(errno::EINVAL);
        };
        abi::bar_access(self.model.layout, self.msix, index, *size, off, len).ok_or(errno::EINVAL)
    }

    fn check_transfer(&self, pos: u64, len: u64, ptr: u64) -> Result<(), u32> {
        let (index, off) =
            abi::Region::access(&self.info.bars, self.model.layout, pos, len, false).map_err(|_| errno::EINVAL)?;
        if index != abi::CONFIG {
            self.bar_target(index, off, len)?;
        }
        if !crate::user::user_range_valid(ptr, len as usize) {
            return Err(errno::EFAULT);
        }
        Ok(())
    }

    fn page(&self, shadow: &Shadow, pos: u64) -> Option<(PhysFrame, bool)> {
        let bars = &self.info.bars;
        let (bar, off) = abi::Region::access(bars, self.model.layout, pos, abi::PAGE, true).ok()?;
        let Some(Bar::Memory { phys, .. }) = bars[bar as usize] else { return None };
        match abi::bar_page(self.model.layout, self.msix, bar, off)? {
            abi::BarTarget::Shadow(delta) => Some((PhysFrame::from_u64(shadow.frame.lock().as_u64() + delta)?, true)),
            abi::BarTarget::Hardware => Some((PhysFrame::from_u64(phys.checked_add(off)?)?, false)),
        }
    }
}

use window::BarWindow;

mod window {
    use super::{Device, Hardware, Shadow, abi, errno, mapped_bar, mm};

    /// A transfer borrows a live claim or exclusive, naturally aligned test RAM.
    pub(super) struct BarWindow<'a> {
        hw: &'a Hardware<'a>,
        index: u32,
        #[cfg(feature = "ktest")]
        ram: Option<&'a mut [u64]>,
    }

    impl<'a> BarWindow<'a> {
        pub(super) fn claimed(device: &'a Device, index: u32) -> Self {
            Self {
                hw: &device.0.hw,
                index,
                #[cfg(feature = "ktest")]
                ram: None,
            }
        }

        #[cfg(feature = "ktest")]
        pub(super) fn ram(hw: &'a Hardware<'a>, index: u32, ram: &'a mut [u64]) -> Self {
            Self { hw, index, ram: Some(ram) }
        }

        fn hardware(&mut self, off: u64, len: u64) -> Result<*mut u8, u32> {
            #[cfg(feature = "ktest")]
            if let Some(ram) = &mut self.ram {
                if off + len > core::mem::size_of_val(*ram) as u64 {
                    return Err(errno::EIO);
                }
                return Ok(ram.as_mut_ptr().cast::<u8>().wrapping_add(off as usize));
            }
            let bar = mapped_bar(self.hw.info.addr, self.index as usize).map_err(|_| errno::EIO)?;
            let at = bar.virt_of(bar.phys().as_u64() + off, len).ok_or(errno::EIO)?;
            Ok(at.as_mut_ptr())
        }

        pub(super) fn transfer_bar(
            mut self,
            shadow: &Shadow,
            off: u64,
            bytes: &mut [u8],
            write: bool,
        ) -> Result<(), u32> {
            let len = bytes.len() as u64;
            let target = self.hw.bar_target(self.index, off, len)?;
            // As for shared page-cache RAM, serialize all kernel accesses.
            // Ring-3 loads and stores through a mapping remain ordinary memory.
            let frame;
            let at = if let abi::BarTarget::Shadow(delta) = target {
                frame = shadow.frame.lock();
                let phys = frame.as_u64() + delta;
                #[cfg(feature = "ktest")]
                if write && let Some(probe) = &shadow.probe {
                    probe.park_writer(&shadow.frame);
                }
                mm::phys_to_virt(lumen_mm::PhysAddr::new(phys).ok_or(errno::EIO)?).as_mut_ptr::<u8>()
            } else {
                self.hardware(off, len)?
            };
            macro_rules! access {
                ($t:ty) => {{
                    let ptr = at.cast::<$t>();
                    // SAFETY: bar_access checked width, alignment and the entire interval.
                    // prepare_shadow backs both rounded spans. With the frame lock
                    // held, shadow deltas address whole dedicated spans or only exact
                    // mixed table/PBA bytes. msix_shadow_read_waits_for_write
                    // only accesses the first table entry in its one-page shadow.
                    // virt_of bounds the UC mapping and size_of_val bounds aligned test RAM.
                    // The claim or exclusive RAM borrow lasts through this one access.
                    // Users cannot map mixed BARs. On their protected pages only live
                    // windows reach UC.
                    unsafe {
                        if write {
                            ptr.write_volatile(<$t>::from_le_bytes(bytes.try_into().unwrap()));
                        } else {
                            bytes.copy_from_slice(&ptr.read_volatile().to_le_bytes());
                        }
                    }
                }};
            }
            match len {
                1 => access!(u8),
                2 => access!(u16),
                4 => access!(u32),
                8 => access!(u64),
                _ => unreachable!(),
            }
            Ok(())
        }
    }
}

#[cfg(feature = "ktest")]
#[derive(Default)]
struct ShadowProbe {
    parked: AtomicBool,
    read_done: AtomicBool,
    reader_excluded: AtomicBool,
}

#[cfg(feature = "ktest")]
impl ShadowProbe {
    fn park_writer(&self, frame: &SpinLock<PhysFrame>) {
        self.parked.store(true, Ordering::Release);
        // This fresh lock has only one possible waiter. If the guard was
        // dropped after address lookup, let the read finish before writing
        // even in that broken case, so the test itself never races on RAM.
        while frame.waits_started() == 0 && !self.read_done.load(Ordering::Acquire) {
            core::hint::spin_loop();
        }
        // Snapshot exclusion before letting the writer finish and unlock.
        self.reader_excluded.store(!self.read_done.load(Ordering::Acquire), Ordering::Release);
    }
}

crate::ktest!(
    fn mixed_msix_io() {
        use crate::{kassert, kassert_eq};
        use abi::BarTarget::{Hardware, Shadow};

        let (d, mut e) = ax211_config();
        let hw = self::Hardware::inspect(&d, test_model(&d), &mut e).1.map_err(|_| "inspect")?;
        let mut ram = alloc::vec![0xa5a5_a5a5_a5a5_a5a5u64; 0x4000 / 8];
        let mut expected_bar = alloc::vec![0xa5u8; 0x4000];
        let mut expected_shadow = alloc::vec![0u8; 8192];
        // SAFETY: there is no previous run. This test owns the two frames
        // until the final check and never installs any translations.
        let shadow = unsafe { prepare_shadow(hw.msix, None) }.map_err(|_| "shadow")?;
        let first = *shadow.frame.lock();
        let ptr = mm::phys_to_virt(first.start()).as_mut_ptr::<u8>();
        let check = |ram: &[u64], expected_bar: &[u8], expected_shadow: &[u8]| {
            // SAFETY: both buffers belong to this test and no transfer
            // runs while these short-lived views are borrowed.
            let (bar, bytes) = unsafe {
                (
                    core::slice::from_raw_parts(ram.as_ptr().cast::<u8>(), core::mem::size_of_val(ram)),
                    core::slice::from_raw_parts(ptr, 8192),
                )
            };
            kassert!(bar == expected_bar);
            kassert!(bytes == expected_shadow);
            Ok(())
        };
        let result = (|| {
            check(&ram, &expected_bar, &expected_shadow)?;
            // A protected gap wins over a bad buffer for both reads and writes.
            kassert_eq!(hw.check_transfer(0x2100, 4, u64::MAX), Err(errno::EINVAL));
            kassert_eq!(hw.check_transfer(0x2810, 4, u64::MAX), Err(errno::EFAULT));
            kassert_eq!(hw.check_transfer(7 << abi::SHIFT, 4, u64::MAX), Err(errno::EFAULT));
            for off in [0, 4096, 8192, 12288] {
                kassert_eq!(hw.page(&shadow, off), None);
            }
            for (off, len, target) in [
                (0, 8, Some(Hardware)),
                (0x1ffc, 4, Some(Hardware)),
                (0x2000, 8, Some(Shadow(0))),
                (0x2080, 2, Some(Shadow(0x80))),
                (0x20f8, 8, Some(Shadow(0xf8))),
                (0x3000, 8, Some(Shadow(4096))),
                (0x2810, 4, Some(Hardware)),
                (0x2881, 1, Some(Hardware)),
                (0x28be, 1, Some(Hardware)),
                (0x2100, 4, None),
                (0x27fc, 4, None),
                (0x28c0, 4, None),
                (0x2ff8, 8, None),
                (0x3008, 8, None),
                (0x3ff8, 8, None),
                (0x20ff, 2, None),
                (0x28bc, 8, None),
                (0x3004, 8, None),
            ] {
                let value = 0x1234_5678_9abc_def0u64.to_le_bytes();
                let mut write = value;
                let expected = target.ok_or(errno::EINVAL).map(|_| ());
                kassert_eq!(hw.check_transfer(off, len as u64, crate::linux::process::KTEST_USER_VA), expected);
                kassert_eq!(
                    BarWindow::ram(&hw, 0, &mut ram).transfer_bar(&shadow, off, &mut write[..len], true),
                    expected
                );
                match target {
                    Some(Hardware) => expected_bar[off as usize..][..len].copy_from_slice(&value[..len]),
                    Some(Shadow(delta)) => expected_shadow[delta as usize..][..len].copy_from_slice(&value[..len]),
                    None => {}
                }
                check(&ram, &expected_bar, &expected_shadow)?;
                let mut read = [0x55; 8];
                kassert_eq!(
                    BarWindow::ram(&hw, 0, &mut ram).transfer_bar(&shadow, off, &mut read[..len], false),
                    expected
                );
                kassert_eq!(&read[..len], if target.is_some() { &value[..len] } else { &[0x55; 8][..len] });
                check(&ram, &expected_bar, &expected_shadow)?;
            }
            // SAFETY: no outstanding access or mapping. Dirty both pages,
            // including padding, then reuse this exact run for the same cap.
            let reused = unsafe {
                ptr.write_bytes(0xcc, 8192);
                prepare_shadow(hw.msix, Some(first))
            }
            .map_err(|_| "reuse")?;
            kassert_eq!(*reused.frame.lock(), first);
            expected_shadow.fill(0);
            check(&ram, &expected_bar, &expected_shadow)
        })();
        // SAFETY: this private run was never mapped or handed to a device
        // and every borrowed window and RAM view is gone.
        unsafe { mm::frame::free_contiguous(first, 2) }.map_err(|_| "free shadow")?;
        result
    }
);

crate::ktest!(
    fn msix_shadow_read_waits_for_write() {
        use crate::{kassert, kassert_eq};
        let (d, mut e) = fake_config();
        let hw = Hardware::inspect(&d, test_model(&d), &mut e).1.map_err(|_| "inspect")?;
        let (bar, off, _) = abi::shadow_regions(hw.msix)[0];
        let bar = u32::from(bar);
        let page = DmaRun::cpu_alloc(1).map_err(|_| "shadow page")?;
        let shadow = Shadow {
            frame: SpinLock::new(PhysFrame::from_u64(page.phys()).ok_or("frame")?),
            probe: Some(ShadowProbe::default()),
        };
        let probe = shadow.probe.as_ref().unwrap();
        let other = (0..crate::arch::MAX_CPUS)
            .find(|&cpu| cpu != crate::arch::cpu_index() && sched::running_on(cpu))
            .ok_or("need a second CPU")?;
        let mut value = 0xfee0_1000u32.to_le_bytes();
        let mut bytes = [0; 4];
        let mut read = None;
        let written = sched::scope(|scope| {
            scope.spawn_on(other, "shadow-reader", || {
                while !probe.parked.load(Ordering::Acquire) {
                    core::hint::spin_loop();
                }
                read = Some(BarWindow::ram(&hw, bar, &mut []).transfer_bar(&shadow, off, &mut bytes, false));
                probe.read_done.store(true, Ordering::Release);
            })?;
            let result = BarWindow::ram(&hw, bar, &mut []).transfer_bar(&shadow, off, &mut value, true);
            // If the write skipped the hook, still join the reader and fail
            // the exclusion assertion instead of leaving the reader spinning.
            probe.parked.store(true, Ordering::Release);
            Ok::<_, sched::SpawnError>(result)
        })
        .map_err(|_| "scope")?
        .map_err(|_| "spawn reader")?;
        kassert!(probe.reader_excluded.load(Ordering::Acquire));
        kassert_eq!(written, Ok(()));
        kassert_eq!(read, Some(Ok(())));
        kassert_eq!(bytes, value);
        Ok(())
    }
);

/// The whole real table is inside a permanently mapped memory BAR.
struct Table<'a> {
    hw: &'a Hardware<'a>,
    messages: &'a [msix::Message; VECTORS],
    hardware: super::msix::Table,
}

impl irq::MsixTable for Table<'_> {
    fn entry_count(&self) -> u16 {
        self.hw.msix.table_size()
    }
    fn disable_msi(&self) -> bool {
        self.hw
            .interrupts
            .msi()
            .is_none_or(|(at, _)| with_ecam(|e| write_control(e, self.hw.info.addr, at.into(), 1, 0)))
    }
    fn control(&self, enable: bool, masked: bool) -> bool {
        let ctrl = if enable { msix::CONTROL_ENABLE } else { 0 } | if masked { msix::CONTROL_FUNCTION_MASK } else { 0 };
        with_ecam(|e| {
            write_control(
                e,
                self.hw.info.addr,
                u16::from(self.hw.msix.offset),
                msix::CONTROL_ENABLE | msix::CONTROL_FUNCTION_MASK,
                ctrl,
            )
        })
    }
    fn mask(&self, index: u16, masked: bool) -> bool {
        self.hardware.set_mask(index, masked)
    }
    fn program_and_verify(&self, index: u16) -> bool {
        self.hardware.program_and_verify(index, self.messages[index as usize])
    }
}

impl Session {
    fn table(&self) -> Result<Table<'_>, u32> {
        let hardware = super::msix::table(self.hw.info.addr, self.hw.msix).map_err(|_| errno::EIO)?;
        Ok(Table { hw: &self.hw, messages: &self.messages, hardware })
    }

    fn disable(&self, irq: &mut Interrupts) -> Result<(), u32> {
        let Some(active) = irq.routing.active()? else { return Ok(()) };
        if active.index() == irq::MSIX {
            return irq.routing.msix(&self.table()?, None);
        }
        self.set_msi(&mut irq.routing, None)
    }

    fn bind(&self, irq: &mut Interrupts, next: Update) -> Result<(), u32> {
        if irq.routing.active()?.is_some() && next.is_empty() {
            return Ok(());
        }
        if next.active().index() == irq::MSIX {
            return irq.routing.msix(&self.table()?, Some(next));
        }
        self.set_msi(&mut irq.routing, Some(next))
    }

    fn msi_maskable(&self) -> bool {
        self.hw.interrupts.msi().is_some_and(|(_, ctl)| ctl & (1 << 8) != 0)
    }

    fn set_msi(&self, routing: &mut Routing, change: Option<Update>) -> Result<(), u32> {
        let old = routing.active()?.map(|a| a.bindings()[0].is_some());
        let next = change.as_ref().map(|u| u.active().bindings()[0].is_some());
        let (at, ctl) = self.hw.interrupts.msi().ok_or(errno::EINVAL)?;
        let hw = Msi { addr: self.hw.info.addr, at: at.into(), wide: ctl & 128 != 0, msg: self.messages[0] };
        routing.publish(irq::set_msi(&hw, self.msi_maskable(), old, next), change)
    }
}

struct Msi {
    addr: PciAddr,
    at: u16,
    wide: bool,
    msg: msix::Message,
}

impl Msi {
    fn data(&self) -> u16 {
        self.at + if self.wide { 12 } else { 8 }
    }
}

impl irq::Msi for Msi {
    fn control(&self, enabled: bool) -> bool {
        with_ecam(|e| write_control(e, self.addr, self.at, 0x71, u16::from(enabled)))
    }
    fn mask(&self, masked: bool) -> bool {
        let mask = self.data() + 4;
        with_ecam(|e| {
            let old = e.read(self.addr, mask);
            let bit = u32::from(masked);
            old != u32::MAX && e.raw_write(self.addr, mask, (old & !1) | bit) && {
                let read = e.read(self.addr, mask);
                read != u32::MAX && read & 1 == bit
            }
        })
    }
    fn program_and_verify(&self) -> bool {
        let Self { addr, at, wide, msg } = *self;
        let data = self.data();
        with_ecam(|e| {
            let old = e.read(addr, data);
            old != u32::MAX
                && e.raw_write(addr, at + 4, msg.address as u32)
                && (!wide || e.raw_write(addr, at + 8, (msg.address >> 32) as u32))
                && e.raw_write(addr, data, (old & 0xffff0000) | msg.data)
                && e.read(addr, at + 4) == msg.address as u32
                && (!wide || e.read(addr, at + 8) == (msg.address >> 32) as u32)
                && e.read16(addr, data) == msg.data as u16
        })
    }
}

/// Supply one CPU-only page on the ktest boot, where no PCI device can
/// address it. Only a returned lease may be reclaimed after the test.
#[cfg(feature = "ktest")]
pub(crate) fn with_test_block(test: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
    let page = DmaRun::cpu_alloc(1).map_err(|_| "test block")?;
    if CLAIMS.lock().iter().any(Option::is_some) {
        return Err("test requires a boot without PCI passthrough");
    }
    {
        let mut block = BLOCK.lock();
        if !matches!(*block, Block::Missing) {
            return Err("existing DMA reservation");
        }
        *block = Block::Free(page);
    }
    let result = test();
    let page = {
        let mut block = BLOCK.lock();
        if !matches!(*block, Block::Free(_)) {
            return Err("test left a DMA holder");
        }
        core::mem::replace(&mut *block, Block::Missing)
    };
    drop(page);
    result
}
