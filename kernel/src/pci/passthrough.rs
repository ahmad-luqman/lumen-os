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
use core::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};
use limine::memory_map::{Entry, EntryType};
use lumen_pci::{cap::id, msix, reg};
use lumen_vfio::InspectionError::{Quarantined, Refused};
use lumen_vfio::{Command, Function, GROUPS, InspectionError, InterruptCaps, Release, Selection, VECTORS};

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
}

static CLAIMS: SpinLock<[Option<Claim>; GROUPS]> = SpinLock::new([None; GROUPS]);
enum Block {
    Missing,
    Free(DmaRun),
    Leaked,
}
static BLOCK: SpinLock<Block> = SpinLock::new(Block::Missing);

impl Block {
    fn finish(&mut self, state: Release) {
        if state.keeps_block()
            && matches!(self, Self::Free(_))
            && let Self::Free(run) = core::mem::replace(self, Self::Leaked)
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

fn select(group: usize, entry: &str) -> Result<(), Reason> {
    let key = Selection::parse(group, entry).ok_or("invalid entry or more than four functions")?;
    let d = device(key.addr).ok_or("no such BDF")?;
    key.check(d)?;
    check_ranges(d, devices(), boot::MEMMAP.get_response().ok_or("no boot map")?.entries())?;
    super::claim_passthrough(group, d)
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
    pcie: u16,
    msix: msix::Capability,
    interrupts: InterruptCaps,
    bars: [u32; 6],
    flrs: u64,
}

impl<'a> Hardware<'a> {
    fn inspect(info: &'a DeviceInfo, e: &mut impl ConfigSpace) -> Result<Self, InspectionError> {
        let addr = info.addr;
        let pcie =
            info.caps.find(PCIE).filter(|c| c.offset <= 0xf4).ok_or(Refused("no PCIe capability"))?.offset as u16;
        let cap = info.caps.find(id::MSIX).ok_or(Refused("no MSI-X capability"))?;
        let msi = if let Some(msi) = info.caps.find(id::MSI) {
            let value = e.read(addr, msi.offset.into());
            if value as u8 != id::MSI || value >> 16 == 0xffff {
                return Err(Quarantined("unreadable MSI capability"));
            }
            Some((msi.offset, (value >> 16) as u16))
        } else {
            None
        };
        let interrupts = InterruptCaps::new(msi, Some(cap.offset)).ok_or(Refused("short interrupt capability"))?;
        let header = e.read8(addr, reg::HEADER_TYPE + 2);
        let dev_caps = e.read(addr, pcie + 4);
        let msix = msix::Capability::read(e, addr, cap).map_err(|_| Quarantined("unreadable MSI-X capability"))?;
        if msix.control == u16::MAX {
            return Err(Quarantined("unreadable MSI-X capability"));
        }
        let bars = read_bars(e, addr);
        lumen_vfio::check_snapshot(&info.bars, &bars)?;
        let no_vfs = lumen_vfio::no_vfs(|at| e.read(addr, at));
        let msix = lumen_vfio::check_capabilities(header, dev_caps, no_vfs, msix, &info.bars)?;
        Ok(Self { info, pcie, msix, interrupts, bars, flrs: 0 })
    }

    /// Policy can refuse only during read-only preflight. The first write
    /// attempts to stop DMA even on a read fault. Revalidate so a changed
    /// or disappearing device can never fall back to native probing.
    pub(super) fn prepare<C: ConfigSpace>(
        info: &'a DeviceInfo,
        e: &mut C,
        stop: impl FnOnce(&mut C, PciAddr) -> bool,
    ) -> Result<Self, InspectionError> {
        let before = Self::inspect(info, e);
        if let Err(Refused(why)) = before {
            return Err(Refused(why));
        }
        if !stop(e, info.addr) {
            return Err(Quarantined("bus master"));
        }
        let before = before?;
        let after = Self::inspect(info, e).map_err(|err| match err {
            Quarantined(why) | Refused(why) => Quarantined(why),
        })?;
        if before.bars != after.bars || before.msix != after.msix || before.interrupts != after.interrupts {
            return Err(Quarantined("configuration changed"));
        }
        Ok(after)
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
                let at = u16::from(cap.offset);
                let value = e.read(addr, at);
                if value == u32::MAX
                    || !e.raw_write(addr, at, value & !(u32::from(mask) << 16))
                    || e.read16(addr, at + 2) & mask != 0
                {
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

pub(super) fn claim(group: usize, info: &'static DeviceInfo, prepared: Prepared<'static>) {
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
    let mut c = Claim { info, state, hardware, vectors: [0; VECTORS], claims: 0, releases: 0 };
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

/// A fresh hardware sample for both procfs and the shell. A quarantined
/// function may no longer decode MMIO, so never read its table.
pub fn report(out: &mut dyn fmt::Write) -> fmt::Result {
    let claims = *CLAIMS.lock();
    let (block, mib) = match &*BLOCK.lock() {
        Block::Free(run) => ("free", run.len() >> 20),
        Block::Missing => ("unavailable", 0),
        Block::Leaked => ("leaked", 0),
    };
    for (group, claim) in claims.into_iter().enumerate() {
        let Some(c) = claim else { continue };
        let addr = c.info.addr;
        write!(out, "noiommu-{group} {addr} state=")?;
        match c.state {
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
            && let Some(count) = table.unmasked()
        {
            write!(out, "{count} table={:#x} pba={:#x}", hw.msix.table.offset, hw.msix.pba.offset)?;
        } else {
            out.write_str("unknown")?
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
        kassert_eq!(key.check(&d), Ok(()));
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
        let ok = |header, bits, vfs, cap| lumen_vfio::check_capabilities(header, bits, Ok(vfs), cap, &d.bars).is_ok();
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
        let mut block = Block::Free(run);
        let state = Release::run(&mut Failed { flr: false });
        block.finish(state);
        crate::kassert_eq!(state, Release::Quarantined("FLR"));
        crate::kassert!(matches!(block, Block::Leaked));
        crate::kassert!(crate::mm::frame::is_allocated(frame));
        Ok(())
    }
);

#[cfg(feature = "ktest")]
struct Fake([u32; 128]);
#[cfg(feature = "ktest")]
impl ConfigSpace for Fake {
    fn read(&mut self, addr: PciAddr, at: u16) -> u32 {
        if addr == test_device().addr { self.0[usize::from(at / 4)] } else { u32::MAX }
    }
    fn write(&mut self, _: PciAddr, at: u16, value: u32) {
        self.0[usize::from(at / 4)] = value;
    }
}
#[cfg(feature = "ktest")]
fn fake_config() -> (DeviceInfo, Fake) {
    let mut d = test_device();
    let mut e = Fake([0; 128]);
    e.0[0] = 0x00101b36;
    e.0[1] = (u32::from(lumen_pci::STATUS_CAP_LIST) << 16) | 0x406;
    e.0[0x10 / 4] = 0x10004;
    e.0[0x34 / 4] = 0x40;
    e.0[0x40 / 4] = 0x5010;
    e.0[0x44 / 4] = 1 << 28;
    e.0[0x50 / 4] = 0x406011; // MSI-X followed by MSI.
    e.0[0x60 / 4] = 0x800005;
    e.0[0x54 / 4] = 0x2000;
    e.0[0x58 / 4] = 0x3000;
    lumen_pci::enumerate(&mut e, 0, 0..=0, |info| d.caps = info.caps);
    (d, e)
}

crate::ktest!(
    fn unreadable_command_still_disables_dma_and_quarantines() {
        use super::{Binding, Ecam, EcamRegion, Region, SlotState};
        use crate::{kassert, kassert_eq};
        let (mut d, mut fake) = fake_config();
        // Only function zero is backed by the synthetic ECAM page.
        d.addr = PciAddr::new(0, 0, 0, 0).ok_or("addr")?;
        fake.0[1] = u32::MAX;
        let mut words = alloc::vec![0u32; 1024];
        words[..fake.0.len()].copy_from_slice(&fake.0);
        let virt = lumen_mm::VirtAddr::new(words.as_mut_ptr() as u64).ok_or("address")?;
        let mcfg = EcamRegion::new(0x100000, 0, 0, 0).map_err(|_| "region")?;
        let mut e = Ecam { regions: alloc::vec![Region { mcfg, virt }] };
        let result = Hardware::prepare(&d, &mut e, clear_master);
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
        let baseline = e.0;
        for (next, reason) in [(0, "no PCIe capability"), (0x10, "no MSI-X capability")] {
            let mut missing = d;
            e.0 = baseline;
            e.0[1] |= u32::from(lumen_pci::STATUS_CAP_LIST) << 16;
            e.0[0x40 / 4] = next;
            lumen_pci::enumerate(&mut e, 0, 0..=0, |info| missing.caps = info.caps);
            let result = Hardware::prepare(&missing, &mut e, |_, _| panic!("absent capability wrote config"));
            kassert!(matches!(result, Err(Refused(why)) if why == reason));
        }
        e.0 = baseline;
        let free = SlotState::Free { declined_by: None };
        let mut slot = free.clone();
        e.0[0x44 / 4] = 0;
        let refused = Hardware::prepare(&d, &mut e, |_, _| panic!("policy refusal wrote config"));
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
            e.0 = baseline;
            let mut slot = free.clone();
            let result = Hardware::prepare(&d, &mut e, |e, addr| {
                e.write_command(addr, DECODE);
                e.0[offset / 4] = value;
                true
            });
            kassert_eq!(e.0[1], u32::from(DECODE));
            kassert!(matches!(reserve(2, &mut slot, result), Ok(Prepared::Quarantined(reason)) if reason == why));
            kassert_eq!(slot.binding(), Binding::Passthrough(2));
        }
        e.0 = baseline;
        e.0[0x44 / 4] = u32::MAX;
        let failed = Hardware::prepare(&d, &mut e, |e, addr| {
            e.write_command(addr, DECODE);
            true
        });
        kassert!(matches!(failed, Err(Quarantined("unreadable PCIe capability"))));
        kassert_eq!(e.0[1], u32::from(DECODE));
        Ok(())
    }
);

crate::ktest!(
    fn quarantine_reports_the_reset_failure() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{DevId, FileSystem};
        // No ECAM mapping for this made-up segment. Read through the same
        // procfs inode and Binding display used by the shell.
        static DEVICE: DeviceInfo = DeviceInfo { addr: PciAddr::new(0xffff, 0, 5, 0).unwrap(), ..test_device() };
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
            let claim = Claim { info: &DEVICE, state, hardware: None, vectors: [0; VECTORS], claims: 0, releases: 0 };
            let prior = CLAIMS.lock()[3].replace(claim);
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
