//! Boot claims for trusted no-IOMMU functions. Never wait under the PCI
//! registry, ECAM, or the group lock. Publish only after reset finishes.
use super::{Bar, ConfigSpace, DeviceInfo, PciAddr, command, device, devices, map_bar, mapped_bar, with_ecam};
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
use lumen_vfio::{Function, GROUPS, Release, Selection, VECTORS};

const PCIE: u8 = 0x10;
const DECODE: u16 = command::MEMORY_SPACE | command::INTX_DISABLE;
type Reason = &'static str;

#[derive(Clone, Copy)]
struct Claim {
    info: &'static DeviceInfo,
    state: Release,
    hardware: Option<Hardware>,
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
        .ok_or("expected 16..512 MiB")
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
    super::claim_passthrough(group, d)
}

fn check_ranges(d: &DeviceInfo, all: &[DeviceInfo], map: &[&Entry]) -> Result<(), Reason> {
    lumen_vfio::check_bars(
        d,
        all,
        map.iter().filter(|e| e.entry_type != EntryType::RESERVED).map(|e| (e.base, e.length)),
    )
}

/// The first transaction of the claim and of every reset.
pub(super) fn stop_dma(addr: PciAddr) -> bool {
    with_ecam(|e| clear_master(e, addr))
}

fn clear_master(e: &mut super::Ecam, addr: PciAddr) -> bool {
    let before = e.read16(addr, reg::COMMAND);
    before != u16::MAX
        && e.raw_write(addr, reg::COMMAND, u32::from(before & !command::BUS_MASTER))
        && e.read16(addr, reg::COMMAND) & command::BUS_MASTER == 0
}

#[derive(Clone, Copy)]
struct Hardware {
    info: &'static DeviceInfo,
    pcie: u16,
    msix: msix::Capability,
    bars: [u32; 6],
    flrs: u64,
}

impl Hardware {
    fn inspect(info: &'static DeviceInfo) -> Result<Self, Reason> {
        check_ranges(info, devices(), boot::MEMMAP.get_response().ok_or("no boot map")?.entries())?;
        let addr = info.addr;
        let pcie = info.caps.find(PCIE).filter(|c| c.offset <= 0xf4).ok_or("no PCIe capability")?.offset as u16;
        with_ecam(|e| {
            let header = e.read8(addr, reg::HEADER_TYPE + 2);
            let msix = info
                .caps
                .find(id::MSIX)
                .filter(|c| c.offset <= 0xf4)
                .and_then(|c| msix::Capability::read(e, addr, c).ok());
            let msix = lumen_vfio::check_capabilities(
                header,
                Some(e.read(addr, pcie + 4)),
                lumen_vfio::no_vfs(|at| e.read(addr, at)),
                msix,
                &info.bars,
            )?;
            let bars = core::array::from_fn(|i| e.read(addr, reg::BAR0 + 4 * i as u16));
            Ok(Self { info, pcie, msix, bars, flrs: 0 })
        })
    }

    fn bars_restored(&self) -> bool {
        with_ecam(|e| {
            self.bars
                .iter()
                .enumerate()
                .all(|(i, &saved)| saved != u32::MAX && e.read(self.info.addr, reg::BAR0 + 4 * i as u16) == saved)
        })
    }

    fn unmasked(&self) -> Option<usize> {
        let loc = self.msix.table;
        let bar = mapped_bar(self.info.addr, loc.bir as usize).ok()?;
        let table = bar.virt_of(bar.phys().as_u64() + u64::from(loc.offset), self.msix.table_len())?;
        let mut count = 0;
        for i in 0..self.msix.table_size() {
            let offset = u64::from(i) * msix::ENTRY_LEN + msix::ENTRY_VECTOR_CONTROL;
            // SAFETY: the full table fits the permanent uncached BAR mapping,
            // the page-aligned base and each Vector Control are dword aligned.
            let control = unsafe { ((table.as_u64() + offset) as *const u32).read_volatile() };
            if control == u32::MAX {
                return None;
            }
            count += usize::from(control & msix::VECTOR_MASKED == 0);
        }
        Some(count)
    }
}

impl Function for Hardware {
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
        }) && self.bars_restored()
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

pub(super) fn claim(group: usize, info: &'static DeviceInfo, stopped: bool) -> Result<(), Reason> {
    let mut c = Claim {
        info,
        state: Release::Quarantined("bus master"),
        hardware: None,
        vectors: [0; VECTORS],
        claims: 0,
        releases: 0,
    };
    if stopped {
        let mut hw = Hardware::inspect(info)?;
        let mapped = info
            .bars
            .iter()
            .enumerate()
            .all(|(i, bar)| !matches!(bar, Some(Bar::Memory { .. })) || map_bar(info.addr, i).is_ok());
        c.state = if mapped { Release::run(&mut hw) } else { Release::Quarantined("BAR mapping") };
        c.hardware = Some(hw);
    }
    for (vector, handler) in c.vectors.iter_mut().zip(HANDLERS[group]) {
        let Ok(v) = idt::claim_msi_vector(handler) else {
            c.state = Release::Quarantined("no MSI vector");
            break;
        };
        *vector = v;
    }
    match c.state {
        Release::Free => c.claims += 1,
        Release::Quarantined(why) => log::error!(target: "passthrough", "{} quarantined: {why}", info.addr),
    }
    CLAIMS.lock()[group] = Some(c);
    Ok(())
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
        let cmd = with_ecam(|e| e.read16(addr, reg::COMMAND));
        let enabled =
            c.info.caps.find(id::MSIX).is_some_and(|cap| {
                with_ecam(|e| e.read16(addr, u16::from(cap.offset) + 2) & msix::CONTROL_ENABLE != 0)
            });
        write!(out, " bus_master={} msix={} unmasked=", u8::from(cmd & command::BUS_MASTER != 0), u8::from(enabled))?;
        let mapped = c
            .info
            .bars
            .iter()
            .enumerate()
            .all(|(i, b)| !matches!(b, Some(Bar::Memory { .. })) || mapped_bar(addr, i).is_ok());
        let restored = c.hardware.is_some_and(|hw| hw.bars_restored());
        if let Some(hw) = c
            .hardware
            .filter(|_| restored && c.state == Release::Free && cmd != u16::MAX && cmd & command::MEMORY_SPACE != 0)
            && let Some(count) = hw.unmasked()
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
            u8::from(restored)
        )?;
    }
    Ok(())
}

#[cfg(feature = "ktest")]
fn test_device() -> DeviceInfo {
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
        let ok = |header, bits, vfs, cap| lumen_vfio::check_capabilities(header, bits, vfs, cap, &d.bars).is_ok();
        let flr = Some(1 << 28);
        kassert!(ok(0x80, flr, true, Some(cap)));
        kassert!(!ok(1, flr, true, Some(cap)));
        for bits in [None, Some(1 << 27), Some(u32::MAX)] {
            kassert!(!ok(0, bits, true, Some(cap)));
        }
        let clean = lumen_vfio::no_vfs(|at| match at {
            0x100 => 0x10010,
            0x110 => 1,
            _ => 0,
        });
        kassert!(!ok(0, flr, clean, Some(cap)));
        kassert!(!ok(0, flr, true, None));
        for offset in [8, 0x1180, 0x8000] {
            let bad = msix::Location { bir: 0, offset };
            kassert!(!ok(0, flr, true, Some(msix::Capability { table: bad, ..cap })));
            kassert!(!ok(0, flr, true, Some(msix::Capability { pba: bad, ..cap })));
        }
        kassert!(!ok(0, flr, true, Some(msix::Capability { pba: cap.table, ..cap })));
        Ok(())
    }
);

crate::ktest!(
    fn bar_overlap_refusals() {
        use crate::{kassert, kassert_eq};
        let d = test_device();
        let mut other = DeviceInfo { addr: PciAddr::new(0, 0, 4, 0).unwrap(), ..d };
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
        let mut filter = lumen_vfio::ConfigFilter::new([0; 6], &[None; 6], Some(0x40), Some(0x50));
        kassert_eq!(filter.write(0x3f, &[255; 24], 0), None);
        let cmd = filter.write(3, &[0, 4, 0], DECODE).ok_or("master write")?;
        kassert!(ecam.raw_write(addr, reg::COMMAND, cmd));
        kassert_eq!(words[1], 0x406);
        Ok(())
    }
);

crate::ktest!(
    fn failed_flr_quarantines_and_keeps_frames() {
        struct Failed;
        impl Function for Failed {
            fn stop_dma(&mut self) -> bool {
                true
            }
            fn disable_irqs(&mut self) -> bool {
                true
            }
            fn flr(&mut self) -> bool {
                false
            }
            fn restore_bars(&mut self) -> bool {
                true
            }
            fn enable_memory(&mut self) -> bool {
                true
            }
        }
        // A deliberate one-page leak, charged to the fake device so the
        // single boot slot stays available to other tests in either order.
        let owner = dma::DmaOwner::Device(PciAddr::new(0, 0x80, 31, 4).ok_or("addr")?);
        let mut run = DmaRun::alloc(1, dma::DmaLimit::Below4G, owner).map_err(|_| "test block")?;
        let frame = lumen_mm::PhysFrame::from_u64(run.phys()).ok_or("frame")?;
        run.device_done(); // The fake sees no address. An ordinary drop would free the page.
        let mut block = Block::Free(run);
        let state = Release::run(&mut Failed);
        block.finish(state);
        crate::kassert_eq!(state, Release::Quarantined("FLR"));
        crate::kassert!(matches!(block, Block::Leaked));
        crate::kassert!(crate::mm::frame::is_allocated(frame));
        Ok(())
    }
);
