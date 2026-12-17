//! MSI and MSI-X for a claimed function (docs/ARCHITECTURE.md, section 7,
//! "Interrupts for devices: MSI-X"): one vector per device, to the boot
//! CPU, fixed delivery.
//!
//! [`DeviceResources::msix`] follows `Route`'s pattern: once per function
//! ([`MsiError::AlreadyAllocated`], recorded in its registry slot as soon
//! as an IDT vector is claimed, before any write to the device), it claims
//! an IDT vector with its handler (`idt::claim_msi_vector`), programs table
//! entry 0 **masked** after clearing and reading back leftover MSI Enable,
//! sets MSI-X Enable (Function Mask clear) in Message Control and INTx-disable in the command register, and hands out an
//! [`MsiVector`], through which alone the entry is unmasked. The MSI-X
//! capability is the one enumeration found (`caps.find(id::MSIX)`), never a
//! caller's offset, and its table is reached through the claimed BAR's
//! mapping in the registry (no new mapping). Message Control has no
//! `write16`: the dword at the capability is read, modified and written
//! back by [`write_control`], private here (its first two bytes, the id and
//! next pointer, are read-only, unlike the status register beside the
//! command register). Vectors are never freed (M3): a device whose probe
//! fails after `msix` keeps its vector, its handler registered, and its
//! bus mastering off (so it can't send the message, a memory write); one
//! that declines after `msix` is recorded as failed instead (`pci::probed`),
//! since MSI-X stays enabled on it.
//!
//! [`DeviceResources::interrupt`] prefers MSI-X. Only when MSI-X is absent
//! does it invoke the private MSI-only helper, using the host-tested MSI
//! register sequence. Both mechanisms share the one-vector claim and retain
//! their kind even if programming fails; an unmasked MSI may fire immediately.

use alloc::vec::Vec;
use core::fmt;

use log::debug;
use lumen_mm::VirtAddr;
use lumen_pci::msix::{self as m, Capability, Message, MsixProblem};
use lumen_pci::{ConfigSpace, PciAddr, cap, command};

use super::{DeviceResources, set_command, with_ecam, with_slot};

/// The table entry each device uses: one vector per device.
const ENTRY: u16 = 0;

/// A function's MSI/MSI-X state in its registry slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MsixState {
    /// Neither interrupt mechanism has claimed a vector.
    None,
    /// An IDT vector is claimed for it, but programming the device didn't
    /// finish; the kind survives for the failed-probe diagnosis. Never retried.
    Claimed(InterruptKind),
    /// Its message is programmed and the recorded mechanism enabled.
    Programmed(InterruptRecord),
}

/// The PCI message-signalled interrupt mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptKind {
    Msi,
    Msix,
}

/// A device's interrupt as listed (`irqs`): which function, which table
/// entry (zero for MSI), which IDT vector. Read-only: only the owner's [`MsiVector`] masks
/// or unmasks the entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptRecord {
    pub kind: InterruptKind,
    pub pci: PciAddr,
    pub entry: u16,
    pub vector: u8,
}

/// The owned MSI or MSI-X interrupt handle.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "MSI native driver API; first boot user is edu"))]
pub enum MsiVector {
    Msix(MsixVector),
    Msi(MsiHandle),
}

/// MSI state whose private fields prevent forging a function's interrupt handle.
#[derive(Debug, PartialEq, Eq)]
pub struct MsiHandle {
    pci: PciAddr,
    vector: u8,
    cap: u8,
    mask: Option<u16>,
}

/// A device's MSI-X vector: its table entry (and where it is mapped) and
/// the IDT vector the entry sends. Private fields; not `Copy` or `Clone`:
/// its owner (the transport) unmasks and masks the entry, and listings get
/// a read-only [`InterruptRecord`].
#[derive(Debug, PartialEq, Eq)]
pub struct MsixVector {
    pci: PciAddr,
    entry: u16,
    vector: u8,
    /// Where entry `entry` of the table is mapped (inside a BAR mapped for
    /// the kernel's life).
    at: VirtAddr,
}

/// Why interrupt allocation or programming was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "MSI native driver API; first boot user is edu"))]
pub enum MsiError {
    /// The function has no MSI or MSI-X capability.
    NoCapability,
    /// Its MSI-X capability can't be used.
    Capability(MsixProblem),
    /// MSI validation or programming failed, including clearing leftover MSI Enable.
    MsiCapability(lumen_pci::msi::Error),
    /// The table isn't inside a mapped memory BAR of the function: its BAR
    /// indicator, offset and length.
    Table { bir: u8, offset: u32, len: u64 },
    /// The function has its vector already (once per function).
    AlreadyAllocated,
    /// Every MSI vector is claimed.
    NoVector,
    /// The boot CPU, which every vector goes to, isn't online.
    BootCpuOffline,
    /// The boot CPU's local APIC id, which a message address can't hold
    /// (above 255: x2APIC).
    ApicIdTooLarge(u32),
    /// MSI-X Enable didn't stick: what Message Control reads after `wrote`
    /// (`vector` stays claimed: vectors are never freed).
    NotEnabled { vector: u8, wrote: u16, read: u16 },
    /// The entry still reads masked after it was unmasked.
    StillMasked { vector: u8 },
}

impl fmt::Display for MsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            MsiError::NoCapability => f.write_str("no MSI or MSI-X capability"),
            MsiError::MsiCapability(p) => write!(f, "{p}"),
            MsiError::Capability(p) => write!(f, "{p}"),
            MsiError::Table { bir, offset, len } => {
                write!(f, "the MSI-X table (BAR {bir} +{offset:#x}, {len} bytes) isn't inside a mapped memory BAR")
            }
            MsiError::AlreadyAllocated => f.write_str("its interrupt vector is allocated already"),
            MsiError::NoVector => f.write_str("every MSI vector is taken"),
            MsiError::BootCpuOffline => f.write_str("the boot CPU isn't online"),
            MsiError::ApicIdTooLarge(id) => write!(f, "the boot CPU's local APIC id {id} doesn't fit a message"),
            MsiError::NotEnabled { vector, wrote, read } => write!(
                f,
                "MSI-X Enable didn't stick: Message Control reads {read:#06x} after {wrote:#06x} (vector {vector:#x} \
                 stays claimed)"
            ),
            MsiError::StillMasked { vector } => {
                write!(f, "its interrupt (vector {vector:#x}) still reads masked after it was unmasked")
            }
        }
    }
}

/// The entire hardware table fits the function's permanent uncached mapping.
pub(super) struct Table {
    base: VirtAddr,
    cap: Capability,
    #[cfg(feature = "ktest")]
    fixture: Option<RamTable>,
}

#[cfg(feature = "ktest")]
struct RamTable {
    // Keep the allocation behind Table::base alive.
    _entries: alloc::vec::Vec<[u32; 4]>,
    fail_unmask: core::cell::Cell<u8>,
}

pub(super) fn table(addr: PciAddr, cap: Capability) -> Result<Table, MsiError> {
    let loc = cap.table;
    let err = MsiError::Table { bir: loc.bir, offset: loc.offset, len: cap.table_len() };
    let bar = super::mapped_bar(addr, usize::from(loc.bir)).map_err(|_| err)?;
    let phys = bar.phys().as_u64().checked_add(u64::from(loc.offset)).ok_or(err)?;
    let base = bar.virt_of(phys, cap.table_len()).ok_or(err)?;
    Ok(Table {
        base,
        cap,
        #[cfg(feature = "ktest")]
        fixture: None,
    })
}

impl Table {
    #[cfg(feature = "ktest")]
    pub(super) fn ram(cap: Capability) -> Self {
        let mut entries = alloc::vec![[0, 0, 0, m::VECTOR_MASKED]; usize::from(cap.table_size())];
        let base = VirtAddr::new(entries.as_mut_ptr() as u64).expect("table");
        Self { base, cap, fixture: Some(RamTable { _entries: entries, fail_unmask: core::cell::Cell::new(0) }) }
    }

    #[cfg(feature = "ktest")]
    pub(super) fn fail_unmasks(&self, n: u8) {
        self.fixture.as_ref().expect("RAM table").fail_unmask.set(n);
    }

    fn entry(&self, index: u16) -> Option<VirtAddr> {
        VirtAddr::new(self.base.as_u64() + self.cap.entry_offset(index)?)
    }

    #[must_use]
    pub(super) fn set_mask(&self, index: u16, masked: bool) -> bool {
        let Some(entry) = self.entry(index) else { return false };
        #[cfg(feature = "ktest")]
        if !masked
            && let Some(ram) = &self.fixture
            && ram.fail_unmask.get() != 0
        {
            ram.fail_unmask.set(ram.fail_unmask.get() - 1);
            return false;
        }
        let value = if masked { m::VECTOR_MASKED } else { 0 };
        write_entry(entry, m::ENTRY_VECTOR_CONTROL, value);
        let read = read_entry(entry, m::ENTRY_VECTOR_CONTROL);
        read != u32::MAX && read & m::VECTOR_MASKED == value
    }

    pub(super) fn program_and_verify(&self, index: u16, message: Message) -> bool {
        let Some(entry) = self.entry(index) else { return false };
        for (offset, value) in message.masked_writes() {
            write_entry(entry, offset, value);
        }
        message.masked_writes().into_iter().all(|(offset, value)| read_entry(entry, offset) == value)
    }

    pub(super) fn unmasked(&self) -> Option<usize> {
        let mut count = 0;
        for index in 0..self.cap.table_size() {
            let control = read_entry(self.entry(index)?, m::ENTRY_VECTOR_CONTROL);
            if control == u32::MAX {
                return None;
            }
            count += usize::from(control & m::VECTOR_MASKED == 0);
        }
        Some(count)
    }
}

impl DeviceResources {
    /// Give this function its MSI-X vector, run by `handler` (see the
    /// module doc): the entry is programmed masked, MSI-X enabled, INTx
    /// disabled. Once per function. Unmask it with [`MsiVector::unmask`]
    /// once the device is set up to use it.
    pub fn msix(&mut self, handler: fn()) -> Result<MsiVector, MsiError> {
        let info = self.info;
        let addr = info.addr;
        if with_slot(addr, |s| s.msix != MsixState::None).expect("claimed, so enumerated") {
            return Err(MsiError::AlreadyAllocated);
        }
        let found = info.caps.find(cap::id::MSIX).ok_or(MsiError::NoCapability)?;
        let msix = Capability::read(&mut self.config(), addr, found).map_err(MsiError::Capability)?;
        let at = table(addr, msix)?.entry(ENTRY).expect("a table has at least one entry");
        let apic = crate::smp::online_lapic_id(0).ok_or(MsiError::BootCpuOffline)?;
        let apic_id = u8::try_from(apic).map_err(|_| MsiError::ApicIdTooLarge(apic))?;
        let vector = crate::arch::idt::claim_msi_vector(handler).map_err(|_| MsiError::NoVector)?;
        // Recorded before the device is touched: whatever happens next, the
        // function has had its one try.
        with_slot(addr, |s| s.msix = MsixState::Claimed(InterruptKind::Msix));
        if let Some(msi) = info.caps.find(cap::id::MSI) {
            let control = with_ecam(|e| e.read16(addr, u16::from(msi.offset) + 2));
            if write_control(addr, msi.offset, control & !1) & 1 != 0 {
                return Err(MsiError::MsiCapability(lumen_pci::msi::Error::Readback));
            }
        }
        for (offset, value) in Message::fixed(apic_id, vector).masked_writes() {
            write_entry(at, offset, value);
        }
        let wrote = m::enabled(msix.control);
        let read = write_control(addr, msix.offset, wrote);
        if !m::delivers(read) {
            // The vector stays claimed (vectors are never freed); its entry
            // stays masked.
            return Err(MsiError::NotEnabled { vector, wrote, read });
        }
        let now = with_ecam(|e| e.read16(addr, lumen_pci::reg::COMMAND));
        set_command(addr, now | command::INTX_DISABLE, "INTx off once MSI-X is on");
        let record = InterruptRecord { kind: InterruptKind::Msix, pci: addr, entry: ENTRY, vector };
        with_slot(addr, |s| s.msix = MsixState::Programmed(record));
        debug!(target: "pci", "{addr}: MSI-X entry {ENTRY} sends vector {vector:#x} to local APIC {apic_id}, masked");
        Ok(MsiVector::Msix(MsixVector { pci: addr, entry: ENTRY, vector, at }))
    }
}

/// Write Message Control of an MSI or MSI-X capability at `cap` (read, modify,
/// write the dword: see the module doc) and read it back.
fn write_control(addr: PciAddr, cap: u8, control: u16) -> u16 {
    let at = u16::from(cap);
    with_ecam(|e| {
        let dword = e.read(addr, at);
        e.write(addr, at, m::with_control(dword, control));
        e.read16(addr, at + 2)
    })
}

/// Write the dword at `offset` of the table entry at `entry`.
fn write_entry(entry: VirtAddr, offset: u64, value: u32) {
    // SAFETY: `entry` is a table entry inside a memory BAR the registry
    // mapped uncached for the kernel's life (checked against the BAR's
    // bounds by `virt_of`), and `offset` is one of its four dwords (aligned:
    // the table's offset is 8-byte aligned, entries 16 bytes). Device
    // registers: volatile. In the synthetic ktest each entry instead has
    // four aligned u32s live for every access.
    unsafe { (entry.as_u64() as *mut u32).byte_add(offset as usize).write_volatile(value) }
}

fn read_entry(entry: VirtAddr, offset: u64) -> u32 {
    // SAFETY: as in `write_entry`.
    unsafe { (entry.as_u64() as *const u32).byte_add(offset as usize).read_volatile() }
}

impl MsixVector {
    /// The function it belongs to.
    #[cfg(feature = "ktest")]
    pub fn pci(&self) -> PciAddr {
        self.pci
    }

    /// Its MSI-X table entry (the number virtio's `msix_config` and
    /// `queue_msix_vector` take).
    pub fn table_entry(&self) -> u16 {
        self.entry
    }

    /// The IDT vector its message sends.
    pub fn idt_vector(&self) -> u8 {
        self.vector
    }

    /// Unmask its entry: the device may send it from now on (a message it
    /// held pending while masked is sent at once). Read back: an entry that
    /// still reads masked would never deliver. No lock: the entry's mapping
    /// is the vector's own.
    pub fn unmask(&self) -> Result<(), MsiError> {
        write_entry(self.at, m::ENTRY_VECTOR_CONTROL, 0);
        if read_entry(self.at, m::ENTRY_VECTOR_CONTROL) & m::VECTOR_MASKED != 0 {
            return Err(MsiError::StillMasked { vector: self.vector });
        }
        Ok(())
    }

    /// Mask its entry again (nothing does in M3 but the ktests).
    #[cfg(feature = "ktest")]
    pub fn mask(&self) {
        write_entry(self.at, m::ENTRY_VECTOR_CONTROL, m::VECTOR_MASKED);
    }

    /// Whether its entry is masked (read from the table).
    #[cfg(feature = "ktest")]
    pub fn is_masked(&self) -> bool {
        read_entry(self.at, m::ENTRY_VECTOR_CONTROL) & m::VECTOR_MASKED != 0
    }

    /// The message its entry holds (address, data).
    #[cfg(feature = "ktest")]
    pub fn message(&self) -> (u64, u32) {
        let lo = u64::from(read_entry(self.at, m::ENTRY_ADDR_LO));
        let hi = u64::from(read_entry(self.at, m::ENTRY_ADDR_HI));
        (lo | hi << 32, read_entry(self.at, m::ENTRY_DATA))
    }
}

impl DeviceResources {
    /// Prefer MSI-X, falling back to MSI only when MSI-X is absent.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native driver entry point"))]
    pub fn interrupt(&mut self, handler: fn()) -> Result<MsiVector, MsiError> {
        if self.info.caps.find(cap::id::MSIX).is_some() { self.msix(handler) } else { self.msi(handler) }
    }
    /// Program an MSI-only function, reached through `interrupt` after excluding MSI-X.
    /// Unmasked devices may interrupt immediately.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code, reason = "native driver entry point"))]
    fn msi(&mut self, handler: fn()) -> Result<MsiVector, MsiError> {
        let addr = self.info.addr;
        if with_slot(addr, |s| s.msix != MsixState::None).expect("claimed") {
            return Err(MsiError::AlreadyAllocated);
        }
        let found = self.info.caps.find(cap::id::MSI).ok_or(MsiError::NoCapability)?;
        let apic = crate::smp::online_lapic_id(0).ok_or(MsiError::BootCpuOffline)?;
        let apic = u8::try_from(apic).map_err(|_| MsiError::ApicIdTooLarge(apic))?;
        let vector = crate::arch::idt::claim_msi_vector(handler).map_err(|_| MsiError::NoVector)?;
        with_slot(addr, |s| s.msix = MsixState::Claimed(InterruptKind::Msi));
        let mask = with_ecam(|e| lumen_pci::msi::program(e, addr, found.offset, Message::fixed(apic, vector)))
            .map_err(MsiError::MsiCapability)?;
        with_slot(addr, |s| {
            s.msix = MsixState::Programmed(InterruptRecord { kind: InterruptKind::Msi, pci: addr, entry: 0, vector })
        });
        debug!(target: "pci", "{addr}: MSI sends vector {vector:#x} to local APIC {apic}, masked={}", mask.is_some());
        Ok(MsiVector::Msi(MsiHandle { pci: addr, vector, cap: found.offset, mask }))
    }
}
impl MsiVector {
    #[cfg(feature = "ktest")]
    pub fn pci(&self) -> PciAddr {
        match self {
            Self::Msix(v) => v.pci(),
            Self::Msi(MsiHandle { pci, .. }) => *pci,
        }
    }
    pub fn table_entry(&self) -> u16 {
        match self {
            Self::Msix(v) => v.table_entry(),
            Self::Msi(MsiHandle { .. }) => 0,
        }
    }
    pub fn idt_vector(&self) -> u8 {
        match self {
            Self::Msix(v) => v.idt_vector(),
            Self::Msi(MsiHandle { vector, .. }) => *vector,
        }
    }
    pub fn unmask(&self) -> Result<(), MsiError> {
        match self {
            Self::Msix(v) => v.unmask(),
            Self::Msi(MsiHandle { pci, mask: Some(mask), vector, .. }) => with_ecam(|e| {
                let old = e.read(*pci, *mask);
                e.write(*pci, *mask, old & !1);
                if e.read(*pci, *mask) & 1 == 0 { Ok(()) } else { Err(MsiError::StillMasked { vector: *vector }) }
            }),
            Self::Msi(MsiHandle { .. }) => Ok(()),
        }
    }
    #[cfg(feature = "ktest")]
    pub fn mask(&self) {
        match self {
            Self::Msix(v) => v.mask(),
            Self::Msi(MsiHandle { pci, mask: Some(mask), .. }) => with_ecam(|e| {
                let old = e.read(*pci, *mask);
                e.write(*pci, *mask, old | 1);
            }),
            _ => {}
        }
    }
    #[cfg(feature = "ktest")]
    pub fn is_masked(&self) -> bool {
        match self {
            Self::Msix(v) => v.is_masked(),
            Self::Msi(MsiHandle { pci, mask: Some(mask), .. }) => with_ecam(|e| e.read(*pci, *mask) & 1 != 0),
            _ => false,
        }
    }
    #[cfg(feature = "ktest")]
    pub fn message(&self) -> (u64, u32) {
        match self {
            Self::Msix(v) => v.message(),
            Self::Msi(MsiHandle { pci, cap, .. }) => with_ecam(|e| {
                let at = u16::from(*cap);
                let wide = e.read16(*pci, at + 2) & 0x80 != 0;
                let lo = u64::from(e.read(*pci, at + 4));
                let hi = if wide { u64::from(e.read(*pci, at + 8)) << 32 } else { 0 };
                (lo | hi, u32::from(e.read16(*pci, at + if wide { 12 } else { 8 })))
            }),
        }
    }
}

/// Every MSI or MSI-X vector programmed so far, by IDT vector (for `irqs`).
pub fn interrupt_vectors() -> Vec<InterruptRecord> {
    let mut all: Vec<InterruptRecord> = super::REGISTRY
        .lock()
        .iter()
        .filter_map(|s| match s.msix {
            MsixState::Programmed(r) => Some(r),
            _ => None,
        })
        .collect();
    all.sort_by_key(|r| r.vector);
    all
}

/// Ktests: Message Control and the command register of `addr`, as read now.
#[cfg(feature = "ktest")]
pub fn ktest_control(addr: PciAddr) -> Option<(u16, u16)> {
    let info = super::device(addr)?;
    let found = info.caps.find(cap::id::MSIX)?;
    Some(with_ecam(|e| (e.read16(addr, u16::from(found.offset) + 2), e.read16(addr, lumen_pci::reg::COMMAND))))
}

crate::ktest!(
    fn msix_is_programmed_masked_once_per_function() {
        // The ktest machine's virtio keyboard (no driver takes one in M3):
        // `msix` claims an IDT vector with the handler, programs entry 0
        // masked with a message to the boot CPU's local APIC, sets MSI-X
        // Enable (Function Mask clear) and INTx-disable; a second call is
        // refused. Declined after that, the function is recorded as failed
        // (MSI-X stays on). Its `MsiVector` unmasks (read back) and masks the
        // entry; `interrupt_vectors` lists it as a read-only record.
        use lumen_pci::msix::{CONTROL_ENABLE, CONTROL_FUNCTION_MASK};

        use super::{Binding, Probed, claim, probed};
        use crate::arch::idt;
        use crate::{kassert, kassert_eq};
        const KEYBOARD: u16 = 18;
        fn nothing() {}
        let d = crate::virtio::ktest_device(KEYBOARD)?;
        let addr = d.addr;
        let mut res = claim(addr, "ktest-msix").map_err(|_| "claim refused")?;
        let (control, _) = ktest_control(addr).ok_or("the keyboard has no MSI-X capability")?;
        kassert!(control & CONTROL_ENABLE == 0);
        let v = res.msix(nothing).map_err(|e| {
            crate::ktest::diag(format_args!("{e}"));
            "msix refused"
        })?;
        kassert_eq!((v.pci(), v.table_entry()), (addr, 0));
        kassert!(idt::msi_claimed(v.idt_vector()));
        let (control, command) = ktest_control(addr).ok_or("no MSI-X capability")?;
        kassert_eq!(control & (CONTROL_ENABLE | CONTROL_FUNCTION_MASK), CONTROL_ENABLE);
        kassert!(command & command::INTX_DISABLE != 0);
        kassert!(v.is_masked());
        let apic = u64::from(crate::smp::online_lapic_id(0).ok_or("the boot CPU is online")?);
        kassert_eq!(v.message(), (0xfee0_0000 | apic << 12, u32::from(v.idt_vector())));
        kassert_eq!(res.msix(nothing), Err(MsiError::AlreadyAllocated));
        let record = InterruptRecord { kind: InterruptKind::Msix, pci: addr, entry: 0, vector: v.idt_vector() };
        kassert!(interrupt_vectors().contains(&record));
        kassert_eq!(v.unmask(), Ok(()));
        kassert!(!v.is_masked());
        v.mask();
        kassert!(v.is_masked());
        drop(res);
        let binding = probed(addr, "ktest-msix", Probed::Declined);
        let why = alloc::string::String::from("declined it after its MSI-X vector was set up (it has had its one)");
        kassert_eq!(binding, Binding::Failed("ktest-msix", why));
        kassert_eq!(alloc::format!("{}", MsiError::AlreadyAllocated), "its interrupt vector is allocated already");
        kassert_eq!(alloc::format!("{}", MsiError::NoCapability), "no MSI or MSI-X capability");
        kassert_eq!(alloc::format!("{}", MsiError::BootCpuOffline), "the boot CPU isn't online");
        kassert_eq!(
            alloc::format!("{}", MsiError::NotEnabled { vector: 0x92, wrote: 0x8001, read: 0x0001 }),
            "MSI-X Enable didn't stick: Message Control reads 0x0001 after 0x8001 (vector 0x92 stays claimed)"
        );
        kassert_eq!(
            alloc::format!("{}", MsiError::ApicIdTooLarge(300)),
            "the boot CPU's local APIC id 300 doesn't fit a message"
        );
        Ok(())
    }
);

#[cfg(feature = "ktest")]
static EDU_BASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "ktest")]
static EDU_IRQS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "ktest")]
fn edu_irq() {
    use core::sync::atomic::Ordering;
    let base = EDU_BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    // SAFETY: EDU_BASE holds the permanent, uncached BAR mapping; offsets are aligned edu registers.
    unsafe {
        let status = ((base + 0x24) as *const u32).read_volatile();
        ((base + 0x64) as *mut u32).write_volatile(status);
    }
    EDU_IRQS.fetch_add(1, Ordering::Release);
}

crate::ktest!(
    fn edu_dma_roundtrip_and_unfinished_drop_stops_bus_mastering() {
        use crate::mm::dma::{DmaLimit, DmaOwner, DmaRun};
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering;
        let d = super::devices().iter().find(|d| d.vendor == 0x1234 && d.device == 0x11e8).ok_or("edu missing")?;
        let addr = d.addr;
        let firmware_command = with_ecam(|e| e.read16(addr, lumen_pci::reg::COMMAND));
        set_command(addr, firmware_command | command::BUS_MASTER, "edu fixture: firmware left bus mastering on");
        let mut res = super::claim(addr, "ktest-edu").map_err(|_| "edu claim")?;
        let bar = res.bar(0).ok_or("edu BAR")?;
        let base = bar.virt_of(bar.phys().as_u64(), 0xa0).ok_or("edu registers out of BAR")?.as_u64();
        EDU_BASE.store(base, Ordering::Release);
        let vector = res.interrupt(edu_irq).map_err(|_| "edu interrupt")?;
        kassert!(matches!(vector, MsiVector::Msi(MsiHandle { .. })));
        kassert!(interrupt_vectors().contains(&InterruptRecord {
            kind: InterruptKind::Msi,
            pci: addr,
            entry: 0,
            vector: vector.idt_vector(),
        }));
        vector.unmask().map_err(|_| "edu unmask")?;
        let cmd = res.config().read16(addr, lumen_pci::reg::COMMAND);
        res.config().write_command(addr, cmd | command::BUS_MASTER);
        let mut a = DmaRun::alloc(1, DmaLimit::Below(1 << 28), DmaOwner::Device(addr)).map_err(|_| "A")?;
        let mut b = DmaRun::alloc(1, DmaLimit::Below(1 << 28), DmaOwner::Device(addr)).map_err(|_| "B")?;
        // Even if the harness loses dma_mask=0xffffffffffffffff, edu's
        // default 28-bit mask must not redirect DMA into unrelated memory.
        kassert!(a.phys() + a.len() as u64 <= 1 << 28);
        kassert!(b.phys() + b.len() as u64 <= 1 << 28);
        // SAFETY: A and B each exclusively own one page of HHDM-mapped RAM.
        unsafe {
            for i in 0..4096 {
                a.as_mut_ptr().add(i).write((i.wrapping_mul(31) ^ (i >> 8)) as u8);
            }
            kassert!(core::slice::from_raw_parts(b.as_mut_ptr(), 4096).iter().all(|&v| v == 0));
        }
        let before = EDU_IRQS.load(Ordering::Acquire);
        for (source, destination, command, expected) in
            [(a.phys(), 0x40000, 5u64, before + 1), (0x40000, b.phys(), 7, before + 2)]
        {
            let device_address = if command & 2 == 0 { destination } else { source };
            kassert_eq!(device_address, 0x40000);
            let count = 4096u64;
            kassert!(device_address + count <= 0x41000);
            // SAFETY: checked BAR covers these aligned 64-bit edu DMA registers.
            unsafe {
                ((base + 0x80) as *mut u64).write_volatile(source);
                ((base + 0x88) as *mut u64).write_volatile(destination);
                ((base + 0x90) as *mut u64).write_volatile(count);
                ((base + 0x98) as *mut u64).write_volatile(command);
            }
            let deadline = crate::time::now_ns().saturating_add(30_000_000_000);
            while EDU_IRQS.load(Ordering::Acquire) < expected {
                if crate::time::now_ns() >= deadline {
                    a.leak_for_failed_device("edu timeout A");
                    b.leak_for_failed_device("edu timeout B");
                    return Err("edu DMA interrupt timeout");
                }
                core::hint::spin_loop();
            }
        }
        a.device_done();
        b.device_done();
        kassert_eq!(EDU_IRQS.load(Ordering::Acquire), before + 2);
        // SAFETY: both completed runs remain exclusively owned and valid for a page.
        unsafe {
            kassert_eq!(
                core::slice::from_raw_parts(a.as_mut_ptr(), 4096),
                core::slice::from_raw_parts(b.as_mut_ptr(), 4096)
            );
        }
        drop(a);
        drop(b);
        let unfinished = DmaRun::alloc(1, DmaLimit::Any, DmaOwner::Device(addr)).map_err(|_| "unfinished")?;
        kassert!(res.config().read16(addr, lumen_pci::reg::COMMAND) & command::BUS_MASTER != 0);
        drop(unfinished);
        kassert_eq!(res.config().read16(addr, lumen_pci::reg::COMMAND) & command::BUS_MASTER, 0);
        drop(res);
        kassert_eq!(
            super::probed(addr, "ktest-edu", super::Probed::Declined),
            super::Binding::Failed(
                "ktest-edu",
                alloc::string::String::from("declined after DMA forced bus mastering off")
            )
        );
        kassert_eq!(with_ecam(|e| e.read16(addr, lumen_pci::reg::COMMAND)) & command::BUS_MASTER, 0);
        Ok(())
    }
);

crate::ktest!(
    fn interrupt_prefers_msix_on_megasas() {
        let d = super::devices()
            .iter()
            .find(|d| d.vendor == 0x1000 && d.caps.find(cap::id::MSI).is_some() && d.caps.find(cap::id::MSIX).is_some())
            .ok_or("megasas missing")?;
        let addr = d.addr;
        let mut res = super::claim(addr, "ktest-megasas").map_err(|_| "claim")?;
        let msi = d.caps.find(cap::id::MSI).ok_or("MSI")?;
        let control = with_ecam(|e| e.read16(addr, u16::from(msi.offset) + 2));
        crate::kassert!(write_control(addr, msi.offset, control | 1) & 1 != 0);
        let v = res.interrupt(|| {}).map_err(|_| "interrupt")?;
        crate::kassert!(matches!(v, MsiVector::Msix(_)));
        crate::kassert_eq!(with_ecam(|e| e.read16(addr, u16::from(msi.offset) + 2)) & 1, 0);
        crate::kassert_eq!(res.msi(|| {}), Err(MsiError::AlreadyAllocated));
        drop(res);
        crate::kassert_eq!(
            super::probed(addr, "ktest-megasas", super::Probed::Declined),
            super::Binding::Failed(
                "ktest-megasas",
                alloc::string::String::from("declined it after its MSI-X vector was set up (it has had its one)")
            )
        );
        Ok(())
    }
);

crate::ktest!(
    fn passthrough_counts_unmasked_entries_beyond_the_guest_limit() {
        let cap = Capability {
            offset: 0x40,
            control: 9,
            table: m::Location { bir: 3, offset: 0 },
            pba: m::Location { bir: 3, offset: 0x2000 },
        };
        crate::kassert_eq!(lumen_vfio::abi::irq_count(lumen_vfio::irq::MSIX, true, cap.table_size()), Some(8));
        let table = Table::ram(cap);
        crate::kassert_eq!(table.unmasked(), Some(0));
        crate::kassert!(!table.set_mask(10, false));
        for (i, index) in [0, 1, 2, 8, 9].into_iter().enumerate() {
            crate::kassert!(table.program_and_verify(index, Message::fixed(1, 64 + index as u8)));
            crate::kassert!(table.set_mask(index, false));
            crate::kassert_eq!(table.unmasked(), Some(i + 1));
        }
        crate::kassert!(table.set_mask(8, true));
        crate::kassert_eq!(table.unmasked(), Some(4));
        let last = table.entry(9).ok_or("entry 9")?;
        write_entry(last, m::ENTRY_VECTOR_CONTROL, u32::MAX);
        crate::kassert_eq!(table.unmasked(), None);
        Ok(())
    }
);
