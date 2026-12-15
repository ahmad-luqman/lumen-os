//! x86-64 4-level page tables: the entry format, walks, and a mapper.
//!
//! Nothing here dereferences a physical address. Every table access goes
//! through [`TableMemory`] (reads) and [`TableMemoryMut`] (writes and new
//! tables), which the kernel implements over the higher-half direct map and
//! the host tests implement with a map of fake frames. That is what lets the
//! whole mapper be tested on the host, including a randomized comparison
//! against a model.
//!
//! # Permissions
//!
//! The CPU combines the rights of every level on the way down: a page is
//! writable only if every entry on its path has `WRITABLE`, executable only
//! if none has `NO_EXECUTE`, and user-accessible only if every entry on its
//! path has `USER`. The mapper makes intermediate table entries permissive
//! (present, writable, executable, plus `USER` on lower-half user paths only)
//! and enforces permissions at the leaf; walks and sweeps report the
//! *combined* rights, which is what the CPU enforces. Kernel [`Attrs`]
//! constants cannot express a writable and executable page (W^X holds for
//! every kernel page); user mappings use dedicated user constructors (which
//! also support explicit `PROT_READ | PROT_WRITE | PROT_EXEC` when Linux
//! `mmap`/`mprotect` requests it, and `PROT_NONE` via [`bits::PTE_PROTNONE`])
//! and are strictly restricted to the lower half (`L4[0..256]`).
//!
//! # Caching
//!
//! A leaf's memory type is the PAT slot selected by its PWT, PCD and PAT bits
//! (the PAT bit is bit 7 in a 4 KiB entry but bit 12 in a 2 MiB or 1 GiB one,
//! where bit 7 means "huge"). [`Cache`] names the slots this kernel uses, in
//! the layout Limine sets up (slot 0 write-back, 3 uncached, 5
//! write-combining); the kernel checks the PAT MSR matches before relying on it.
//!
//! # Scope
//!
//! Tables are never freed by [`unmap`]: unmapping the last page under a table
//! leaves the empty table in place (it is reused by later maps). A 2 MiB or
//! 1 GiB map where a table already exists fails with
//! [`MapError::AlreadyMapped`] even if that table is empty.
//!
//! Walks don't model reserved bits: a huge bit in an L4 entry (reserved, a
//! #PF on real hardware) is treated as a table pointer.

use core::fmt;
use core::ops::Range;

use crate::{FRAME_SIZE, PhysAddr, PhysFrame, VirtAddr};

/// Entries per table.
pub const ENTRIES: usize = 512;

/// Entry bits.
pub mod bits {
    pub const PRESENT: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    /// Page-level write-through (PAT index bit 0).
    pub const PWT: u64 = 1 << 3;
    /// Page-level cache disable (PAT index bit 1).
    pub const PCD: u64 = 1 << 4;
    pub const ACCESSED: u64 = 1 << 5;
    pub const DIRTY: u64 = 1 << 6;
    /// In an L3 or L2 entry: the entry maps a 1 GiB or 2 MiB page.
    pub const HUGE: u64 = 1 << 7;
    /// PAT index bit 2, in a 4 KiB (L1) entry.
    pub const PAT_4K: u64 = 1 << 7;
    pub const GLOBAL: u64 = 1 << 8;
    /// Software bit (bit 9, ignored by hardware): marks a non-present leaf
    /// (`PRESENT = 0`) whose physical frame is still owned by a `PROT_NONE`
    /// user mapping, so `mprotect` back to readable preserves data and
    /// teardown still frees the frame.
    pub const PTE_PROTNONE: u64 = 1 << 9;
    /// Software bit (bit 10, ignored by hardware): marks a leaf (present or
    /// `PTE_PROTNONE`) whose physical frame belongs to a shared `PageCache`
    /// entry pinned in `AddressSpace::pinned_pages` rather than being
    /// exclusively owned by one process, so unmap and teardown must NOT call
    /// `frame::free`.
    pub const PTE_SHARED: u64 = 1 << 10;
    /// Software bit (bit 11, ignored by hardware): marks a user leaf (present
    /// or `PTE_PROTNONE`) whose physical frame is owned by a device/passthrough
    /// object (BAR MMIO, DMA block, or MSI-X shadow). Walkers never count,
    /// free, or pin it.
    pub const PTE_DEVICE: u64 = 1 << 11;
    /// PAT index bit 2, in a 2 MiB or 1 GiB entry.
    pub const PAT_HUGE: u64 = 1 << 12;
    pub const NO_EXECUTE: u64 = 1 << 63;
}
use bits::*;

/// Address bits of an entry pointing to a table or a 4 KiB page.
const ADDR_4K: u64 = 0x000f_ffff_ffff_f000;
const ADDR_2M: u64 = 0x000f_ffff_ffe0_0000;
const ADDR_1G: u64 = 0x000f_ffff_c000_0000;

/// A level of the hierarchy. `L4` is the root (the table in CR3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    L1 = 1,
    L2 = 2,
    L3 = 3,
    L4 = 4,
}

impl Level {
    pub const fn number(self) -> u8 {
        self as u8
    }

    /// Bytes covered by one entry at this level.
    pub const fn span(self) -> u64 {
        1u64 << self.shift()
    }

    const fn shift(self) -> u32 {
        12 + 9 * (self as u32 - 1)
    }

    /// The index of `virt`'s entry in a table at this level.
    pub const fn index_of(self, virt: VirtAddr) -> usize {
        ((virt.as_u64() >> self.shift()) & (ENTRIES as u64 - 1)) as usize
    }

    /// The level below, or `None` for `L1`.
    pub const fn below(self) -> Option<Level> {
        match self {
            Level::L4 => Some(Level::L3),
            Level::L3 => Some(Level::L2),
            Level::L2 => Some(Level::L1),
            Level::L1 => None,
        }
    }
}

/// The page sizes x86-64 supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageSize {
    Size4K,
    Size2M,
    Size1G,
}

impl PageSize {
    pub const fn bytes(self) -> u64 {
        match self {
            PageSize::Size4K => FRAME_SIZE,
            PageSize::Size2M => 1 << 21,
            PageSize::Size1G => 1 << 30,
        }
    }

    /// The level whose entries map pages of this size.
    pub const fn level(self) -> Level {
        match self {
            PageSize::Size4K => Level::L1,
            PageSize::Size2M => Level::L2,
            PageSize::Size1G => Level::L3,
        }
    }

    const fn addr_mask(self) -> u64 {
        match self {
            PageSize::Size4K => ADDR_4K,
            PageSize::Size2M => ADDR_2M,
            PageSize::Size1G => ADDR_1G,
        }
    }

    const fn pat_bit(self) -> u64 {
        match self {
            PageSize::Size4K => PAT_4K,
            _ => PAT_HUGE,
        }
    }
}

impl fmt::Display for PageSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PageSize::Size4K => "4 KiB",
            PageSize::Size2M => "2 MiB",
            PageSize::Size1G => "1 GiB",
        })
    }
}

/// A leaf's memory type: which PAT slot it selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cache {
    /// Normal RAM (slot 0).
    WriteBack,
    /// Framebuffers (slot 5).
    WriteCombining,
    /// Device registers (slot 3).
    Uncached,
}

impl Cache {
    /// The PAT slot (0-7) this memory type uses.
    pub const fn pat_slot(self) -> u8 {
        match self {
            Cache::WriteBack => 0,
            Cache::Uncached => 3,
            Cache::WriteCombining => 5,
        }
    }

    /// The memory type in PAT slot `slot`, if it is one of these.
    pub const fn from_pat_slot(slot: u8) -> Option<Cache> {
        match slot {
            0 => Some(Cache::WriteBack),
            3 => Some(Cache::Uncached),
            5 => Some(Cache::WriteCombining),
            _ => None,
        }
    }

    /// The PWT/PCD/PAT bits selecting this slot in a leaf of `size`.
    const fn bits(self, size: PageSize) -> u64 {
        let slot = self.pat_slot() as u64;
        (if slot & 1 != 0 { PWT } else { 0 })
            | (if slot & 2 != 0 { PCD } else { 0 })
            | (if slot & 4 != 0 { size.pat_bit() } else { 0 })
    }
}

/// What a leaf mapping allows.
///
/// The fields are private so kernel W^X cannot be broken: none of the named
/// kernel constants (`CODE`, `RODATA`, `DATA`, `MMIO`, `FRAMEBUFFER`) is both
/// writable and executable, and none is user-accessible. User-mode mappings
/// (`USER_NONE`, `USER_RO`, `USER_RW`, `USER_RX`, and [`Attrs::for_user`]) are
/// strictly restricted to lower-half addresses (`L4[0..256]`) by [`map`] and
/// [`protect`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attrs {
    writable: bool,
    executable: bool,
    user: bool,
    present: bool,
    shared: bool,
    device: bool,
    cache: Cache,
}

impl Attrs {
    /// Kernel code: read and execute.
    pub const CODE: Attrs = Attrs { executable: true, ..Self::RODATA };
    /// Kernel read-only data.
    pub const RODATA: Attrs = Attrs {
        writable: false,
        executable: false,
        user: false,
        present: true,
        shared: false,
        device: false,
        cache: Cache::WriteBack,
    };
    /// Kernel read-write data.
    pub const DATA: Attrs = Attrs { writable: true, ..Self::RODATA };
    /// Device registers: read-write, uncached.
    pub const MMIO: Attrs = Attrs { cache: Cache::Uncached, ..Self::DATA };
    /// A framebuffer: read-write, write-combining.
    pub const FRAMEBUFFER: Attrs = Attrs { cache: Cache::WriteCombining, ..Self::DATA };

    /// User `PROT_NONE`: non-present (`PRESENT = 0`, `PTE_PROTNONE = 1`) so
    /// hardware faults on access while preserving the underlying physical frame.
    pub const USER_NONE: Attrs = Attrs { present: false, ..Self::USER_RO };
    /// User read-only data (`PROT_READ`).
    pub const USER_RO: Attrs = Attrs { user: true, ..Self::RODATA };
    /// User read-write data (`PROT_READ | PROT_WRITE`).
    pub const USER_RW: Attrs = Attrs { writable: true, ..Self::USER_RO };
    /// User read-execute code (`PROT_READ | PROT_EXEC`).
    pub const USER_RX: Attrs = Attrs { executable: true, ..Self::USER_RO };

    /// Build user-mode page attributes from Linux `PROT_READ`/`PROT_WRITE`/
    /// `PROT_EXEC` flags.
    ///
    /// When all three flags are false, returns [`Attrs::USER_NONE`]. Supports
    /// explicit user `RWX` when requested by Linux `mmap`/`mprotect` (e.g.
    /// `libffi`, JITs) without relaxing kernel W^X.
    pub const fn for_user(readable: bool, writable: bool, executable: bool) -> Attrs {
        if !readable && !writable && !executable {
            Self::USER_NONE
        } else {
            Attrs { writable, executable, ..Self::USER_RO }
        }
    }

    pub const fn writable(self) -> bool {
        self.writable
    }

    pub const fn executable(self) -> bool {
        self.executable
    }

    /// Is this a user-accessible (`USER`, ring-3) mapping?
    pub const fn user(self) -> bool {
        self.user
    }

    /// Is this a `PROT_NONE` mapping (`PRESENT = 0`, `PTE_PROTNONE = 1`)?
    pub const fn is_prot_none(self) -> bool {
        !self.present
    }

    /// Is this a `PTE_SHARED` mapping whose frame belongs to `PageCache`?
    pub const fn shared(self) -> bool {
        self.shared
    }

    /// Return a copy of `self` with `PTE_SHARED` set or cleared.
    ///
    /// Panics if `shared` is `true` while `PTE_DEVICE` is already set.
    pub const fn with_shared(mut self, shared: bool) -> Self {
        assert!(!(shared && self.device), "a leaf cannot be both PTE_SHARED and PTE_DEVICE");
        self.shared = shared;
        self
    }

    /// Is this a `PTE_DEVICE` mapping whose frame belongs to a device object?
    pub const fn device(self) -> bool {
        self.device
    }

    /// Return a copy of `self` with `PTE_DEVICE` set or cleared.
    ///
    /// Panics if `device` is `true` on non-user attributes or while
    /// `PTE_SHARED` is already set.
    pub const fn with_device(mut self, device: bool) -> Self {
        if device {
            assert!(self.user, "PTE_DEVICE requires user-mode attributes");
            assert!(!self.shared, "a leaf cannot be both PTE_SHARED and PTE_DEVICE");
        }
        self.device = device;
        self
    }

    /// Return a copy of `self` with an explicit user memory type
    /// (`Cache::WriteBack` or `Cache::Uncached`).
    ///
    /// Panics on non-user attributes or `Cache::WriteCombining`.
    pub const fn with_user_cache(mut self, cache: Cache) -> Self {
        assert!(self.user, "with_user_cache requires user-mode attributes");
        assert!(
            matches!(cache, Cache::WriteBack | Cache::Uncached),
            "user mappings support only WriteBack and Uncached"
        );
        self.cache = cache;
        self
    }

    /// Return a copy of `self` with `WRITABLE` cleared while preserving
    /// `present` (so write-only `PROT_WRITE` stays `PRESENT = 1` instead of
    /// collapsing to `PTE_PROTNONE`).
    pub const fn without_writable(mut self) -> Self {
        self.writable = false;
        self
    }

    pub const fn cache(self) -> Cache {
        self.cache
    }

    /// The leaf entry mapping a page of `size` at `frame` with these rights.
    fn leaf(self, frame: PhysFrame, size: PageSize) -> u64 {
        assert!(!(self.shared && self.device), "a leaf cannot be both PTE_SHARED and PTE_DEVICE");
        let mut e = frame.as_u64() | self.cache.bits(size);
        if size != PageSize::Size4K {
            e |= HUGE;
        }
        if self.shared {
            e |= PTE_SHARED;
        }
        if self.device {
            e |= PTE_DEVICE;
        }
        if !self.present {
            e |= PTE_PROTNONE | NO_EXECUTE;
            if self.user {
                e |= USER;
            }
            return e;
        }
        e |= PRESENT;
        if self.writable {
            e |= WRITABLE;
        }
        if self.user {
            e |= USER;
        }
        if !self.executable {
            e |= NO_EXECUTE;
        }
        e
    }
}

/// An entry pointing to a lower-level table: permissive, so that the leaf
/// alone decides the rights. `user` is only ever true in the lower half
/// (`L4[0..256]`).
fn table_entry(table: PhysFrame, user: bool) -> u64 {
    PRESENT | WRITABLE | if user { USER } else { 0 } | table.as_u64()
}

/// A raw page-table entry, as read. The decoding methods assume it is
/// present (check [`is_present`](Self::is_present) first).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry(u64);

impl Entry {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn has(self, bit: u64) -> bool {
        self.0 & bit != 0
    }

    pub const fn is_present(self) -> bool {
        self.has(PRESENT)
    }

    /// Is this a software `PROT_NONE` leaf (`PRESENT = 0`, `PTE_PROTNONE = 1`)?
    pub const fn is_prot_none(self) -> bool {
        !self.is_present() && self.has(PTE_PROTNONE)
    }

    /// Does this leaf carry software bit [`PTE_SHARED`] (bit 10)?
    pub const fn is_shared(self) -> bool {
        self.has(PTE_SHARED)
    }

    /// Does this leaf carry software bit [`PTE_DEVICE`] (bit 11)?
    pub const fn is_device(self) -> bool {
        self.has(PTE_DEVICE)
    }

    /// Does this leaf carry hardware [`DIRTY`] (bit 6)?
    pub const fn is_dirty(self) -> bool {
        self.has(DIRTY)
    }

    /// The size of the page this present entry maps at `level`, or `None` if
    /// it points to a table. The huge bit means "page" only in L3 and L2
    /// entries; in L1 it is the PAT bit, and every L1 entry is a page.
    pub const fn page_size(self, level: Level) -> Option<PageSize> {
        match level {
            Level::L1 => Some(PageSize::Size4K),
            Level::L2 if self.has(HUGE) => Some(PageSize::Size2M),
            Level::L3 if self.has(HUGE) => Some(PageSize::Size1G),
            _ => None,
        }
    }

    /// Does this present entry, at `level`, map a page (rather than point to
    /// a table)?
    pub const fn is_leaf(self, level: Level) -> bool {
        self.page_size(level).is_some()
    }

    /// The table this present, non-leaf entry points to.
    pub const fn table(self) -> PhysFrame {
        PhysFrame::from_u64(self.0 & ADDR_4K).expect("masked to an aligned address below 2^52")
    }

    /// The first frame of the page this present leaf entry (of `size`) maps.
    pub const fn page(self, size: PageSize) -> PhysFrame {
        PhysFrame::from_u64(self.0 & size.addr_mask()).expect("masked to an aligned address below 2^52")
    }

    /// The PAT slot this leaf (of `size`) selects.
    pub const fn pat_slot(self, size: PageSize) -> u8 {
        (self.has(PWT) as u8) | (self.has(PCD) as u8) << 1 | (self.has(size.pat_bit()) as u8) << 2
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entry({:#018x})", self.0)
    }
}

/// Read access to page-table frames.
pub trait TableMemory {
    /// Entry `index` of the table in frame `table`, or `None` if that frame
    /// can't be read (walks then stop instead of faulting).
    fn read(&self, table: PhysFrame, index: usize) -> Option<u64>;
}

/// Write access to page-table frames, and new tables.
pub trait TableMemoryMut: TableMemory {
    /// Set entry `index` of the table in frame `table` (a frame [`read`]
    /// just succeeded on, or one from [`alloc_table`]).
    ///
    /// [`read`]: TableMemory::read
    /// [`alloc_table`]: TableMemoryMut::alloc_table
    fn write(&mut self, table: PhysFrame, index: usize, value: u64);

    /// A zeroed frame for a new table, or `None` when memory is exhausted.
    fn alloc_table(&mut self) -> Option<PhysFrame>;
}

/// One entry read on the way down (built only by [`walk`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Step {
    pub level: Level,
    /// The table the entry was read from.
    pub table: PhysFrame,
    pub index: usize,
    pub entry: Entry,
}

/// A mapped page, with the rights the CPU enforces for it (built only by
/// walks and sweeps). For a `PROT_NONE` leaf (`WalkEnd::ProtNone`), `present`
/// is `false`, `writable` and `executable` are `false`, and `phys` still names
/// the preserved backing frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Mapping {
    /// Start of the virtual page.
    pub virt: VirtAddr,
    /// First frame of the physical page.
    pub phys: PhysFrame,
    pub size: PageSize,
    /// Hardware-present (`PRESENT = 1`). `false` only for `PTE_PROTNONE` leaves.
    pub present: bool,
    /// Combined over every level.
    pub writable: bool,
    /// Combined over every level.
    pub executable: bool,
    /// Combined over every level.
    pub user: bool,
    /// Software bit `PTE_SHARED` (bit 10): backing frame is shared via `PageCache`.
    pub shared: bool,
    /// Software bit `PTE_DEVICE` (bit 11): backing frame is owned by a device object.
    pub device: bool,
    /// Hardware `DIRTY` bit (bit 6) observed on the leaf PTE.
    pub dirty: bool,
    /// The PAT slot of the leaf (see [`Cache::from_pat_slot`]).
    pub pat_slot: u8,
}

impl Mapping {
    /// The memory type, if it is one [`Cache`] names.
    pub const fn cache(&self) -> Option<Cache> {
        Cache::from_pat_slot(self.pat_slot)
    }

    /// Is this a `PROT_NONE` mapping (`PRESENT = 0`, `PTE_PROTNONE = 1`)?
    pub const fn is_prot_none(&self) -> bool {
        !self.present
    }

    /// The physical address of `virt`, which must be inside this page.
    pub const fn phys_of(&self, virt: VirtAddr) -> Option<PhysAddr> {
        self.phys.start().checked_add(virt.as_u64() - self.virt.as_u64())
    }
}

/// The rights the CPU combines on the way down (every level must allow).
#[derive(Clone, Copy)]
struct PathRights {
    writable: bool,
    executable: bool,
    user: bool,
}

impl PathRights {
    const ALL: Self = Self { writable: true, executable: true, user: true };

    fn and(self, e: Entry) -> Self {
        Self {
            writable: self.writable && e.has(WRITABLE),
            executable: self.executable && !e.has(NO_EXECUTE),
            user: self.user && e.has(USER),
        }
    }

    /// Present and PROT_NONE leaves retain the same frame, ownership and
    /// cache metadata. Only a present leaf grants access.
    fn leaf(self, virt: VirtAddr, e: Entry, size: PageSize) -> Mapping {
        let rights = self.and(e);
        let present = e.is_present();
        Mapping {
            virt,
            phys: e.page(size),
            size,
            present,
            writable: present && rights.writable,
            executable: present && rights.executable,
            user: rights.user,
            shared: e.has(PTE_SHARED),
            device: e.has(PTE_DEVICE),
            dirty: e.has(DIRTY),
            pat_slot: e.pat_slot(size),
        }
    }
}

/// How a walk ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkEnd {
    /// A present page maps the address.
    Mapped(Mapping),
    /// A `PTE_PROTNONE` page holds the address: hardware treats it as not
    /// present (`#PF`), while the physical frame is still owned by this entry.
    ProtNone(Mapping),
    /// The entry at this level is not present.
    NotPresent(Level),
    /// The table at this level (in this frame) could not be read.
    Unreadable(Level, PhysFrame),
}

/// The entries read while translating one address, and how it ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Walk {
    steps: [Step; 4],
    len: usize,
    end: WalkEnd,
}

impl Walk {
    pub fn steps(&self) -> &[Step] {
        &self.steps[..self.len]
    }

    pub fn end(&self) -> WalkEnd {
        self.end
    }

    /// The hardware-present page mapping the address, if one does.
    pub fn mapping(&self) -> Option<Mapping> {
        match self.end {
            WalkEnd::Mapped(m) => Some(m),
            _ => None,
        }
    }

    /// The `PTE_PROTNONE` page holding the address, if one does.
    pub fn prot_none_mapping(&self) -> Option<Mapping> {
        match self.end {
            WalkEnd::ProtNone(m) => Some(m),
            _ => None,
        }
    }
}

/// Follow `virt` down from the root table `root`.
pub fn walk(mem: &impl TableMemory, root: PhysFrame, virt: VirtAddr) -> Walk {
    let empty = Step { level: Level::L4, table: root, index: 0, entry: Entry(0) };
    let mut w = Walk { steps: [empty; 4], len: 0, end: WalkEnd::NotPresent(Level::L4) };
    let (mut table, mut level, mut rights) = (root, Level::L4, PathRights::ALL);
    loop {
        let index = level.index_of(virt);
        let Some(raw) = mem.read(table, index) else {
            w.end = WalkEnd::Unreadable(level, table);
            return w;
        };
        let entry = Entry(raw);
        w.steps[w.len] = Step { level, table, index, entry };
        w.len += 1;
        if !entry.is_present() {
            if entry.is_prot_none()
                && let Some(size) = entry.page_size(level)
            {
                w.end = WalkEnd::ProtNone(rights.leaf(virt.align_down(size.bytes()), entry, size));
                return w;
            }
            w.end = WalkEnd::NotPresent(level);
            return w;
        }
        if let Some(size) = entry.page_size(level) {
            w.end = WalkEnd::Mapped(rights.leaf(virt.align_down(size.bytes()), entry, size));
            return w;
        }
        rights = rights.and(entry);
        table = entry.table();
        level = level.below().expect("every L1 entry is a page");
    }
}

/// The physical address `virt` maps to, if it is mapped.
pub fn translate(mem: &impl TableMemory, root: PhysFrame, virt: VirtAddr) -> Option<PhysAddr> {
    walk(mem, root, virt).mapping()?.phys_of(virt)
}

/// Why [`map`] failed. Nothing is mapped when it fails (though tables it
/// created on the way down stay, empty).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    /// The virtual or physical address is not aligned to the page size.
    Misaligned,
    /// Something is already mapped there: a page of this size (including a
    /// `PTE_PROTNONE` page), a larger page covering it, or (for a 2 MiB or
    /// 1 GiB page) a table of smaller pages.
    AlreadyMapped,
    /// No frame for a new table.
    OutOfMemory,
    /// A table on the way down could not be read.
    Unreadable(PhysFrame),
    /// A user-accessible (`USER`) mapping was requested in the kernel upper
    /// half (`L4[256..512]`).
    UserInUpperHalf,
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MapError::Misaligned => f.write_str("address not aligned to the page size"),
            MapError::AlreadyMapped => f.write_str("already mapped"),
            MapError::OutOfMemory => f.write_str("out of memory for page tables"),
            MapError::Unreadable(t) => write!(f, "page table {t} unreadable"),
            MapError::UserInUpperHalf => f.write_str("user mapping not allowed in kernel upper half"),
        }
    }
}

/// Map the page of `size` at `virt` to the physical page starting at
/// `phys`, with `attrs`. The caller flushes nothing: the entry was not
/// present, so no TLB holds it.
///
/// User-accessible mappings (`attrs.user()`) are allowed only in the lower half
/// (`L4[0..256]`); upper-half addresses fail with [`MapError::UserInUpperHalf`]
/// without allocating tables.
pub fn map(
    mem: &mut impl TableMemoryMut,
    root: PhysFrame,
    virt: VirtAddr,
    phys: PhysFrame,
    size: PageSize,
    attrs: Attrs,
) -> Result<(), MapError> {
    if !virt.is_aligned(size.bytes()) || !phys.start().is_aligned(size.bytes()) {
        return Err(MapError::Misaligned);
    }
    let level = size.level();
    let table = ensure_leaf_table(mem, root, virt, level, attrs.user())?;
    let index = level.index_of(virt);
    let entry = Entry(mem.read(table, index).ok_or(MapError::Unreadable(table))?);
    if entry.is_present() || entry.is_prot_none() {
        return Err(MapError::AlreadyMapped);
    }
    mem.write(table, index, attrs.leaf(phys, size));
    Ok(())
}

/// Ensure every 4 KiB user leaf in the page-aligned range has a table.
/// Existing leaves (including PROT_NONE) are untouched, even on failure.
/// Successfully linked tables remain available for subsequent mappings.
pub fn prepare_user_tables(
    mem: &mut impl TableMemoryMut,
    root: PhysFrame,
    range: core::ops::Range<u64>,
) -> Result<(), MapError> {
    if !range.start.is_multiple_of(Level::L1.span()) || !range.end.is_multiple_of(Level::L1.span()) {
        return Err(MapError::Misaligned);
    }
    if range.is_empty() {
        return Ok(());
    }
    if !VirtAddr::new(range.end - 1).is_some_and(|va| va.is_lower_half()) {
        return Err(MapError::UserInUpperHalf);
    }
    let span = Level::L2.span();
    for addr in ((range.start & !(span - 1))..range.end).step_by(span as usize) {
        let va = VirtAddr::new(addr).ok_or(MapError::UserInUpperHalf)?;
        ensure_leaf_table(mem, root, va, Level::L1, true)?;
    }
    Ok(())
}

fn ensure_leaf_table(
    mem: &mut impl TableMemoryMut,
    root: PhysFrame,
    virt: VirtAddr,
    target: Level,
    user_table: bool,
) -> Result<PhysFrame, MapError> {
    if user_table && !virt.is_lower_half() {
        return Err(MapError::UserInUpperHalf);
    }
    let (mut table, mut level) = (root, Level::L4);
    while level != target {
        let index = level.index_of(virt);
        let entry = Entry(mem.read(table, index).ok_or(MapError::Unreadable(table))?);
        table = if !entry.is_present() {
            if entry.is_prot_none() && entry.is_leaf(level) {
                return Err(MapError::AlreadyMapped);
            }
            let new = mem.alloc_table().ok_or(MapError::OutOfMemory)?;
            mem.write(table, index, table_entry(new, user_table));
            new
        } else if entry.is_leaf(level) {
            return Err(MapError::AlreadyMapped);
        } else {
            if user_table && !entry.has(USER) {
                mem.write(table, index, entry.raw() | USER);
            }
            entry.table()
        };
        level = level.below().expect("the leaf level is L1 at the lowest");
    }
    Ok(table)
}

/// Ensure kernel upper-half L4 entry `slot` (`256..512`) points to a present
/// supervisor-only L3 table, allocating a zeroed table frame if empty.
///
/// Used during `mm::init` to pre-allocate L3 tables for the 6 dynamic kernel
/// L4 slots (`384, 385, 416, 417, 448, 449`) so copying `L4[256..512]` into a
/// new process's `AddressSpace` shares all future kernel growth automatically.
/// Panics if `slot` is outside `256..512` or if an existing entry has `USER`.
pub fn ensure_l3_table(mem: &mut impl TableMemoryMut, root: PhysFrame, slot: usize) -> Result<PhysFrame, MapError> {
    assert!((ENTRIES / 2..ENTRIES).contains(&slot), "kernel L4 slot {slot} must be in upper half (256..512)");
    let entry = Entry(mem.read(root, slot).ok_or(MapError::Unreadable(root))?);
    if entry.is_present() {
        assert!(!entry.has(USER), "kernel L4 slot {slot} must not have USER set");
        return Ok(entry.table());
    }
    let new = mem.alloc_table().ok_or(MapError::OutOfMemory)?;
    mem.write(root, slot, table_entry(new, false));
    Ok(new)
}

/// Map `[virt, virt + len)` to `[phys, phys + len)` (both page aligned)
/// with 2 MiB pages where a whole one fits (both addresses 2 MiB aligned)
/// and 4 KiB pages elsewhere. All or nothing: if a page can't be mapped, the
/// pages already mapped are unmapped again, calling `flushed` with each (the
/// CPU may have cached them), and the error is returned.
pub fn map_range(
    mem: &mut impl TableMemoryMut,
    root: PhysFrame,
    virt: VirtAddr,
    phys: PhysFrame,
    len: u64,
    attrs: Attrs,
    mut flushed: impl FnMut(VirtAddr),
) -> Result<(), MapError> {
    let big = PageSize::Size2M.bytes();
    let mut off = 0;
    while off < len {
        let (v, p) = (virt.checked_add(off), phys.start().checked_add(off));
        let (Some(v), Some(p)) = (v, p) else { return Err(MapError::Misaligned) };
        let size = if v.is_aligned(big) && p.is_aligned(big) && len - off >= big {
            PageSize::Size2M
        } else {
            PageSize::Size4K
        };
        let frame = PhysFrame::from_start(p).ok_or(MapError::Misaligned)?;
        if let Err(e) = map(mem, root, v, frame, size, attrs) {
            // Undo by what each unmap removed: a 2 MiB page goes in one step.
            let mut undo = 0;
            while undo < off {
                let at = virt.checked_add(undo).expect("mapped above");
                let m = unmap(mem, root, at).expect("a page this call just mapped");
                flushed(at);
                undo += m.size.bytes();
            }
            return Err(e);
        }
        off += size.bytes();
    }
    Ok(())
}

/// Why [`unmap`] failed. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmapError {
    NotMapped,
    /// `virt` is inside a page but not its first byte.
    NotPageStart,
    Unreadable(PhysFrame),
}

impl fmt::Display for UnmapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnmapError::NotMapped => f.write_str("not mapped"),
            UnmapError::NotPageStart => f.write_str("not the start of a page"),
            UnmapError::Unreadable(t) => write!(f, "page table {t} unreadable"),
        }
    }
}

/// Unmap the page starting at `virt` (present or `PTE_PROTNONE`) and return
/// what it mapped (including its physical frame). The caller must then
/// invalidate the TLB entry for `virt`.
pub fn unmap(mem: &mut impl TableMemoryMut, root: PhysFrame, virt: VirtAddr) -> Result<Mapping, UnmapError> {
    let w = walk(mem, root, virt);
    let m = match w.end {
        WalkEnd::Mapped(m) | WalkEnd::ProtNone(m) => m,
        WalkEnd::NotPresent(_) => return Err(UnmapError::NotMapped),
        WalkEnd::Unreadable(_, t) => return Err(UnmapError::Unreadable(t)),
    };
    if m.virt != virt {
        return Err(UnmapError::NotPageStart);
    }
    let leaf = *w.steps().last().expect("a mapped walk read its leaf");
    mem.write(leaf.table, leaf.index, 0);
    Ok(m)
}

/// Why [`protect`] failed. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectError {
    NotMapped,
    /// `virt` is inside a page but not its first byte.
    NotPageStart,
    /// A user-accessible (`USER`) protection was requested in the kernel upper
    /// half (`L4[256..512]`).
    UserInUpperHalf,
    /// The resulting leaf attributes violate page-table invariants (for example
    /// clearing `USER` on a `PTE_DEVICE` leaf, giving a user leaf
    /// `Cache::WriteCombining`, combining `PTE_SHARED` and `PTE_DEVICE`, or
    /// encountering an unsupported PAT slot).
    InvalidAttrs,
    Unreadable(PhysFrame),
}

impl fmt::Display for ProtectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtectError::NotMapped => f.write_str("not mapped"),
            ProtectError::NotPageStart => f.write_str("not the start of a page"),
            ProtectError::UserInUpperHalf => f.write_str("user mapping not allowed in kernel upper half"),
            ProtectError::InvalidAttrs => f.write_str("invalid resulting leaf attributes"),
            ProtectError::Unreadable(t) => write!(f, "page table {t} unreadable"),
        }
    }
}

/// Update the attributes of an existing mapped page (present or `PTE_PROTNONE`)
/// at `virt` in place, preserving its physical frame, `PTE_SHARED`,
/// `PTE_DEVICE`, and memory type (PAT/PWT/PCD) across `Present <-> PTE_PROTNONE`
/// transitions. Validates the resulting attributes before writing any entry so
/// a refusal leaves the page tables unchanged. Returns the previous
/// [`Mapping`] (including hardware `dirty`). The caller must invalidate the
/// TLB entry for `virt` if the previous mapping was present.
pub fn protect(
    mem: &mut impl TableMemoryMut,
    root: PhysFrame,
    virt: VirtAddr,
    attrs: Attrs,
) -> Result<Mapping, ProtectError> {
    if attrs.user() && !virt.is_lower_half() {
        return Err(ProtectError::UserInUpperHalf);
    }
    let w = walk(mem, root, virt);
    let m = match w.end {
        WalkEnd::Mapped(m) | WalkEnd::ProtNone(m) => m,
        WalkEnd::NotPresent(_) => return Err(ProtectError::NotMapped),
        WalkEnd::Unreadable(_, t) => return Err(ProtectError::Unreadable(t)),
    };
    if m.virt != virt {
        return Err(ProtectError::NotPageStart);
    }
    // Rights may change, but ownership and the PAT slot belong to the old leaf.
    let effective =
        Attrs { shared: m.shared, device: m.device, cache: m.cache().ok_or(ProtectError::InvalidAttrs)?, ..attrs };
    if (effective.device && (effective.shared || !effective.user))
        || (effective.user && !matches!(effective.cache, Cache::WriteBack | Cache::Uncached))
    {
        return Err(ProtectError::InvalidAttrs);
    }
    let steps = w.steps();
    if effective.user() {
        for s in &steps[..steps.len() - 1] {
            if !s.entry.has(USER) {
                mem.write(s.table, s.index, s.entry.raw() | USER);
            }
        }
    }
    let leaf = *steps.last().expect("a mapped walk read its leaf");
    mem.write(leaf.table, leaf.index, effective.leaf(m.phys, m.size));
    Ok(m)
}

/// The canonical virtual address with these 48 low bits (sign-extended from
/// bit 47).
fn canonical(raw: u64) -> VirtAddr {
    VirtAddr::new(((raw << 16) as i64 >> 16) as u64).expect("sign-extended addresses are canonical")
}

/// Call `f` with every present page under `root`, in address order, with
/// the rights combined over every level. Returns the first table that could
/// not be read, if any (the pages under it are skipped).
pub fn for_each_mapping(mem: &impl TableMemory, root: PhysFrame, mut f: impl FnMut(Mapping)) -> Result<(), PhysFrame> {
    fn go(
        mem: &impl TableMemory,
        level: Level,
        table: PhysFrame,
        base: u64,
        rights: PathRights,
        f: &mut dyn FnMut(Mapping),
        unreadable: &mut Option<PhysFrame>,
    ) {
        for index in 0..ENTRIES {
            let Some(raw) = mem.read(table, index) else {
                unreadable.get_or_insert(table);
                return;
            };
            let entry = Entry(raw);
            if !entry.is_present() {
                continue;
            }
            let base = base | (index as u64) << level.shift();
            match (entry.page_size(level), level.below()) {
                (Some(size), _) => f(rights.leaf(canonical(base), entry, size)),
                (None, Some(below)) => go(mem, below, entry.table(), base, rights.and(entry), f, unreadable),
                (None, None) => unreachable!("every L1 entry is a page"),
            }
        }
    }
    let mut unreadable = None;
    go(mem, Level::L4, root, 0, PathRights::ALL, &mut f, &mut unreadable);
    unreadable.map_or(Ok(()), Err)
}

/// Call `f` with every leaf page under `root` in `l4_slots` (both present and
/// `PTE_PROTNONE` leaves), in address order. Intended for per-process address
/// space teardown (`l4_slots = 0..256`), where `PTE_PROTNONE` frames must still
/// be discovered and freed without touching kernel `L4[256..512]`.
pub fn for_each_leaf_in(
    mem: &impl TableMemory,
    root: PhysFrame,
    l4_slots: Range<usize>,
    mut f: impl FnMut(Mapping),
) -> Result<(), PhysFrame> {
    struct Sweep<'a, M: TableMemory> {
        mem: &'a M,
        f: &'a mut dyn FnMut(Mapping),
        unreadable: Option<PhysFrame>,
    }
    impl<M: TableMemory> Sweep<'_, M> {
        fn go(&mut self, level: Level, table: PhysFrame, indices: Range<usize>, base: u64, rights: PathRights) {
            for index in indices {
                let Some(raw) = self.mem.read(table, index) else {
                    self.unreadable.get_or_insert(table);
                    return;
                };
                let entry = Entry(raw);
                let base = base | (index as u64) << level.shift();
                if !entry.is_present() {
                    if entry.is_prot_none()
                        && let Some(size) = entry.page_size(level)
                    {
                        (self.f)(rights.leaf(canonical(base), entry, size));
                    }
                    continue;
                }
                match (entry.page_size(level), level.below()) {
                    (Some(size), _) => (self.f)(rights.leaf(canonical(base), entry, size)),
                    (None, Some(below)) => self.go(below, entry.table(), 0..ENTRIES, base, rights.and(entry)),
                    (None, None) => unreachable!("every L1 entry is a page"),
                }
            }
        }
    }
    let slots = l4_slots.start.min(ENTRIES)..l4_slots.end.min(ENTRIES);
    let mut sweep = Sweep { mem, f: &mut f, unreadable: None };
    sweep.go(Level::L4, root, slots, 0, PathRights::ALL);
    sweep.unreadable.map_or(Ok(()), Err)
}

/// Call `f` with every table frame under `root` (including `root`). Returns
/// how many it visited, or the first table that could not be read (the
/// tables under it are not visited).
pub fn for_each_table(
    mem: &impl TableMemory,
    root: PhysFrame,
    mut f: impl FnMut(PhysFrame),
) -> Result<usize, PhysFrame> {
    fn go(
        mem: &impl TableMemory,
        level: Level,
        table: PhysFrame,
        f: &mut dyn FnMut(PhysFrame),
        unreadable: &mut Option<PhysFrame>,
    ) -> usize {
        f(table);
        let mut n = 1;
        let Some(below) = level.below() else { return n };
        for index in 0..ENTRIES {
            let Some(raw) = mem.read(table, index) else {
                unreadable.get_or_insert(table);
                return n;
            };
            let entry = Entry(raw);
            if entry.is_present() && !entry.is_leaf(level) {
                n += go(mem, below, entry.table(), f, unreadable);
            }
        }
        n
    }
    let mut unreadable = None;
    let n = go(mem, Level::L4, root, &mut f, &mut unreadable);
    unreadable.map_or(Ok(n), Err)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::vec::Vec;

    /// Page-table frames in a map, with an optional allocation limit and
    /// frames that "can't be read".
    struct FakeMem {
        tables: BTreeMap<u64, [u64; ENTRIES]>,
        next: u64,
        allocs_left: usize,
        unreadable: BTreeSet<u64>,
    }

    impl FakeMem {
        /// A memory with an empty root table; returns it and the root.
        fn new() -> (Self, PhysFrame) {
            let mut m = FakeMem {
                tables: BTreeMap::new(),
                next: 0x10_0000,
                allocs_left: usize::MAX,
                unreadable: BTreeSet::new(),
            };
            let root = m.alloc_table().unwrap();
            (m, root)
        }

        fn entry(&self, table: PhysFrame, index: usize) -> u64 {
            self.tables[&table.as_u64()][index]
        }

        fn set(&mut self, table: PhysFrame, index: usize, value: u64) {
            self.tables.get_mut(&table.as_u64()).unwrap()[index] = value;
        }

        /// The table holding `virt`'s entry at `level` (which must exist).
        fn table_at(&self, root: PhysFrame, virt: VirtAddr, level: Level) -> PhysFrame {
            let (mut t, mut l) = (root, Level::L4);
            while l != level {
                t = Entry(self.entry(t, l.index_of(virt))).table();
                l = l.below().unwrap();
            }
            t
        }
    }

    impl TableMemory for FakeMem {
        fn read(&self, table: PhysFrame, index: usize) -> Option<u64> {
            if self.unreadable.contains(&table.as_u64()) {
                return None;
            }
            Some(self.tables.get(&table.as_u64()).expect("read of a frame that is not a table")[index])
        }
    }

    impl TableMemoryMut for FakeMem {
        fn write(&mut self, table: PhysFrame, index: usize, value: u64) {
            assert!(!self.unreadable.contains(&table.as_u64()), "write to an unreadable table");
            self.tables.get_mut(&table.as_u64()).expect("write to a frame that is not a table")[index] = value;
        }

        fn alloc_table(&mut self) -> Option<PhysFrame> {
            self.allocs_left = self.allocs_left.checked_sub(1)?;
            let f = PhysFrame::from_u64(self.next).unwrap();
            self.next += FRAME_SIZE;
            self.tables.insert(f.as_u64(), [0; ENTRIES]);
            Some(f)
        }
    }

    fn v(a: u64) -> VirtAddr {
        VirtAddr::new(a).unwrap()
    }

    fn p(a: u64) -> PhysAddr {
        PhysAddr::new(a).unwrap()
    }

    fn f(a: u64) -> PhysFrame {
        PhysFrame::from_u64(a).unwrap()
    }

    const KERNEL: u64 = 0xffff_ffff_8000_0000;
    const HHDM: u64 = 0xffff_8000_0000_0000;
    const K: u64 = 4096;
    const M2: u64 = 1 << 21;
    const G1: u64 = 1 << 30;

    #[test]
    fn indices_split_the_address() {
        let a = v(KERNEL + 5 * K + 0x123);
        assert_eq!([Level::L4, Level::L3, Level::L2, Level::L1].map(|l| l.index_of(a)), [511, 510, 0, 5]);
        assert_eq!(Level::L4.index_of(v(HHDM)), 256);
        assert_eq!(canonical((511 << 39) | (510 << 30) | (5 << 12)), v(KERNEL + 5 * K));
        assert_eq!(canonical(256 << 39), v(HHDM));
        assert_eq!(canonical((1 << 39) | (2 << 30)), v((1 << 39) | (2 << 30)));
    }

    #[test]
    fn a_4k_page_maps_and_translates() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(KERNEL + 5 * K), f(0x20_5000), PageSize::Size4K, Attrs::CODE).unwrap();
        assert_eq!(translate(&m, root, v(KERNEL + 5 * K + 0x123)), Some(p(0x20_5123)));
        assert_eq!(translate(&m, root, v(KERNEL + 6 * K)), None);
        let w = walk(&m, root, v(KERNEL + 5 * K + 0x123));
        assert_eq!(
            w.steps().iter().map(|s| (s.level, s.index)).collect::<Vec<_>>(),
            [(Level::L4, 511), (Level::L3, 510), (Level::L2, 0), (Level::L1, 5)]
        );
        assert_eq!(w.steps()[0].table, root);
        let mapping = w.mapping().unwrap();
        assert_eq!((mapping.virt, mapping.phys, mapping.size), (v(KERNEL + 5 * K), f(0x20_5000), PageSize::Size4K));
        assert!(!mapping.writable && mapping.executable && !mapping.user);
        assert_eq!(mapping.cache(), Some(Cache::WriteBack));
        // The leaf alone carries the rights; tables are permissive.
        let leaf = w.steps()[3].entry;
        assert_eq!(leaf.raw(), PRESENT | 0x20_5000);
        for s in &w.steps()[..3] {
            assert_eq!(s.entry.raw() & !ADDR_4K, PRESENT | WRITABLE, "{s:?}");
        }
    }

    #[test]
    fn data_is_writable_and_not_executable() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(KERNEL), f(0x30_0000), PageSize::Size4K, Attrs::DATA).unwrap();
        map(&mut m, root, v(KERNEL + K), f(0x30_1000), PageSize::Size4K, Attrs::RODATA).unwrap();
        let data = walk(&m, root, v(KERNEL)).mapping().unwrap();
        assert!(data.writable && !data.executable);
        let ro = walk(&m, root, v(KERNEL + K)).mapping().unwrap();
        assert!(!ro.writable && !ro.executable);
        assert_eq!(walk(&m, root, v(KERNEL)).steps()[3].entry.raw(), PRESENT | WRITABLE | NO_EXECUTE | 0x30_0000);
        // No named combination is both writable and executable.
        for a in [Attrs::CODE, Attrs::RODATA, Attrs::DATA, Attrs::MMIO, Attrs::FRAMEBUFFER] {
            assert!(!(a.writable() && a.executable()), "{a:?}");
        }
    }

    #[test]
    fn huge_pages_translate_with_their_offset() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(HHDM + 2 * M2), f(4 * M2), PageSize::Size2M, Attrs::DATA).unwrap();
        map(&mut m, root, v(HHDM + 3 * G1), f(G1), PageSize::Size1G, Attrs::DATA).unwrap();
        assert_eq!(translate(&m, root, v(HHDM + 2 * M2 + 0x1_2345)), Some(p(4 * M2 + 0x1_2345)));
        assert_eq!(translate(&m, root, v(HHDM + 3 * G1 + 0x123_4567)), Some(p(G1 + 0x123_4567)));
        let w2 = walk(&m, root, v(HHDM + 2 * M2 + 5));
        assert_eq!(w2.steps().len(), 3);
        assert_eq!(w2.mapping().unwrap().size, PageSize::Size2M);
        let w1 = walk(&m, root, v(HHDM + 3 * G1));
        assert_eq!(w1.steps().len(), 2);
        assert_eq!(w1.mapping().unwrap().size, PageSize::Size1G);
        // Huge pages unmap whole.
        assert_eq!(unmap(&mut m, root, v(HHDM + 3 * G1)).map(|m| (m.phys, m.size)), Ok((f(G1), PageSize::Size1G)));
        assert_eq!(translate(&m, root, v(HHDM + 3 * G1 + 0x123_4567)), None);
        assert_eq!(translate(&m, root, v(HHDM + 2 * M2)), Some(p(4 * M2)));
    }

    #[test]
    fn the_pat_bit_moves_with_the_page_size() {
        // Write-combining is slot 5: PWT plus the PAT bit, which is bit 7 in
        // a 4 KiB entry and bit 12 in a huge one (where bit 7 means "huge").
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(HHDM), f(0x8000_0000), PageSize::Size4K, Attrs::FRAMEBUFFER).unwrap();
        map(&mut m, root, v(HHDM + M2), f(0x8020_0000), PageSize::Size2M, Attrs::FRAMEBUFFER).unwrap();
        map(&mut m, root, v(HHDM + 2 * M2), f(0x8040_0000), PageSize::Size2M, Attrs::MMIO).unwrap();
        map(&mut m, root, v(HHDM + G1), f(G1), PageSize::Size1G, Attrs::FRAMEBUFFER).unwrap();
        let small = walk(&m, root, v(HHDM)).steps()[3].entry;
        assert_eq!(small.raw() & (PWT | PCD | PAT_4K | PAT_HUGE), PWT | PAT_4K);
        let huge = walk(&m, root, v(HHDM + M2)).steps()[2].entry;
        assert_eq!(huge.raw() & (PWT | PCD | HUGE | PAT_HUGE), PWT | HUGE | PAT_HUGE);
        let giant = walk(&m, root, v(HHDM + G1)).steps()[1].entry;
        assert_eq!(giant.raw() & (PWT | PCD | HUGE | PAT_HUGE), PWT | HUGE | PAT_HUGE);
        for a in [HHDM, HHDM + M2, HHDM + G1] {
            assert_eq!(walk(&m, root, v(a)).mapping().unwrap().cache(), Some(Cache::WriteCombining));
        }
        assert_eq!(walk(&m, root, v(HHDM + 2 * M2)).mapping().unwrap().cache(), Some(Cache::Uncached));
        // The PAT bit (12) of a huge entry is not part of its address.
        assert_eq!(translate(&m, root, v(HHDM + M2 + 7)), Some(p(0x8020_0007)));
        assert_eq!(translate(&m, root, v(HHDM + G1 + 0x1234)), Some(p(G1 + 0x1234)));
    }

    #[test]
    fn rights_combine_over_every_level() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(KERNEL), f(0x40_0000), PageSize::Size4K, Attrs::CODE).unwrap();
        // Make the leaf writable too, by hand (Attrs can't), so every right
        // starts out granted.
        let l1 = m.table_at(root, v(KERNEL), Level::L1);
        m.set(l1, 0, m.entry(l1, 0) | WRITABLE);
        let l2 = m.table_at(root, v(KERNEL), Level::L2);
        let sweep = |m: &FakeMem| {
            let mut got = Vec::new();
            for_each_mapping(m, root, |mp| got.push(mp)).unwrap();
            assert_eq!(got.len(), 1);
            got[0]
        };
        let before = walk(&m, root, v(KERNEL)).mapping().unwrap();
        assert!(before.writable && before.executable);
        assert_eq!(sweep(&m), before);
        let e = m.entry(l2, 0);
        m.set(l2, 0, e & !WRITABLE);
        assert!(!walk(&m, root, v(KERNEL)).mapping().unwrap().writable);
        assert!(!sweep(&m).writable, "sweeps combine rights too");
        m.set(l2, 0, e | NO_EXECUTE);
        let after = walk(&m, root, v(KERNEL)).mapping().unwrap();
        assert!(after.writable && !after.executable);
        assert_eq!(sweep(&m), after);
        // User only if every level says so.
        assert!(!after.user);
        let mut path = Vec::new();
        for level in [Level::L4, Level::L3, Level::L2, Level::L1] {
            path.push((m.table_at(root, v(KERNEL), level), level.index_of(v(KERNEL))));
        }
        for &(t, i) in &path[1..] {
            m.set(t, i, m.entry(t, i) | USER);
        }
        assert!(!walk(&m, root, v(KERNEL)).mapping().unwrap().user, "the root entry lacks USER");
        let (t, i) = path[0];
        m.set(t, i, m.entry(t, i) | USER);
        assert!(walk(&m, root, v(KERNEL)).mapping().unwrap().user);
        assert!(sweep(&m).user);
    }

    #[test]
    fn mapping_over_something_is_refused() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(HHDM), f(0), PageSize::Size2M, Attrs::DATA).unwrap();
        map(&mut m, root, v(HHDM + M2), f(M2), PageSize::Size4K, Attrs::DATA).unwrap();
        let tables = m.tables.len();
        // The same page; a small page inside a huge one; a huge page over a
        // table of small pages; a 1 GiB page over a table of 2 MiB ones.
        assert_eq!(map(&mut m, root, v(HHDM + M2), f(0), PageSize::Size4K, Attrs::DATA), Err(MapError::AlreadyMapped));
        assert_eq!(map(&mut m, root, v(HHDM + K), f(0), PageSize::Size4K, Attrs::DATA), Err(MapError::AlreadyMapped));
        assert_eq!(map(&mut m, root, v(HHDM + M2), f(0), PageSize::Size2M, Attrs::DATA), Err(MapError::AlreadyMapped));
        assert_eq!(map(&mut m, root, v(HHDM), f(0), PageSize::Size1G, Attrs::DATA), Err(MapError::AlreadyMapped));
        assert_eq!(m.tables.len(), tables, "a refused map allocates nothing");
        assert_eq!(translate(&m, root, v(HHDM + K)), Some(p(K)), "and changes nothing");
        assert_eq!(translate(&m, root, v(HHDM + M2)), Some(p(M2)));
    }

    #[test]
    fn an_empty_table_still_blocks_a_huge_page() {
        // Documented behaviour: tables are never freed, so unmapping the last
        // small page leaves its (now empty) table, which refuses a 2 MiB map.
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(HHDM), f(0x5000), PageSize::Size4K, Attrs::DATA).unwrap();
        unmap(&mut m, root, v(HHDM)).unwrap();
        assert_eq!(walk(&m, root, v(HHDM)).end(), WalkEnd::NotPresent(Level::L1));
        assert_eq!(map(&mut m, root, v(HHDM), f(0), PageSize::Size2M, Attrs::DATA), Err(MapError::AlreadyMapped));
        map(&mut m, root, v(HHDM + K), f(0x6000), PageSize::Size4K, Attrs::DATA).unwrap();
    }

    #[test]
    fn misaligned_maps_are_refused() {
        let (mut m, root) = FakeMem::new();
        let cases = [
            (HHDM + 8, 0, PageSize::Size4K),
            (HHDM + K, 0, PageSize::Size2M),
            (HHDM, K, PageSize::Size2M),
            (HHDM + M2, 0, PageSize::Size1G),
            (HHDM, M2, PageSize::Size1G),
        ];
        for (virt, phys, size) in cases {
            assert_eq!(map(&mut m, root, v(virt), f(phys), size, Attrs::DATA), Err(MapError::Misaligned));
        }
        assert_eq!(m.tables.len(), 1);
    }

    #[test]
    fn running_out_of_table_frames_maps_nothing() {
        let (mut m, root) = FakeMem::new();
        m.allocs_left = 2; // a 4 KiB page under an empty root needs 3
        assert_eq!(map(&mut m, root, v(KERNEL), f(0), PageSize::Size4K, Attrs::DATA), Err(MapError::OutOfMemory));
        assert_eq!(translate(&m, root, v(KERNEL)), None);
        m.allocs_left = 1; // the two tables from the failed attempt are reused
        map(&mut m, root, v(KERNEL), f(0x5000), PageSize::Size4K, Attrs::DATA).unwrap();
        assert_eq!(translate(&m, root, v(KERNEL)), Some(p(0x5000)));
    }

    #[test]
    fn preparing_user_tables_preserves_old_leaves_and_reserves_across_boundaries() {
        let (mut m, root) = FakeMem::new();
        let boundary = Level::L2.span();
        let page = Level::L1.span();
        let first = boundary - page;
        let range = first..boundary + page;
        map(&mut m, root, v(first), f(0), PageSize::Size4K, Attrs::USER_NONE).unwrap();
        m.allocs_left = 0;
        assert_eq!(prepare_user_tables(&mut m, root, range.clone()), Err(MapError::OutOfMemory));
        assert_eq!(walk(&m, root, v(first)).prot_none_mapping().unwrap().phys, f(0));
        m.allocs_left = 1;
        prepare_user_tables(&mut m, root, range).unwrap();
        assert_eq!(m.allocs_left, 0);
        assert_eq!(unmap(&mut m, root, v(first)).unwrap().phys, f(0));
        for addr in [first, boundary] {
            map(&mut m, root, v(addr), f(addr), PageSize::Size4K, Attrs::USER_RW).unwrap();
        }
    }

    #[test]
    fn unmap_returns_the_page_and_leaves_the_rest() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(KERNEL), f(0x5000), PageSize::Size4K, Attrs::DATA).unwrap();
        map(&mut m, root, v(KERNEL + K), f(0x6000), PageSize::Size4K, Attrs::DATA).unwrap();
        map(&mut m, root, v(HHDM), f(0), PageSize::Size2M, Attrs::DATA).unwrap();
        let got = unmap(&mut m, root, v(KERNEL)).unwrap();
        assert_eq!((got.virt, got.phys, got.size, got.writable), (v(KERNEL), f(0x5000), PageSize::Size4K, true));
        assert_eq!(translate(&m, root, v(KERNEL)), None);
        assert_eq!(translate(&m, root, v(KERNEL + K)), Some(p(0x6000)));
        assert_eq!(unmap(&mut m, root, v(KERNEL)), Err(UnmapError::NotMapped));
        assert_eq!(unmap(&mut m, root, v(HHDM + K)), Err(UnmapError::NotPageStart));
        assert_eq!(translate(&m, root, v(HHDM + K)), Some(p(K)), "a refused unmap changes nothing");
        assert_eq!(unmap(&mut m, root, v(HHDM)).map(|m| m.size), Ok(PageSize::Size2M));
        assert_eq!(translate(&m, root, v(HHDM + K)), None);
        assert_eq!(unmap(&mut m, root, v(0x1000)), Err(UnmapError::NotMapped));
    }

    #[test]
    fn unreadable_tables_stop_the_walk_and_are_reported() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(KERNEL), f(0x5000), PageSize::Size4K, Attrs::DATA).unwrap();
        let l2 = m.table_at(root, v(KERNEL), Level::L2);
        m.unreadable.insert(l2.as_u64());
        let w = walk(&m, root, v(KERNEL));
        assert_eq!(w.end(), WalkEnd::Unreadable(Level::L2, l2));
        assert_eq!(w.steps().len(), 2);
        assert_eq!(translate(&m, root, v(KERNEL)), None);
        assert_eq!(
            map(&mut m, root, v(KERNEL + K), f(0), PageSize::Size4K, Attrs::DATA),
            Err(MapError::Unreadable(l2))
        );
        assert_eq!(unmap(&mut m, root, v(KERNEL)), Err(UnmapError::Unreadable(l2)));
        assert_eq!(for_each_mapping(&m, root, |_| panic!("nothing is reachable")), Err(l2));
        // The table sweep visits the unreadable table but says it couldn't
        // look inside, so its children are known to be missing.
        let mut seen = Vec::new();
        assert_eq!(for_each_table(&m, root, |t| seen.push(t)), Err(l2));
        assert!(seen.contains(&l2));
        m.unreadable.insert(root.as_u64());
        assert_eq!(walk(&m, root, v(KERNEL)).end(), WalkEnd::Unreadable(Level::L4, root));
    }

    #[test]
    fn not_present_reports_the_level() {
        assert_eq!([Level::L1, Level::L2, Level::L3, Level::L4].map(Level::span), [4096, 1 << 21, 1 << 30, 1 << 39]);
        let (mut m, root) = FakeMem::new();
        assert_eq!(walk(&m, root, v(KERNEL)).end(), WalkEnd::NotPresent(Level::L4));
        map(&mut m, root, v(KERNEL), f(0x5000), PageSize::Size4K, Attrs::DATA).unwrap();
        assert_eq!(walk(&m, root, v(KERNEL + K)).end(), WalkEnd::NotPresent(Level::L1));
        assert_eq!(walk(&m, root, v(KERNEL + M2)).end(), WalkEnd::NotPresent(Level::L2));
        assert_eq!(walk(&m, root, v(KERNEL - G1)).end(), WalkEnd::NotPresent(Level::L3));
        assert_eq!(walk(&m, root, v(KERNEL + M2)).steps().len(), 3, "the non-present entry is a step");
    }

    #[test]
    fn sweeps_visit_every_page_and_table() {
        let (mut m, root) = FakeMem::new();
        map(&mut m, root, v(0x1000), f(0x9000), PageSize::Size4K, Attrs::DATA).unwrap();
        map(&mut m, root, v(HHDM + M2), f(M2), PageSize::Size2M, Attrs::DATA).unwrap();
        map(&mut m, root, v(KERNEL), f(0x5000), PageSize::Size4K, Attrs::CODE).unwrap();
        let mut seen = Vec::new();
        for_each_mapping(&m, root, |mp| seen.push((mp.virt, mp.phys, mp.size, mp.executable))).unwrap();
        assert_eq!(
            seen,
            [
                (v(0x1000), f(0x9000), PageSize::Size4K, false),
                (v(HHDM + M2), f(M2), PageSize::Size2M, false),
                (v(KERNEL), f(0x5000), PageSize::Size4K, true),
            ]
        );
        let mut tables = BTreeSet::new();
        let n = for_each_table(&m, root, |t| {
            tables.insert(t.as_u64());
        });
        assert_eq!(n, Ok(m.tables.len()));
        assert_eq!(tables, m.tables.keys().copied().collect());
    }

    #[test]
    fn ranges_use_huge_pages_where_they_fit() {
        let (mut m, root) = FakeMem::new();
        // 4 KiB up to the 2 MiB boundary, one 2 MiB page, then a 4 KiB tail.
        let (virt, phys, len) = (HHDM + M2 - 2 * K, M2 - 2 * K, 2 * K + M2 + K);
        map_range(&mut m, root, v(virt), f(phys), len, Attrs::DATA, |_| panic!("nothing to undo")).unwrap();
        let mut seen = Vec::new();
        for_each_mapping(&m, root, |mp| seen.push((mp.virt.as_u64() - HHDM, mp.size))).unwrap();
        assert_eq!(
            seen,
            [
                (M2 - 2 * K, PageSize::Size4K),
                (M2 - K, PageSize::Size4K),
                (M2, PageSize::Size2M),
                (2 * M2, PageSize::Size4K),
            ]
        );
        for off in [0, 2 * K, len - 1] {
            assert_eq!(translate(&m, root, v(virt + off)), Some(p(phys + off)));
        }
        assert_eq!(translate(&m, root, v(virt + len)), None, "nothing past the end");
        // Only 4 KiB pages when the physical side isn't 2 MiB aligned too.
        let (mut m, root) = FakeMem::new();
        map_range(&mut m, root, v(HHDM), f(K), M2, Attrs::DATA, |_| {}).unwrap();
        let mut sizes = BTreeSet::new();
        for_each_mapping(&m, root, |mp| {
            sizes.insert(mp.size.bytes());
        })
        .unwrap();
        assert_eq!(sizes, BTreeSet::from([K]));
    }

    #[test]
    fn a_failed_range_maps_nothing() {
        // A 2 MiB page, then a 4 KiB tail whose L1 table can't be allocated:
        // the rollback must remove the 2 MiB page in one step (stepping by
        // 4 KiB would find the rest "not mapped").
        let (mut m, root) = FakeMem::new();
        let base = HHDM + G1;
        // L3 + L2 for the 2 MiB page; the tail needs one more (L1).
        m.allocs_left = 2;
        let mut flushed = Vec::new();
        let got = map_range(&mut m, root, v(base), f(G1), M2 + K, Attrs::MMIO, |va| flushed.push(va));
        assert_eq!(got, Err(MapError::OutOfMemory));
        assert_eq!(flushed, [v(base)]);
        assert_eq!(for_each_mapping(&m, root, |mp| panic!("left mapped: {mp:?}")), Ok(()));
        // The same with several 4 KiB pages before the failure.
        let (mut m, root) = FakeMem::new();
        m.allocs_left = 3; // L3, L2, L1 for the first table of small pages
        let mut flushed = Vec::new();
        let got = map_range(&mut m, root, v(base + M2 - 2 * K), f(M2 - 2 * K), 3 * K + M2, Attrs::DATA, |va| {
            flushed.push(va.as_u64() - base)
        });
        // The 2 MiB page needs no new table, the tail's L1 table does.
        assert_eq!(got, Err(MapError::OutOfMemory));
        assert_eq!(flushed, [M2 - 2 * K, M2 - K, M2]);
        assert_eq!(for_each_mapping(&m, root, |mp| panic!("left mapped: {mp:?}")), Ok(()));
    }

    /// xorshift64: deterministic randomness without a dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn random_maps_and_unmaps_agree_with_a_model() {
        // Pages in a 16 MiB window centred on a 1 GiB boundary in the upper
        // half, so walks cross L3 entries (two L2 tables) and many L1 tables.
        let base = HHDM + G1 - 4 * M2;
        let sizes = [PageSize::Size4K, PageSize::Size2M];
        // [2M ok, 4K ok, refused over a page, refused by an empty table, unmap ok]
        let mut outcomes = [0usize; 5];
        for seed in 1..=20u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let (mut m, root) = FakeMem::new();
            // virt page start -> (phys, size, writable)
            let mut model: BTreeMap<u64, (u64, PageSize, bool)> = BTreeMap::new();
            let covering = |model: &BTreeMap<u64, (u64, PageSize, bool)>, a: u64| {
                model.range(..=a).next_back().filter(|&(&s, &(_, size, _))| a < s + size.bytes()).map(|(&s, &e)| (s, e))
            };
            for _ in 0..400 {
                let size = sizes[rng.below(2) as usize];
                let virt = base + rng.below(8 * M2 / size.bytes()) * size.bytes();
                if rng.below(3) == 0 {
                    // Half the time unmap a page that is mapped, so unmaps
                    // that succeed are common.
                    let virt = match model.keys().nth(rng.below(model.len().max(1) as u64) as usize) {
                        Some(&k) if rng.below(2) == 0 => k,
                        _ => virt,
                    };
                    let got = unmap(&mut m, root, v(virt));
                    match covering(&model, virt) {
                        Some((start, (phys, s, _))) if start == virt => {
                            assert_eq!(got.map(|g| (g.phys, g.size)), Ok((f(phys), s)));
                            model.remove(&start);
                            outcomes[4] += 1;
                        }
                        Some(_) => assert_eq!(got, Err(UnmapError::NotPageStart)),
                        None => assert_eq!(got, Err(UnmapError::NotMapped)),
                    }
                } else {
                    let phys = rng.below(1 << 30) & !(size.bytes() - 1);
                    let writable = rng.below(2) == 0;
                    let attrs = if writable { Attrs::DATA } else { Attrs::RODATA };
                    let got = map(&mut m, root, v(virt), f(phys), size, attrs);
                    let end = virt + size.bytes();
                    let overlaps = model.iter().any(|(&s, &(_, sz, _))| s < end && virt < s + sz.bytes());
                    match got {
                        Ok(()) => {
                            assert!(!overlaps, "mapped over an existing page at {virt:#x}");
                            model.insert(virt, (phys, size, writable));
                            outcomes[if size == PageSize::Size2M { 0 } else { 1 }] += 1;
                        }
                        Err(MapError::AlreadyMapped) if overlaps => outcomes[2] += 1,
                        Err(MapError::AlreadyMapped) => {
                            // Only the documented case: a 2 MiB map onto an
                            // (empty) table of small pages.
                            assert_eq!(size, PageSize::Size2M, "refused a free 4 KiB page at {virt:#x}");
                            assert_eq!(walk(&m, root, v(virt)).end(), WalkEnd::NotPresent(Level::L1), "{virt:#x}");
                            outcomes[3] += 1;
                        }
                        Err(e) => panic!("unexpected {e:?}"),
                    }
                }
                // Probe a few addresses, then compare the whole tree.
                for _ in 0..8 {
                    let a = base + rng.below(8 * M2);
                    let want = covering(&model, a).map(|(s, (phys, _, _))| p(phys + (a - s)));
                    assert_eq!(translate(&m, root, v(a)), want, "seed {seed}, address {a:#x}");
                }
            }
            let mut seen = BTreeMap::new();
            for_each_mapping(&m, root, |mp| {
                seen.insert(mp.virt.as_u64(), (mp.phys.as_u64(), mp.size, mp.writable));
            })
            .unwrap();
            assert_eq!(seen, model, "seed {seed}");
        }
        // Every kind of outcome happened, so no branch above is vacuous.
        assert!(outcomes.iter().all(|&n| n > 0), "outcomes {outcomes:?}");
    }

    #[test]
    fn user_mappings_allowed_in_lower_half_only() {
        let (mut m, root) = FakeMem::new();
        let user_va = v(0x0000_0000_0040_0000);
        let user_top_va = v(0x0000_7fff_ffff_e000);

        // User mapping in L4[0..256] sets USER on leaf AND all intermediate tables.
        map(&mut m, root, user_va, f(0x20_0000), PageSize::Size4K, Attrs::USER_RW).unwrap();
        map(&mut m, root, user_top_va, f(0x21_0000), PageSize::Size4K, Attrs::for_user(true, true, true)).unwrap();

        let w = walk(&m, root, user_va);
        let mp = w.mapping().unwrap();
        assert!(mp.present && mp.user && mp.writable && !mp.executable);
        for s in w.steps() {
            assert!(s.entry.has(USER), "level {:?} missing USER", s.level);
        }
        // Explicit user RWX is supported via Attrs::for_user.
        let rwx = walk(&m, root, user_top_va).mapping().unwrap();
        assert!(rwx.present && rwx.user && rwx.writable && rwx.executable);

        // Kernel upper half (L4[256..512]) strictly rejects USER, allocating nothing.
        let tables_before = m.tables.len();
        for upper in [HHDM, 0xffff_c000_0000_0000, KERNEL] {
            for attrs in [Attrs::USER_RO, Attrs::USER_RW, Attrs::USER_RX, Attrs::USER_NONE] {
                assert_eq!(
                    map(&mut m, root, v(upper), f(0x30_0000), PageSize::Size4K, attrs),
                    Err(MapError::UserInUpperHalf),
                    "upper={upper:#x} attrs={attrs:?}"
                );
            }
        }
        assert_eq!(m.tables.len(), tables_before, "rejected upper-half user maps allocate nothing");

        // Kernel mapping in upper half never sets USER on any level, and protect refuses USER there.
        map(&mut m, root, v(KERNEL), f(0x40_0000), PageSize::Size4K, Attrs::DATA).unwrap();
        let kw = walk(&m, root, v(KERNEL));
        assert!(!kw.mapping().unwrap().user);
        for s in kw.steps() {
            assert!(!s.entry.has(USER), "kernel level {:?} must not have USER", s.level);
        }
        assert_eq!(protect(&mut m, root, v(KERNEL), Attrs::USER_RW), Err(ProtectError::UserInUpperHalf));

        // Pre-allocating an L3 table in a dynamic kernel slot sets PRESENT|WRITABLE, never USER.
        let l3 = ensure_l3_table(&mut m, root, 384).unwrap();
        assert_eq!(ensure_l3_table(&mut m, root, 384), Ok(l3));
        let l4e = Entry(m.entry(root, 384));
        assert!(l4e.is_present() && l4e.has(WRITABLE) && !l4e.has(USER) && l4e.table() == l3);
    }

    #[test]
    fn prot_none_preserves_frame_across_round_trip_and_teardown() {
        let (mut m, root) = FakeMem::new();
        let va = v(0x0000_0000_0050_0000);
        let frame = f(0x55_0000);
        let va2 = v(0x0000_0000_0050_1000);
        let frame2 = f(0x56_0000);

        // Map RW, then downgrade to PROT_NONE: hardware PRESENT=0, software PTE_PROTNONE=1.
        map(&mut m, root, va, frame, PageSize::Size4K, Attrs::USER_RW).unwrap();
        map(&mut m, root, va2, frame2, PageSize::Size4K, Attrs::USER_NONE).unwrap();
        map(&mut m, root, v(KERNEL), f(0x90_0000), PageSize::Size4K, Attrs::DATA).unwrap();

        let prev = protect(&mut m, root, va, Attrs::USER_NONE).unwrap();
        assert!(prev.present && prev.writable && prev.user && prev.phys == frame);

        // Not hardware-translatable while PROT_NONE.
        assert_eq!(translate(&m, root, va), None);
        assert_eq!(walk(&m, root, va).mapping(), None);
        let pn = walk(&m, root, va).prot_none_mapping().unwrap();
        assert!(!pn.present && pn.is_prot_none() && !pn.writable && !pn.executable && pn.user);
        assert_eq!(pn.phys, frame);
        let raw_leaf = walk(&m, root, va).steps()[3].entry;
        assert!(!raw_leaf.is_present() && raw_leaf.is_prot_none() && raw_leaf.has(PTE_PROTNONE));

        // Mapping over a PROT_NONE slot is refused (would leak the physical frame).
        assert_eq!(map(&mut m, root, va, f(0x77_0000), PageSize::Size4K, Attrs::USER_RW), Err(MapError::AlreadyMapped));

        // Teardown sweep of L4[0..256] finds both PROT_NONE frames and skips kernel L4[256..512].
        let mut user_leaves = Vec::new();
        for_each_leaf_in(&m, root, 0..256, |mp| user_leaves.push((mp.virt, mp.phys, mp.present))).unwrap();
        assert_eq!(user_leaves, [(va, frame, false), (va2, frame2, false)]);

        // Restoring PROT_READ brings back PRESENT=1 with the exact same physical frame.
        let prev_pn = protect(&mut m, root, va, Attrs::USER_RO).unwrap();
        assert!(!prev_pn.present && prev_pn.phys == frame);
        assert_eq!(translate(&m, root, va.checked_add(0x123).unwrap()), Some(p(0x55_0123)));
        let restored = walk(&m, root, va).mapping().unwrap();
        assert!(restored.present && restored.user && !restored.writable && !restored.executable);
        assert_eq!(restored.phys, frame);

        // Unmapping a PROT_NONE page clears the PTE and returns its physical frame for freeing.
        let removed = unmap(&mut m, root, va2).unwrap();
        assert!(!removed.present && removed.phys == frame2);
        assert_eq!(walk(&m, root, va2).end(), WalkEnd::NotPresent(Level::L1));
        assert_eq!(unmap(&mut m, root, va2), Err(UnmapError::NotMapped));
    }

    #[test]
    fn for_each_leaf_in_visits_mixed_present_and_prot_none_leaves() {
        let (mut m, root) = FakeMem::new();
        let va_rw = v(0x0000_0000_0060_0000);
        let va_pn = v(0x0000_0000_0060_1000);
        let va_rx = v(0x0000_0000_0060_2000);
        map(&mut m, root, va_rw, f(0x60_0000), PageSize::Size4K, Attrs::USER_RW).unwrap();
        map(&mut m, root, va_pn, f(0x61_0000), PageSize::Size4K, Attrs::USER_NONE).unwrap();
        map(&mut m, root, va_rx, f(0x62_0000), PageSize::Size4K, Attrs::USER_RX).unwrap();
        // Kernel upper-half mapping must not appear in a 0..256 user sweep.
        map(&mut m, root, v(KERNEL), f(0x90_0000), PageSize::Size4K, Attrs::CODE).unwrap();

        let mut seen = Vec::new();
        for_each_leaf_in(&m, root, 0..256, |mp| {
            seen.push((mp.virt, mp.phys, mp.present, mp.writable, mp.executable, mp.user));
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                (va_rw, f(0x60_0000), true, true, false, true),
                (va_pn, f(0x61_0000), false, false, false, true),
                (va_rx, f(0x62_0000), true, false, true, true),
            ]
        );
    }

    #[test]
    fn lower_half_user_sibling_promotes_intermediate_tables_without_exposing_supervisor_leaf() {
        let (mut m, root) = FakeMem::new();
        let sup_va = v(0x0000_0000_0020_0000);
        let usr_va = v(0x0000_0000_0020_1000);

        // First map a supervisor-only page in the lower half: intermediate tables lack USER.
        map(&mut m, root, sup_va, f(0x10_0000), PageSize::Size4K, Attrs::DATA).unwrap();
        for s in walk(&m, root, sup_va).steps() {
            assert!(!s.entry.has(USER), "level {:?} should not have USER yet", s.level);
        }

        // Now map a user sibling sharing the same L4/L3/L2/L1 tables: intermediate
        // entries are promoted to USER, the user leaf is accessible from ring 3,
        // and the supervisor leaf stays supervisor-only.
        map(&mut m, root, usr_va, f(0x11_0000), PageSize::Size4K, Attrs::USER_RO).unwrap();
        let uw = walk(&m, root, usr_va);
        assert!(uw.mapping().unwrap().user);
        for s in uw.steps() {
            assert!(s.entry.has(USER), "level {:?} must have USER after promotion", s.level);
        }
        let sw = walk(&m, root, sup_va);
        assert!(!sw.mapping().unwrap().user, "supervisor leaf must remain non-USER");
        assert!(!sw.steps()[3].entry.has(USER));
    }

    #[test]
    fn protect_preserves_leaf_accounting_kind() {
        for shared in [false, true] {
            let (mut mem, root) = FakeMem::new();
            let va = v(0x400000);
            let phys = f(0x9000);
            map(&mut mem, root, va, phys, PageSize::Size4K, Attrs::USER_RW.with_shared(shared)).unwrap();
            for attrs in [Attrs::USER_RO, Attrs::USER_NONE, Attrs::USER_RW] {
                let old = protect(&mut mem, root, va, attrs.with_shared(!shared)).unwrap();
                assert_eq!((old.phys, old.shared), (phys, shared));
                let walk = walk(&mem, root, va);
                let leaf = walk.mapping().or_else(|| walk.prot_none_mapping()).unwrap();
                assert_eq!((leaf.phys, leaf.shared), (phys, shared));
                assert_eq!(leaf.present, attrs != Attrs::USER_NONE);
            }
            assert_eq!(unmap(&mut mem, root, va).unwrap().shared, shared);
        }
    }

    #[test]
    fn protect_reports_not_mapped_not_page_start_and_unreadable() {
        let (mut m, root) = FakeMem::new();
        let va = v(0x0000_0000_0040_0000);
        // Unmapped address.
        assert_eq!(protect(&mut m, root, va, Attrs::USER_RO), Err(ProtectError::NotMapped));

        // Unaligned offset inside a 4 KiB page.
        map(&mut m, root, va, f(0x40_0000), PageSize::Size4K, Attrs::USER_RW).unwrap();
        assert_eq!(
            protect(&mut m, root, va.checked_add(0x10).unwrap(), Attrs::USER_RO),
            Err(ProtectError::NotPageStart)
        );
        // Offset inside a 2 MiB huge page (not its start).
        map(&mut m, root, v(HHDM), f(0), PageSize::Size2M, Attrs::DATA).unwrap();
        assert_eq!(protect(&mut m, root, v(HHDM + K), Attrs::RODATA), Err(ProtectError::NotPageStart));

        // Unreadable table on the walk.
        let l1 = m.table_at(root, va, Level::L1);
        m.unreadable.insert(l1.as_u64());
        assert_eq!(protect(&mut m, root, va, Attrs::USER_RO), Err(ProtectError::Unreadable(l1)));
    }

    #[test]
    #[should_panic(expected = "must be in upper half")]
    fn ensure_l3_table_rejects_lower_half_slot() {
        let (mut m, root) = FakeMem::new();
        let _ = ensure_l3_table(&mut m, root, 255);
    }

    #[test]
    #[should_panic(expected = "must not have USER set")]
    fn ensure_l3_table_rejects_existing_user_entry() {
        let (mut m, root) = FakeMem::new();
        let l3 = m.alloc_table().unwrap();
        m.set(root, 384, PRESENT | WRITABLE | USER | l3.as_u64());
        let _ = ensure_l3_table(&mut m, root, 384);
    }

    #[test]
    fn pte_shared_round_trip_and_prot_none_preservation() {
        let (mut m, root) = FakeMem::new();
        let va = v(0x0000_0000_0070_0000);
        let frame = f(0x70_0000);

        let attrs = Attrs::USER_RO.with_shared(true);
        assert!(attrs.shared());
        map(&mut m, root, va, frame, PageSize::Size4K, attrs).unwrap();

        let mp = walk(&m, root, va).mapping().unwrap();
        assert!(mp.present && mp.shared && !mp.dirty && !mp.writable && mp.user);
        let raw = walk(&m, root, va).steps()[3].entry;
        assert!(raw.is_shared() && raw.has(PTE_SHARED));

        // Transition Present | PTE_SHARED -> PTE_PROTNONE | PTE_SHARED even when
        // caller passes Attrs::USER_NONE (which has shared == false).
        let prev = protect(&mut m, root, va, Attrs::USER_NONE).unwrap();
        assert!(prev.present && prev.shared);
        let pn = walk(&m, root, va).prot_none_mapping().unwrap();
        assert!(!pn.present && pn.is_prot_none() && pn.shared && pn.phys == frame);
        let raw_pn = walk(&m, root, va).steps()[3].entry;
        assert!(!raw_pn.is_present() && raw_pn.is_prot_none() && raw_pn.is_shared());

        // Transition back to Present (USER_RW without explicit with_shared): PTE_SHARED stays set.
        let prev_pn = protect(&mut m, root, va, Attrs::USER_RW).unwrap();
        assert!(!prev_pn.present && prev_pn.shared);
        let restored = walk(&m, root, va).mapping().unwrap();
        assert!(restored.present && restored.writable && restored.shared && restored.phys == frame);

        // Unmap reports shared: true so caller knows not to free the PageCache frame.
        let removed = unmap(&mut m, root, va).unwrap();
        assert!(removed.shared && removed.phys == frame);

        // Mapping directly with USER_NONE.with_shared(true) also emits PTE_SHARED.
        let va2 = v(0x0000_0000_0070_1000);
        map(&mut m, root, va2, frame, PageSize::Size4K, Attrs::USER_NONE.with_shared(true)).unwrap();
        let pn2 = walk(&m, root, va2).prot_none_mapping().unwrap();
        assert!(!pn2.present && pn2.shared);
    }

    #[test]
    fn mapping_reports_hardware_dirty_and_protect_clears_it() {
        let (mut m, root) = FakeMem::new();
        let va = v(0x0000_0000_0071_0000);
        let frame = f(0x71_0000);

        map(&mut m, root, va, frame, PageSize::Size4K, Attrs::USER_RW.with_shared(true)).unwrap();
        assert!(!walk(&m, root, va).mapping().unwrap().dirty);

        // Simulate CPU setting hardware DIRTY bit (bit 6) on leaf PTE.
        let l1 = m.table_at(root, va, Level::L1);
        let idx = Level::L1.index_of(va);
        m.set(l1, idx, m.entry(l1, idx) | DIRTY);
        assert!(Entry::from_raw(m.entry(l1, idx)).is_dirty());

        // walk, for_each_mapping, and for_each_leaf_in all report dirty == true.
        assert!(walk(&m, root, va).mapping().unwrap().dirty);
        let mut swept = Vec::new();
        for_each_mapping(&m, root, |mp| swept.push(mp)).unwrap();
        assert_eq!(swept.len(), 1);
        assert!(swept[0].dirty && swept[0].shared);

        let mut leaves = Vec::new();
        for_each_leaf_in(&m, root, 0..256, |mp| leaves.push(mp)).unwrap();
        assert_eq!(leaves.len(), 1);
        assert!(leaves[0].dirty && leaves[0].shared);

        // protect returns pre-write Mapping (dirty == true) and clears hardware DIRTY.
        let prev = protect(&mut m, root, va, Attrs::USER_RO).unwrap();
        assert!(prev.dirty && prev.shared && prev.writable);
        let after = walk(&m, root, va).mapping().unwrap();
        assert!(!after.dirty && after.shared && !after.writable);

        // Set DIRTY again and verify unmap reports it.
        m.set(l1, idx, m.entry(l1, idx) | DIRTY);
        let removed = unmap(&mut m, root, va).unwrap();
        assert!(removed.dirty && removed.shared);
    }

    #[test]
    fn without_writable_keeps_write_only_present() {
        let (mut m, root) = FakeMem::new();
        let va = v(0x0000_0000_0072_0000);
        let frame = f(0x72_0000);

        // Write-only PROT_WRITE: for_user(false, true, false) is present = true, writable = true.
        let write_only = Attrs::for_user(false, true, false);
        assert!(!write_only.is_prot_none() && write_only.writable());

        // Stripping writable for a PTE_SHARED leaf MUST keep present = true (NOT PTE_PROTNONE!).
        let shared_write_only = write_only.without_writable().with_shared(true);
        assert!(!shared_write_only.is_prot_none());
        assert!(!shared_write_only.writable());
        assert!(shared_write_only.shared());
        assert!(shared_write_only.user());

        map(&mut m, root, va, frame, PageSize::Size4K, shared_write_only).unwrap();
        let mp = walk(&m, root, va).mapping().expect("write-only shared leaf must stay PRESENT");
        assert!(mp.present && !mp.writable && !mp.executable && mp.shared && mp.user);
        let raw = walk(&m, root, va).steps()[3].entry;
        assert!(raw.is_present() && !raw.is_prot_none() && raw.is_shared() && !raw.has(WRITABLE));

        // Calling without_writable on USER_NONE keeps it PROT_NONE.
        let none = Attrs::USER_NONE.without_writable().with_shared(true);
        assert!(none.is_prot_none() && none.shared());
    }

    #[test]
    fn for_each_leaf_in_reports_shared_and_dirty_across_mixed_leaves() {
        let (mut m, root) = FakeMem::new();
        let va_priv_dirty = v(0x0000_0000_0073_0000);
        let va_shared_clean = v(0x0000_0000_0073_1000);
        let va_shared_dirty = v(0x0000_0000_0073_2000);
        let va_shared_pn = v(0x0000_0000_0073_3000);

        map(&mut m, root, va_priv_dirty, f(0x73_0000), PageSize::Size4K, Attrs::USER_RW).unwrap();
        map(&mut m, root, va_shared_clean, f(0x73_1000), PageSize::Size4K, Attrs::USER_RO.with_shared(true)).unwrap();
        map(&mut m, root, va_shared_dirty, f(0x73_2000), PageSize::Size4K, Attrs::USER_RW.with_shared(true)).unwrap();
        map(&mut m, root, va_shared_pn, f(0x73_3000), PageSize::Size4K, Attrs::USER_NONE.with_shared(true)).unwrap();
        // Kernel upper-half page must be excluded from 0..256 sweep.
        map(&mut m, root, v(KERNEL), f(0x90_0000), PageSize::Size4K, Attrs::DATA).unwrap();

        let l1 = m.table_at(root, va_priv_dirty, Level::L1);
        for va in [va_priv_dirty, va_shared_dirty] {
            let idx = Level::L1.index_of(va);
            m.set(l1, idx, m.entry(l1, idx) | DIRTY);
        }

        let mut seen = Vec::new();
        for_each_leaf_in(&m, root, 0..256, |mp| {
            seen.push((mp.virt, mp.present, mp.writable, mp.shared, mp.dirty));
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                (va_priv_dirty, true, true, false, true),
                (va_shared_clean, true, false, true, false),
                (va_shared_dirty, true, true, true, true),
                (va_shared_pn, false, false, true, false),
            ]
        );
    }

    #[test]
    fn pte_device_and_user_cache_round_trip_through_protect_and_unmap() {
        assert_eq!(PTE_DEVICE, 1 << 11);
        for cache in [Cache::Uncached, Cache::WriteBack] {
            let (mut m, root) = FakeMem::new();
            let va = v(0x0000_0000_0080_0000);
            let frame = f(0x80_0000);
            let attrs = Attrs::USER_RW.with_user_cache(cache).with_device(true);
            assert!(attrs.device() && !attrs.shared() && attrs.cache() == cache);
            assert_eq!(attrs.with_device(false).leaf(frame, PageSize::Size4K) & (1 << 11), 0);
            map(&mut m, root, va, frame, PageSize::Size4K, attrs).unwrap();

            let w = walk(&m, root, va);
            let mp = w.mapping().unwrap();
            assert!(mp.present && mp.user && mp.writable && !mp.executable && !mp.shared && mp.device);
            assert_eq!(mp.cache(), Some(cache));
            let raw = w.steps()[3].entry;
            assert_eq!(raw.raw() & (1u64 << 11), 1u64 << 11);
            assert!(raw.is_device() && raw.has(PTE_DEVICE) && !raw.is_shared());
            if cache == Cache::Uncached {
                assert_eq!(raw.raw() & (PWT | PCD | PAT_4K), PWT | PCD);
            } else {
                assert_eq!(raw.raw() & (PWT | PCD | PAT_4K), 0);
            }

            let other_cache = if cache == Cache::Uncached { Cache::WriteBack } else { Cache::Uncached };
            // Lower to RO, then PROT_NONE, then restore RW: caller-supplied
            // shared/cache bits must not override the leaf's PTE_DEVICE or cache.
            for (next, want_present, want_writable) in [
                (Attrs::USER_RO.with_user_cache(other_cache).with_shared(true), true, false),
                (Attrs::USER_NONE.with_user_cache(other_cache).with_shared(true), false, false),
                (Attrs::USER_RW.with_user_cache(other_cache), true, true),
            ] {
                let prev = protect(&mut m, root, va, next).unwrap();
                assert!(prev.device && !prev.shared && prev.cache() == Some(cache) && prev.phys == frame);
                let after = walk(&m, root, va);
                let leaf = after.mapping().or_else(|| after.prot_none_mapping()).unwrap();
                assert_eq!(
                    (leaf.present, leaf.writable, leaf.shared, leaf.device, leaf.cache(), leaf.phys),
                    (want_present, want_writable, false, true, Some(cache), frame)
                );
                let raw = after.steps()[3].entry;
                assert!(raw.is_device() && !raw.is_shared());
            }

            // Direct PROT_NONE device leaf preserves PTE_DEVICE and cache attribute.
            let va2 = v(0x0000_0000_0080_1000);
            let frame2 = f(0x81_0000);
            map(&mut m, root, va2, frame2, PageSize::Size4K, Attrs::USER_NONE.with_user_cache(cache).with_device(true))
                .unwrap();
            let mut leaves = Vec::new();
            for_each_leaf_in(&m, root, 0..256, |mp| {
                leaves.push((mp.virt, mp.phys, mp.present, mp.shared, mp.device, mp.cache()));
            })
            .unwrap();
            assert_eq!(
                leaves,
                [(va, frame, true, false, true, Some(cache)), (va2, frame2, false, false, true, Some(cache)),]
            );

            let removed = unmap(&mut m, root, va).unwrap();
            assert!(removed.device && !removed.shared && removed.cache() == Some(cache) && removed.phys == frame);
            let removed2 = unmap(&mut m, root, va2).unwrap();
            assert!(!removed2.present && removed2.device && !removed2.shared && removed2.cache() == Some(cache));
        }
    }

    #[test]
    #[should_panic(expected = "both PTE_SHARED and PTE_DEVICE")]
    fn attrs_refuses_device_on_shared() {
        let _ = Attrs::USER_RW.with_shared(true).with_device(true);
    }

    #[test]
    #[should_panic(expected = "both PTE_SHARED and PTE_DEVICE")]
    fn attrs_refuses_shared_on_device() {
        let _ = Attrs::USER_RW.with_device(true).with_shared(true);
    }

    #[test]
    #[should_panic(expected = "user-mode attributes")]
    fn attrs_refuses_device_on_kernel() {
        let _ = Attrs::DATA.with_device(true);
    }

    #[test]
    #[should_panic(expected = "only WriteBack and Uncached")]
    fn attrs_refuses_write_combining_user_cache() {
        let _ = Attrs::USER_RW.with_user_cache(Cache::WriteCombining);
    }

    #[test]
    #[should_panic(expected = "user-mode attributes")]
    fn attrs_refuses_user_cache_on_kernel() {
        let _ = Attrs::DATA.with_user_cache(Cache::Uncached);
    }

    #[test]
    fn protect_cannot_convert_a_counted_leaf_to_device() {
        let (mut mem, root) = FakeMem::new();
        let va = v(0x90_0000);
        map(&mut mem, root, va, f(0x91_0000), PageSize::Size4K, Attrs::USER_RW).unwrap();
        protect(&mut mem, root, va, Attrs::USER_RO.with_device(true)).unwrap();
        let leaf = walk(&mem, root, va).mapping().unwrap();
        assert!(leaf.user && !leaf.writable && !leaf.device && !leaf.shared);
        assert_eq!(leaf.phys, f(0x91_0000));
    }

    #[test]
    fn protect_rejects_invalid_leaf_attributes_before_writing() {
        let va = v(0x90_0000);
        for (initial, extra_bits, requested) in [
            (Attrs::USER_RW.with_device(true), 0, Attrs::DATA),
            (Attrs::FRAMEBUFFER, 0, Attrs::USER_RO),
            (Attrs::USER_RW, PWT, Attrs::USER_RO), // unsupported PAT slot 1
            (Attrs::USER_RW.with_device(true), PTE_SHARED, Attrs::USER_RO),
        ] {
            let (mut mem, root) = FakeMem::new();
            map(&mut mem, root, va, f(0x90_0000), PageSize::Size4K, initial).unwrap();
            let l1 = mem.table_at(root, va, Level::L1);
            let idx = Level::L1.index_of(va);
            mem.set(l1, idx, mem.entry(l1, idx) | extra_bits);
            let before = walk(&mem, root, va);
            assert_eq!(protect(&mut mem, root, va, requested), Err(ProtectError::InvalidAttrs));
            // A rejected WC promotion must also leave USER clear in every parent.
            assert_eq!(walk(&mem, root, va), before);
            if initial == Attrs::FRAMEBUFFER {
                protect(&mut mem, root, va, Attrs::RODATA).unwrap();
                let leaf = walk(&mem, root, va).mapping().unwrap();
                assert!(!leaf.user && !leaf.writable && leaf.cache() == Some(Cache::WriteCombining));
            }
        }
    }
}
