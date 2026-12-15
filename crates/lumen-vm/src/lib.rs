//! Per-process user virtual memory area (VMA) interval tree and `brk` cursor.
//!
//! Pure `no_std` + `alloc` logic tested on the host (`cargo test -p lumen-vm`).
//! Manages non-overlapping, page-aligned virtual address ranges strictly within
//! [`USER_MIN`]..[`USER_MAX`], with:
//!
//! - exact-range lookup (`find`) and overlap queries;
//! - top-down free-gap allocation from [`MMAP_TOP`] with optional hint,
//!   `MAP_FIXED` unmap-and-replace, and `MAP_FIXED_NOREPLACE` (`Err(Exists)`);
//! - partial-range `unmap` (ignoring holes, returning removed sub-ranges for
//!   PTE teardown) and atomic `protect` (refusing unmapped holes, supporting
//!   `PROT_NONE` guard pages, splitting partial VMAs, and coalescing adjacent
//!   identical VMAs);
//! - byte-granular [`Brk`] cursor tracking over page-aligned backing VMAs;
//! - `/proc/<pid>/maps` lines for the VMAs ([`maps::write_maps`]).

#![no_std]

extern crate alloc;

mod flags;
pub mod maps;
pub use flags::VmaFlags;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

/// Virtual page size (4 KiB).
pub const PAGE_SIZE: u64 = 4096;
/// Lowest mappable user address (first 64 KiB stays unmapped as a null guard).
pub const USER_MIN: u64 = 0x0000_0000_0001_0000;
/// Exclusive upper bound of user space (top canonical user page
/// `0x0000_7fff_ffff_f000` stays unmapped as a boundary guard).
pub const USER_MAX: u64 = 0x0000_7fff_ffff_f000;
/// Default load base for PIE executables.
pub const PIE_BASE: u64 = 0x0000_5555_5555_4000;
/// Default load base for the dynamic linker (`ld-musl`).
pub const INTERP_BASE: u64 = 0x0000_7f00_0000_0000;
/// Top of the top-down `mmap` search region.
pub const MMAP_TOP: u64 = 0x0000_7f00_0000_0000;
/// Initial top of the user stack.
pub const USER_STACK_TOP: u64 = 0x0000_7fff_f000_0000;
/// Initial user stack VMA size (8 MiB, matching M6 `RLIMIT_STACK`).
pub const USER_STACK_SIZE: u64 = 8 * 1024 * 1024;
/// Default bottom of the user stack; each address space retains its StackSize bottom.
pub const USER_STACK_BOTTOM: u64 = USER_STACK_TOP - USER_STACK_SIZE;

/// A soft/hard stack limit pair whose soft limit never exceeds its hard limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackLimit {
    soft: u64,
    hard: u64,
}
impl StackLimit {
    pub const DEFAULT: Self = Self { soft: USER_STACK_SIZE, hard: USER_STACK_SIZE };

    /// Refuse a soft limit greater than the hard limit; infinity is `u64::MAX`.
    pub const fn new(soft: u64, hard: u64) -> Option<Self> {
        if soft <= hard { Some(Self { soft, hard }) } else { None }
    }
    /// The limit sizing the next exec's stack and argument budget.
    pub const fn soft(self) -> u64 {
        self.soft
    }
    pub const fn hard(self) -> u64 {
        self.hard
    }
}

/// Per-exec stack reservation and Linux argument-string budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackSize {
    bytes: u64,
    arg_limit: usize,
}
impl StackSize {
    /// The default 8 MiB reservation and 2 MiB argument budget.
    pub const DEFAULT: Self = Self { bytes: USER_STACK_SIZE, arg_limit: 2 * 1024 * 1024 };
    /// Clamp the reservation to 128 KiB..=256 MiB and round up to a page.
    /// The argument budget uses the original limit, before page rounding.
    pub fn from_rlimit(limit: u64) -> Self {
        let bytes = (limit.clamp(128 * 1024, 256 * 1024 * 1024) + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        Self { bytes, arg_limit: (limit / 4).clamp(128 * 1024, 6 * 1024 * 1024) as usize }
    }
    /// Page-rounded size of the reserved stack, excluding its guard.
    pub const fn bytes(self) -> u64 {
        self.bytes
    }
    /// Lowest address in the stack reservation.
    pub const fn bottom(self) -> u64 {
        USER_STACK_TOP - self.bytes
    }
    /// Maximum combined string and pointer budget for exec arguments.
    pub const fn arg_limit(self) -> usize {
        self.arg_limit
    }
}

#[cfg(test)]
mod stack_size_tests {
    use super::*;
    #[test]
    fn stack_limit_validates_soft_and_hard() {
        assert_eq!(StackLimit::new(USER_STACK_SIZE, USER_STACK_SIZE), Some(StackLimit::DEFAULT));
        for (soft, hard) in [(0, 0), (0, u64::MAX), (512 * 1024, u64::MAX), (u64::MAX, u64::MAX)] {
            let limit = StackLimit::new(soft, hard).unwrap();
            assert_eq!((limit.soft(), limit.hard()), (soft, hard));
        }
        for (soft, hard) in [(1, 0), (513 * 1024, 512 * 1024), (u64::MAX, u64::MAX - 1)] {
            assert_eq!(StackLimit::new(soft, hard), None);
        }
    }

    #[test]
    fn rlimit_stack_clamps_rounds_and_budgets() {
        assert_eq!(StackSize::DEFAULT, StackSize::from_rlimit(USER_STACK_SIZE));
        for (limit, bytes, args) in [
            (0, 131072, 131072),
            (131073, 135168, 131072),
            (8 * 1024 * 1024, 8388608, 2097152),
            (64 * 1024 * 1024, 67108864, 6291456),
            (u64::MAX, 268435456, 6291456),
            (2097156, 2101248, 524289),
        ] {
            let size = StackSize::from_rlimit(limit);
            assert_eq!(size.bytes(), bytes);
            assert_eq!(size.bottom(), USER_STACK_TOP - bytes);
            assert_eq!(size.arg_limit(), args);
        }
    }
}

const _: () = {
    assert!(PAGE_SIZE.is_power_of_two());
    assert!(USER_MIN.is_multiple_of(PAGE_SIZE));
    assert!(USER_MAX.is_multiple_of(PAGE_SIZE));
    assert!(PIE_BASE.is_multiple_of(PAGE_SIZE));
    assert!(INTERP_BASE.is_multiple_of(PAGE_SIZE));
    assert!(MMAP_TOP.is_multiple_of(PAGE_SIZE));
    assert!(USER_STACK_TOP.is_multiple_of(PAGE_SIZE));
    assert!(USER_MIN < PIE_BASE && PIE_BASE < MMAP_TOP);
    assert!(MMAP_TOP < USER_STACK_TOP && USER_STACK_TOP < USER_MAX);
    assert!(USER_STACK_SIZE.is_multiple_of(PAGE_SIZE));
    assert!(MMAP_TOP <= USER_STACK_BOTTOM && USER_STACK_BOTTOM < USER_STACK_TOP);
};

/// Is `addr` a multiple of [`PAGE_SIZE`]?
pub const fn is_page_aligned(addr: u64) -> bool {
    addr & (PAGE_SIZE - 1) == 0
}

/// Round `val` down to a multiple of [`PAGE_SIZE`].
pub const fn align_down_page(val: u64) -> u64 {
    val & !(PAGE_SIZE - 1)
}

/// Round `val` up to a multiple of [`PAGE_SIZE`], or `None` on overflow.
pub const fn align_up_page(val: u64) -> Option<u64> {
    match val.checked_add(PAGE_SIZE - 1) {
        Some(v) => Some(v & !(PAGE_SIZE - 1)),
        None => None,
    }
}

/// Memory protection flags (`PROT_NONE`, `PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Prot(u8);

impl Prot {
    /// `PROT_NONE`: no access permitted (reserves VA space / guard pages).
    pub const NONE: Self = Self(0);
    /// `PROT_READ`.
    pub const READ: Self = Self(1 << 0);
    /// `PROT_WRITE`.
    pub const WRITE: Self = Self(1 << 1);
    /// `PROT_EXEC`.
    pub const EXEC: Self = Self(1 << 2);
    /// `PROT_READ | PROT_WRITE | PROT_EXEC`.
    pub const ALL: Self = Self(Self::READ.0 | Self::WRITE.0 | Self::EXEC.0);

    /// Build from raw protection bits, returning `None` if unknown bits are set.
    pub const fn from_bits(bits: u8) -> Option<Self> {
        if bits & !Self::ALL.0 == 0 { Some(Self(bits)) } else { None }
    }

    /// Raw bitmask (`READ = 1`, `WRITE = 2`, `EXEC = 4`).
    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    pub const fn read(self) -> bool {
        self.0 & Self::READ.0 != 0
    }

    pub const fn write(self) -> bool {
        self.0 & Self::WRITE.0 != 0
    }

    pub const fn exec(self) -> bool {
        self.0 & Self::EXEC.0 != 0
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for Prot {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for Prot {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Prot {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for Prot {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl fmt::Display for Prot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{}{}",
            if self.read() { 'r' } else { '-' },
            if self.write() { 'w' } else { '-' },
            if self.exec() { 'x' } else { '-' },
        )
    }
}

/// File-backed mapping metadata stored in [`Backing::File`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileMapping {
    /// Opaque open-description identity; distinct opens retain distinct mount references.
    pub open_id: u64,
    /// Opaque file identifier keyed in `AddressSpace::mapped_files`.
    pub file_id: u64,
    /// Page-aligned file byte offset corresponding to `Vma::start`.
    pub offset: u64,
    /// `true` for `MAP_SHARED`, `false` for `MAP_PRIVATE` (CoW).
    pub shared: bool,
    /// `VM_MAYWRITE`: `true` for `MAP_PRIVATE`; for `MAP_SHARED`, whether
    /// the mapped description is open `O_RDWR` (the kernel's
    /// `user_vm::MappedFile::of`; `openat` refuses `O_RDWR` on a read-only
    /// mount).
    pub may_write: bool,
}

/// Kernel-owned immutable userspace mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecialKind {
    Vvar,
    Vdso,
}

/// Kind of device-backed user mapping ([`Backing::Device`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    /// PCI BAR with UC MMIO and WB pages where MSI-X shadows replace MMIO.
    Bar,
    /// Contiguous passthrough DMA block (RAM, mapped write-back).
    DmaBlock,
    /// MSI-X table/PBA shadow pages (RAM, mapped write-back).
    MsixShadow,
}

impl DeviceKind {
    /// Default UC policy. A BAR VMA may also contain WB MSI-X shadow pages.
    pub const fn is_uncached(self) -> bool {
        matches!(self, Self::Bar)
    }
}

/// Backing store of a [`Vma`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backing {
    /// Permanent shared frames, never writable or coalesced.
    Special { kind: SpecialKind, offset: u64 },
    /// Private demand-zeroed memory.
    Anonymous,
    /// Shared anonymous object, with byte offset advanced by splits/remaps.
    SharedAnon { object_id: u64, offset: u64 },
    /// File-backed mapping (`MAP_SHARED` or `MAP_PRIVATE`).
    File(FileMapping),
    /// Device-backed mapping (`PTE_DEVICE`, never coalesced or remapped).
    /// `object` is a never-reused id into the kernel device-object registry.
    Device { object: u64, kind: DeviceKind, offset: u64 },
}

impl Backing {
    /// Whether writes are shared (`MAP_SHARED`), independent of page-cache
    /// leaf accounting (`PTE_SHARED` / `Mapping::shared`).
    pub const fn is_shared(self) -> bool {
        match self {
            Self::Anonymous | Self::Special { .. } => false,
            Self::SharedAnon { .. } | Self::Device { .. } => true,
            Self::File(fm) => fm.shared,
        }
    }

    /// Whether this VMA is backed by a kernel device object (`Backing::Device`).
    pub const fn is_device(self) -> bool {
        matches!(self, Self::Device { .. })
    }

    /// Whether discarding `madvise` advice (`MADV_DONTNEED`, `MADV_DONTNEED_LOCKED`,
    /// `MADV_FREE`, `MADV_REMOVE`) is permitted on this backing (subject to
    /// advice-specific rules such as private-anonymous-only for `MADV_FREE`).
    pub const fn allows_discard(self) -> bool {
        !matches!(self, Self::Device { .. } | Self::Special { kind: SpecialKind::Vvar, .. })
    }

    /// Byte offset of an object-backed mapping.
    pub const fn offset(self) -> Option<u64> {
        match self {
            Self::Anonymous => None,
            Self::SharedAnon { offset, .. } | Self::Special { offset, .. } | Self::Device { offset, .. } => {
                Some(offset)
            }
            Self::File(f) => Some(f.offset),
        }
    }

    /// Advance a file, shared-anonymous, special, or device object offset
    /// (private anonymous is a no-op). Returns `None` if advancing overflows `u64`.
    pub const fn advance(self, byte_delta: u64) -> Option<Self> {
        match self {
            Backing::Special { kind, offset } => match offset.checked_add(byte_delta) {
                Some(offset) => Some(Backing::Special { kind, offset }),
                None => None,
            },
            Backing::Anonymous => Some(Backing::Anonymous),
            Backing::SharedAnon { object_id, offset } => match offset.checked_add(byte_delta) {
                Some(offset) => Some(Backing::SharedAnon { object_id, offset }),
                None => None,
            },
            Backing::File(mut fm) => match fm.offset.checked_add(byte_delta) {
                Some(off) => {
                    fm.offset = off;
                    Some(Backing::File(fm))
                }
                None => None,
            },
            Backing::Device { object, kind, offset } => match offset.checked_add(byte_delta) {
                Some(offset) => Some(Backing::Device { object, kind, offset }),
                None => None,
            },
        }
    }
}

/// Relationship of a [`Vma`] to the initial user stack reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackRole {
    /// Ordinary non-stack mapping: charged in full and counted toward
    /// `RLIMIT_DATA` when private and writable.
    None,
    /// `exec`-created user stack reservation (or a split piece kept in place):
    /// charged only from `stack_committed` upward, excluded from `RLIMIT_DATA`,
    /// and eligible for demand downward stack growth.
    Reservation,
    /// Pages moved out of a `Reservation` by `mremap`: charged in full,
    /// excluded from `RLIMIT_DATA`, counted in `statm.data_stack`, never grown
    /// downward, and coalesced only with other `Moved` VMAs.
    Moved,
}

impl StackRole {
    /// Whether this VMA is stack-typed (`Reservation` or `Moved`): excluded
    /// from `RLIMIT_DATA` and counted in `statm.data_stack`.
    #[inline]
    pub const fn is_stack(self) -> bool {
        !matches!(self, Self::None)
    }

    #[inline]
    const fn same_role(self, other: Self) -> bool {
        // Derived PartialEq is not const-callable.
        self as u8 == other as u8
    }
}

/// A single non-empty, page-aligned virtual memory area `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vma {
    pub flags: VmaFlags,
    pub start: u64,
    pub end: u64,
    pub prot: Prot,
    pub backing: Backing,
    /// Stack relationship: [`StackRole::Reservation`] for (split pieces of) the
    /// `exec`-created user stack reservation (charged from `stack_committed`
    /// upward), [`StackRole::Moved`] for pages moved out of it by `mremap`
    /// (charged in full, still excluded from `RLIMIT_DATA`), and
    /// [`StackRole::None`] for every other mapping (including user `mmap`s
    /// placed inside `[stack_bottom, USER_STACK_TOP)`).
    pub stack: StackRole,
}

impl Vma {
    /// Length in bytes (`end - start`, always a non-zero multiple of [`PAGE_SIZE`]).
    pub const fn len(&self) -> u64 {
        self.end - self.start
    }

    /// Always `false` for any VMA stored in a [`VmaMap`].
    pub const fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    /// Does this VMA cover `addr`?
    pub const fn contains(&self, addr: u64) -> bool {
        self.start <= addr && addr < self.end
    }

    /// Does this VMA overlap `[start, end)`?
    pub const fn overlaps(&self, start: u64, end: u64) -> bool {
        start < end && self.start < end && start < self.end
    }

    /// Return the sub-VMA covering `[sub_start, sub_end)` with protection `prot`,
    /// advancing `FileMapping::offset` by `sub_start - self.start` (overflow-checked).
    pub const fn subrange(&self, sub_start: u64, sub_end: u64, prot: Prot) -> Option<Self> {
        if sub_start < self.start || sub_end > self.end || sub_start >= sub_end {
            return None;
        }
        match self.backing.advance(sub_start - self.start) {
            Some(backing) => {
                Some(Self { start: sub_start, end: sub_end, prot, backing, stack: self.stack, flags: self.flags })
            }
            None => None,
        }
    }

    /// Can `self` coalesce with an immediately following VMA `next`
    /// (`self.end == next.start`)?
    pub const fn can_merge_with(&self, next: &Self) -> bool {
        if self.start >= self.end
            || self.end != next.start
            || self.prot.0 != next.prot.0
            || !self.stack.same_role(next.stack)
            || self.flags.bits() != next.flags.bits()
        {
            return false;
        }
        match (self.backing, next.backing) {
            (Backing::Anonymous, Backing::Anonymous) => true,
            (Backing::SharedAnon { object_id: a, offset: x }, Backing::SharedAnon { object_id: b, offset: y }) => {
                a == b && matches!(x.checked_add(self.len()), Some(end) if end == y)
            }
            (Backing::File(a), Backing::File(b)) => {
                a.file_id == b.file_id
                    && a.open_id == b.open_id
                    && a.shared == b.shared
                    && a.may_write == b.may_write
                    && matches!(a.offset.checked_add(self.end - self.start), Some(off) if off == b.offset)
            }
            _ => false,
        }
    }
}

/// Why a VMA operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmError {
    /// Start address (or file offset) is not page-aligned.
    Misaligned,
    /// Range is empty (where disallowed), overflows, or lies outside
    /// `[USER_MIN, USER_MAX]`.
    InvalidRange,
    /// No free gap large enough, or `protect` encountered an unmapped hole.
    NoMem,
    /// `MAP_FIXED_NOREPLACE` overlapped an existing mapping (`-EEXIST`).
    Exists,
    /// Permission denied (e.g. `PROT_WRITE` on a file mapping with `!may_write`, `-EACCES`).
    Access,
}

impl fmt::Display for VmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VmError::Misaligned => "address is not page-aligned",
            VmError::InvalidRange => "range is empty, overflows, or outside user bounds",
            VmError::NoMem => "no space or unmapped hole in range",
            VmError::Exists => "mapping already exists in range",
            VmError::Access => "permission denied",
        })
    }
}

/// Resource limits enforced on virtual-memory growth (`RLIMIT_AS` and
/// `RLIMIT_DATA`, matching Linux v6.12 `may_expand_vm` and `check_data_rlimit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmLimits {
    /// Soft `RLIMIT_AS` (`u64::MAX` for unlimited).
    pub rlimit_as: u64,
    /// Soft `RLIMIT_DATA` (`u64::MAX` for unlimited).
    pub rlimit_data_cur: u64,
    /// Hard `RLIMIT_DATA` (`u64::MAX` for unlimited), used for Linux's
    /// `may_expand_vm` Valgrind workaround when `rlimit_data_cur == 0`.
    pub rlimit_data_max: u64,
}

impl VmLimits {
    /// No virtual-memory or data limit enforced.
    pub const UNLIMITED: Self = Self { rlimit_as: u64::MAX, rlimit_data_cur: u64::MAX, rlimit_data_max: u64::MAX };

    fn check_data(self, bytes: u64) -> Result<(), VmError> {
        // Linux may_expand_vm's Valgrind workaround permits growth to the
        // hard limit when the soft limit is zero (brk checks separately).
        let limit = if self.rlimit_data_cur == 0 { self.rlimit_data_max } else { self.rlimit_data_cur };
        if bytes / PAGE_SIZE > limit / PAGE_SIZE { Err(VmError::NoMem) } else { Ok(()) }
    }
}

/// Bounds of a process's user stack reservation `[bottom, USER_STACK_TOP)` and
/// its committed low-water mark `committed` (`bottom <= committed <= USER_STACK_TOP`).
///
/// Only the committed extent `[committed, USER_STACK_TOP)` is charged to
/// `RLIMIT_AS` and `/proc/<pid>/statm` (matching Linux's grown stack rather
/// than Lumen's full reservation VMA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackBounds {
    pub bottom: u64,
    pub committed: u64,
}

impl StackBounds {
    /// No committed stack pages (e.g. an empty address space before `exec`).
    pub const EMPTY: Self = Self { bottom: USER_STACK_BOTTOM, committed: USER_STACK_TOP };

    pub const fn new(bottom: u64, committed: u64) -> Self {
        Self { bottom, committed }
    }

    /// Whether `addr` is uncommitted stack reservation space; `addr` must lie in `vma`.
    pub const fn uncommitted(self, vma: &Vma, addr: u64) -> bool {
        matches!(vma.stack, StackRole::Reservation) && addr < self.committed
    }
}

/// Linux v6.12 `is_data_mapping`: every private writable mapping that is not a
/// stack (`StackRole::Reservation` or `StackRole::Moved`) counts against
/// `RLIMIT_DATA` (anonymous and file-backed alike).
#[inline]
pub const fn is_data_mapping(prot: Prot, backing: Backing, stack: StackRole) -> bool {
    prot.write() && !backing.is_shared() && !stack.is_stack()
}

/// Whether `vma` counts against `RLIMIT_DATA` (Linux v6.12 `is_data_mapping`).
#[inline]
pub const fn is_data_vma(vma: &Vma) -> bool {
    is_data_mapping(vma.prot, vma.backing, vma.stack)
}

/// First charged address of `vma`: for a stack reservation VMA
/// (`StackRole::Reservation`), clamped up to `stack.committed`; for every other
/// VMA (including `StackRole::Moved`), `vma.start`.
#[inline]
pub const fn charged_start(vma: &Vma, stack: StackBounds) -> u64 {
    if stack.uncommitted(vma, vma.start) { stack.committed } else { vma.start }
}

/// Virtual bytes of `vma` charged to `RLIMIT_AS` and `/proc/<pid>/statm`:
/// for a stack reservation VMA only its committed extent
/// `[max(start, committed), end)` counts; every other VMA counts its full length.
#[inline]
pub const fn vma_charged_len(vma: &Vma, stack: StackBounds) -> u64 {
    vma.end.saturating_sub(charged_start(vma, stack))
}

/// Placement policy for [`VmaMap::map_anon`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapPlace {
    /// Advisory placement: use `Some(addr)` (non-zero, aligned up to a page) if
    /// it fits within `[USER_MIN, USER_MAX]` without overlapping; otherwise
    /// allocate top-down from [`MMAP_TOP`].
    Hint(Option<u64>),
    /// `MAP_FIXED`: map at the exact page-aligned address, unmapping and
    /// replacing any overlapping VMAs.
    Fixed(u64),
    /// `MAP_FIXED_NOREPLACE`: map at the exact page-aligned address, or fail
    /// with [`VmError::Exists`] if any existing VMA overlaps.
    FixedNoReplace(u64),
}

/// Outcome of [`VmaMap::map_anon`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    /// Page-aligned start of the new mapping.
    pub start: u64,
    /// Page-aligned exclusive end of the new mapping.
    pub end: u64,
    /// Existing sub-ranges removed by [`MapPlace::Fixed`] (empty otherwise).
    /// Callers must tear down PTEs and release physical frames for these ranges.
    pub unmapped: Vec<Vma>,
}

/// Per-process table of non-overlapping user VMAs in `[USER_MIN, USER_MAX]`.
///
/// Adjacent VMAs with identical `(prot, backing)` are coalesced automatically,
/// keeping the map in canonical form.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VmaMap {
    vmas: BTreeMap<u64, Vma>,
}

impl VmaMap {
    pub const fn new() -> Self {
        Self { vmas: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.vmas.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vmas.is_empty()
    }

    /// Iterate over all VMAs in ascending address order.
    pub fn iter(&self) -> impl Iterator<Item = &Vma> {
        self.vmas.values()
    }

    /// The VMA containing `addr`, if any.
    pub fn find(&self, addr: u64) -> Option<&Vma> {
        self.vmas.range(..=addr).next_back().map(|(_, v)| v).filter(|v| v.contains(addr))
    }

    /// All VMAs overlapping `[start, end)` in ascending address order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &Vma> {
        // At most one VMA starting strictly before `start` can reach past `start`
        // (because VMAs are non-overlapping). Start the range from that VMA if it
        // exists, otherwise from `start`.
        let lower = if start < end {
            self.vmas.range(..start).next_back().filter(|(_, v)| v.end > start).map_or(start, |(&k, _)| k)
        } else {
            end
        };
        let upper = if start < end { end } else { lower };
        self.vmas.range(lower..upper).map(|(_, v)| v)
    }

    /// Does any VMA overlap `[start, end)`?
    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        self.overlapping(start, end).next().is_some()
    }

    /// Find the highest page-aligned free gap of `len` bytes in `[USER_MIN, top]`
    /// (with `top` clamped to [`USER_MAX`] and aligned down). `len` must be a
    /// non-zero multiple of [`PAGE_SIZE`].
    pub fn find_free_top_down(&self, len: u64, top: u64) -> Option<u64> {
        if len == 0 || !is_page_aligned(len) {
            return None;
        }
        let mut cursor = align_down_page(top.min(USER_MAX));
        if cursor < USER_MIN || cursor - USER_MIN < len {
            return None;
        }
        for (_, vma) in self.vmas.range(..cursor).rev() {
            if vma.end < cursor && cursor - vma.end >= len {
                return Some(cursor - len);
            }
            cursor = cursor.min(vma.start);
            if cursor < USER_MIN || cursor - USER_MIN < len {
                return None;
            }
        }
        if cursor >= USER_MIN && cursor - USER_MIN >= len { Some(cursor - len) } else { None }
    }

    /// Total charged virtual bytes: `StackRole::Reservation` VMAs count only
    /// their committed extent `[stack.committed, USER_STACK_TOP)`; `Moved` and
    /// every other VMA count their full length.
    pub fn total_bytes(&self, stack: StackBounds) -> u64 {
        self.vmas.values().fold(0u64, |acc, v| acc.saturating_add(vma_charged_len(v, stack)))
    }

    /// Total mapped bytes in VMAs that satisfy Linux's `is_data_mapping`
    /// (private writable non-stack mappings, file-backed included).
    pub fn data_bytes(&self) -> u64 {
        self.vmas.values().fold(0u64, |acc, v| if is_data_vma(v) { acc.saturating_add(v.len()) } else { acc })
    }

    /// Charged bytes of existing VMAs overlapping `[start, end)` (every
    /// replaced page counts, data and non-data alike, clipped to `[start, end)`
    /// and to the committed extent for stack reservation VMAs).
    pub fn overlap_bytes(&self, start: u64, end: u64, stack: StackBounds) -> u64 {
        let mut total = 0u64;
        for vma in self.overlapping(start, end) {
            let lo = charged_start(vma, stack).max(start);
            let hi = vma.end.min(end);
            total = total.saturating_add(hi.saturating_sub(lo));
        }
        total
    }

    /// Bytes by which [`Self::total_bytes`] rises when `stack.committed` drops
    /// to `new_committed` (page-aligned): the sum of [`StackRole::Reservation`]
    /// VMA extents inside `[new_committed, stack.committed)` (zero if
    /// `new_committed >= stack.committed`).
    pub fn stack_growth_bytes(&self, stack: StackBounds, new_committed: u64) -> u64 {
        if new_committed >= stack.committed {
            return 0;
        }
        let mut total = 0u64;
        for vma in self.overlapping(new_committed, stack.committed) {
            if matches!(vma.stack, StackRole::Reservation) {
                let lo = vma.start.max(new_committed);
                let hi = vma.end.min(stack.committed);
                total = total.saturating_add(hi.saturating_sub(lo));
            }
        }
        total
    }

    /// Enforce `RLIMIT_AS` and `RLIMIT_DATA` (Linux v6.12 `mm/mmap.c::may_expand_vm`)
    /// for adding `add_bytes` (page-aligned) of a mapping with data-mapping
    /// status `is_data`, optionally replacing existing mappings in `replace`.
    ///
    /// Matches Linux `mmap_region`'s `may_expand_vm(vm_flags, pglen - vms.nr_pages)`:
    /// every replaced page in `replace` (data and non-data alike) is subtracted
    /// from `add_bytes` before checking both `RLIMIT_AS` and `RLIMIT_DATA`.
    pub fn check_expand(
        &self,
        limits: VmLimits,
        stack: StackBounds,
        add_bytes: u64,
        is_data: bool,
        replace: Option<(u64, u64)>,
    ) -> Result<(), VmError> {
        let check_as = limits.rlimit_as != u64::MAX;
        let check_data = is_data && limits.rlimit_data_cur != u64::MAX;
        if !check_as && !check_data {
            return Ok(());
        }
        let replaced = replace.map_or(0, |(s, e)| self.overlap_bytes(s, e, stack));
        let net_add = add_bytes.saturating_sub(replaced);
        if check_as {
            let new_total = self.total_bytes(stack).checked_add(net_add).ok_or(VmError::NoMem)?;
            if new_total / PAGE_SIZE > limits.rlimit_as / PAGE_SIZE {
                return Err(VmError::NoMem);
            }
        }
        if check_data {
            let new_data = self.data_bytes().checked_add(net_add).ok_or(VmError::NoMem)?;
            limits.check_data(new_data)?;
        }
        Ok(())
    }

    /// Enforce `RLIMIT_AS` and `RLIMIT_DATA` for growing or duplicating `vma`
    /// by `grow_bytes` (page-aligned) in `mremap`. FIXED callers must first
    /// unmap the destination so its charge has already been released.
    pub fn check_mremap_growth(
        &self,
        limits: VmLimits,
        stack: StackBounds,
        vma: &Vma,
        grow_bytes: u64,
    ) -> Result<(), VmError> {
        self.check_expand(limits, stack, grow_bytes, is_data_vma(vma), None)
    }

    /// Map a region of `len` bytes (rounded up to [`PAGE_SIZE`]) backed by
    /// `backing` with protection `prot` according to `place`.
    pub fn map(&mut self, place: MapPlace, len: u64, prot: Prot, backing: Backing) -> Result<Mapped, VmError> {
        self.map_with_limits(place, len, prot, backing, VmLimits::UNLIMITED, StackBounds::EMPTY)
    }

    /// Like [`Self::map`], enforcing `limits` (`RLIMIT_AS` and `RLIMIT_DATA`)
    /// before mutating the table.
    pub fn map_with_limits(
        &mut self,
        place: MapPlace,
        len: u64,
        prot: Prot,
        backing: Backing,
        limits: VmLimits,
        stack: StackBounds,
    ) -> Result<Mapped, VmError> {
        self.map_with_limits_prepared(place, len, prot, backing, limits, stack, |_, _| Ok(()))
    }

    /// Run `prepare` on the chosen range after placement and limit checks.
    /// An error leaves all VMAs intact, including any fixed-map target.
    #[allow(clippy::too_many_arguments)]
    pub fn map_with_limits_prepared(
        &mut self,
        place: MapPlace,
        len: u64,
        prot: Prot,
        backing: Backing,
        limits: VmLimits,
        stack: StackBounds,
        prepare: impl FnOnce(u64, u64) -> Result<(), VmError>,
    ) -> Result<Mapped, VmError> {
        if matches!(backing, Backing::Special { kind, .. } if prot.write() || (kind == SpecialKind::Vvar && prot.exec()))
            || (backing.is_device() && prot.exec())
        {
            return Err(VmError::Access);
        }
        if len == 0 {
            return Err(VmError::InvalidRange);
        }
        let aligned_len = align_up_page(len).ok_or(VmError::InvalidRange)?;
        if let Some(offset) = backing.offset() {
            if !is_page_aligned(offset) {
                return Err(VmError::Misaligned);
            }
            if offset.checked_add(aligned_len).is_none() {
                return Err(VmError::InvalidRange);
            }
        }

        let (start, end, replace) = match place {
            MapPlace::Fixed(addr) => {
                let end = validate_user_range(addr, aligned_len)?;
                if matches!(backing, Backing::File(fm) if prot.write() && !fm.may_write) {
                    return Err(VmError::Access);
                }
                (addr, end, Some((addr, end)))
            }
            MapPlace::FixedNoReplace(addr) => {
                let end = validate_user_range(addr, aligned_len)?;
                if matches!(backing, Backing::File(fm) if prot.write() && !fm.may_write) {
                    return Err(VmError::Access);
                }
                if self.overlaps(addr, end) {
                    return Err(VmError::Exists);
                }
                (addr, end, None)
            }
            MapPlace::Hint(opt_addr) => {
                if matches!(backing, Backing::File(fm) if prot.write() && !fm.may_write) {
                    return Err(VmError::Access);
                }
                let start = opt_addr
                    .filter(|&a| a != 0)
                    .and_then(align_up_page)
                    .and_then(|a| {
                        let end = a.checked_add(aligned_len)?;
                        (a >= USER_MIN && end <= USER_MAX && !self.overlaps(a, end)).then_some(a)
                    })
                    .or_else(|| self.find_free_top_down(aligned_len, MMAP_TOP))
                    .ok_or(VmError::NoMem)?;
                (start, start + aligned_len, None)
            }
        };

        let vma = Vma { flags: crate::VmaFlags::NONE, start, end, prot, backing, stack: StackRole::None };
        self.check_expand(limits, stack, aligned_len, is_data_vma(&vma), replace)?;
        prepare(start, end)?;
        let unmapped = if replace.is_some() { self.unmap_range_unchecked(start, end) } else { Vec::new() };
        self.insert_and_merge(vma);
        Ok(Mapped { start, end, unmapped })
    }

    /// Register the `exec`-created user stack reservation `[start, start + len)`
    /// (`stack == StackRole::Reservation`). Refuses overlapping mappings with [`VmError::Exists`].
    pub fn map_stack(&mut self, start: u64, len: u64, prot: Prot) -> Result<u64, VmError> {
        if len == 0 {
            return Err(VmError::InvalidRange);
        }
        let aligned_len = align_up_page(len).ok_or(VmError::InvalidRange)?;
        let end = validate_user_range(start, aligned_len)?;
        if self.overlaps(start, end) {
            return Err(VmError::Exists);
        }
        self.insert_and_merge(Vma {
            flags: crate::VmaFlags::NONE,
            start,
            end,
            prot,
            backing: Backing::Anonymous,
            stack: StackRole::Reservation,
        });
        Ok(start)
    }

    /// Map a private anonymous region of `len` bytes (rounded up to [`PAGE_SIZE`])
    /// with protection `prot` according to `place`.
    pub fn map_anon(&mut self, place: MapPlace, len: u64, prot: Prot) -> Result<Mapped, VmError> {
        self.map(place, len, prot, Backing::Anonymous)
    }

    /// Map a file-backed region of `len` bytes (rounded up to [`PAGE_SIZE`])
    /// with protection `prot` and [`FileMapping`] `file` according to `place`.
    pub fn map_file(&mut self, place: MapPlace, len: u64, prot: Prot, file: FileMapping) -> Result<Mapped, VmError> {
        self.map(place, len, prot, Backing::File(file))
    }

    /// Convenience wrapper for `map_anon(MapPlace::Fixed(start), len, prot)`.
    pub fn map_fixed(&mut self, start: u64, len: u64, prot: Prot) -> Result<Vec<Vma>, VmError> {
        self.map_anon(MapPlace::Fixed(start), len, prot).map(|m| m.unmapped)
    }

    /// Convenience wrapper for `map_anon(MapPlace::FixedNoReplace(start), len, prot)`.
    pub fn map_fixed_noreplace(&mut self, start: u64, len: u64, prot: Prot) -> Result<u64, VmError> {
        self.map_anon(MapPlace::FixedNoReplace(start), len, prot).map(|m| m.start)
    }

    /// Unmap `[start, align_up_page(start + len))`.
    ///
    /// Refuses `len == 0`, misaligned `start`, overflow, or bounds outside
    /// `[USER_MIN, USER_MAX]`. Ignores unmapped holes, splits partially
    /// overlapping VMAs cleanly, and returns the exact removed sub-ranges in
    /// ascending order so callers know which PTEs to tear down.
    pub fn unmap(&mut self, start: u64, len: u64) -> Result<Vec<Vma>, VmError> {
        if !is_page_aligned(start) {
            return Err(VmError::Misaligned);
        }
        if len == 0 {
            return Err(VmError::InvalidRange);
        }
        let aligned_len = align_up_page(len).ok_or(VmError::InvalidRange)?;
        let end = validate_user_range(start, aligned_len)?;
        Ok(self.unmap_range_unchecked(start, end))
    }

    /// Change protections on `[start, align_up_page(start + len))` to `prot`.
    ///
    /// Refuses misaligned `start` (`Misaligned`), out-of-bounds or overflowing
    /// ranges (`InvalidRange`), any unmapped hole in the range (`NoMem`), or
    /// requesting `PROT_WRITE` on a file mapping with `!may_write` (`Access`),
    /// atomically leaving the map unchanged on error. Accepts `len == 0` when
    /// `start` is page-aligned. Splits partial VMAs (advancing file offsets)
    /// and coalesces adjacent compatible VMAs.
    pub fn protect(&mut self, start: u64, len: u64, prot: Prot) -> Result<(), VmError> {
        self.protect_with_limits(start, len, prot, VmLimits::UNLIMITED, StackBounds::EMPTY)
    }

    /// Like [`Self::protect`], enforcing `RLIMIT_DATA` (Linux v6.12
    /// `mprotect_fixup` -> `may_expand_vm`) when changing non-data pages into
    /// private writable non-stack pages.
    pub fn protect_with_limits(
        &mut self,
        start: u64,
        len: u64,
        prot: Prot,
        limits: VmLimits,
        stack: StackBounds,
    ) -> Result<(), VmError> {
        self.protect_with_limits_if(start, len, prot, limits, stack, |_| true)
    }

    /// Check each VMA's additional access ceiling in address order, after
    /// checking for a preceding hole and before changing any mappings.
    pub fn protect_with_limits_if(
        &mut self,
        start: u64,
        len: u64,
        prot: Prot,
        limits: VmLimits,
        _stack: StackBounds,
        allows: impl Fn(&Vma) -> bool,
    ) -> Result<(), VmError> {
        if !is_page_aligned(start) {
            return Err(VmError::Misaligned);
        }
        if len == 0 {
            return Ok(());
        }
        let aligned_len = align_up_page(len).ok_or(VmError::InvalidRange)?;
        if !(USER_MIN..USER_MAX).contains(&start) {
            return Err(VmError::InvalidRange);
        }
        let end = start.checked_add(aligned_len).ok_or(VmError::InvalidRange)?;

        // Check each VMA before considering a later hole (including the
        // upper guard) or ceiling. Commit only after the entire walk passes.
        let mut data_bytes = None;
        let mut covered = start;
        let mut to_update = Vec::new();
        for &vma in self.overlapping(start, end) {
            if vma.start > covered {
                return Err(VmError::NoMem);
            }
            if matches!(vma.backing, Backing::Special { kind, .. }
                if prot.write() || (kind == SpecialKind::Vvar && prot.exec()))
                || !allows(&vma)
                || (vma.backing.is_device() && prot.exec())
            {
                return Err(VmError::Access);
            }
            if prot.write() && matches!(vma.backing, Backing::File(fm) if !fm.may_write) {
                return Err(VmError::Access);
            }
            if limits.rlimit_data_cur != u64::MAX && !is_data_vma(&vma) && is_data_mapping(prot, vma.backing, vma.stack)
            {
                let bytes = data_bytes.get_or_insert_with(|| self.data_bytes());
                *bytes += vma.end.min(end) - vma.start.max(start);
                limits.check_data(*bytes)?;
            }
            covered = vma.end;
            to_update.push(vma);
        }
        if end > USER_MAX {
            return Err(VmError::InvalidRange);
        }
        if covered < end {
            return Err(VmError::NoMem);
        }

        for vma in &to_update {
            self.vmas.remove(&vma.start);
        }
        for vma in to_update {
            if vma.start < start {
                let left = vma.subrange(vma.start, start, vma.prot).expect("validated VMA split");
                self.insert_and_merge(left);
            }
            let mid_start = vma.start.max(start);
            let mid_end = vma.end.min(end);
            let mid = vma.subrange(mid_start, mid_end, prot).expect("validated VMA split");
            self.insert_and_merge(mid);
            if vma.end > end {
                let right = vma.subrange(end, vma.end, vma.prot).expect("validated VMA split");
                self.insert_and_merge(right);
            }
        }
        Ok(())
    }

    /// Remove all mapped sub-ranges intersecting `[start, end)` (validated).
    fn unmap_range_unchecked(&mut self, start: u64, end: u64) -> Vec<Vma> {
        let affected: Vec<Vma> = self.overlapping(start, end).copied().collect();
        let mut removed = Vec::with_capacity(affected.len());
        for vma in affected {
            self.vmas.remove(&vma.start);
            if vma.start < start {
                let left = vma.subrange(vma.start, start, vma.prot).expect("validated VMA split");
                self.vmas.insert(vma.start, left);
            }
            let cut_start = vma.start.max(start);
            let cut_end = vma.end.min(end);
            let cut = vma.subrange(cut_start, cut_end, vma.prot).expect("validated VMA split");
            removed.push(cut);
            if vma.end > end {
                let right = vma.subrange(end, vma.end, vma.prot).expect("validated VMA split");
                self.vmas.insert(end, right);
            }
        }
        removed
    }

    /// Insert `vma` (which must not overlap any existing VMA) and coalesce with
    /// adjacent compatible VMAs on either side.
    fn insert_and_merge(&mut self, mut vma: Vma) {
        if let Some((&prev_key, &prev)) = self.vmas.range(..vma.start).next_back()
            && prev.can_merge_with(&vma)
        {
            self.vmas.remove(&prev_key);
            vma.start = prev.start;
            vma.backing = prev.backing;
        }
        if let Some((&next_key, &next)) = self.vmas.range(vma.end..).next()
            && vma.can_merge_with(&next)
        {
            self.vmas.remove(&next_key);
            vma.end = next.end;
        }
        self.vmas.insert(vma.start, vma);
    }
}

/// Validate that `[start, start + aligned_len)` is page-aligned, non-empty,
/// does not overflow, and lies within `[USER_MIN, USER_MAX]`.
fn validate_user_range(start: u64, aligned_len: u64) -> Result<u64, VmError> {
    if !is_page_aligned(start) {
        return Err(VmError::Misaligned);
    }
    if aligned_len == 0 || !is_page_aligned(aligned_len) {
        return Err(VmError::InvalidRange);
    }
    let end = start.checked_add(aligned_len).ok_or(VmError::InvalidRange)?;
    if start < USER_MIN || end > USER_MAX {
        return Err(VmError::InvalidRange);
    }
    Ok(end)
}

/// Outcome of [`Brk::set`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrkChange {
    /// New program break on success, or unchanged current break on query /
    /// failure (matches Linux `sys_brk` return value).
    pub current: u64,
    /// `true` if `addr` was accepted as the new break; `false` if refused (or
    /// queried with `addr == 0`).
    pub succeeded: bool,
    /// Backing sub-ranges unmapped when shrinking across page boundaries.
    /// Callers must tear down their PTEs and free their physical frames.
    pub unmapped: Vec<Vma>,
}

/// Byte-granular `brk` heap cursor backed by page-aligned anonymous VMAs in a
/// [`VmaMap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Brk {
    initial: u64,
    current: u64,
    mapped_end: u64,
    limit: u64,
    elf_data_len: u64,
}

impl Brk {
    /// Start a program break at page-aligned `initial` within
    /// `[USER_MIN, USER_MAX]`, with upper limit [`USER_MAX`].
    pub fn new(initial: u64) -> Result<Self, VmError> {
        Self::with_limit(initial, USER_MAX)
    }

    /// Start a program break at page-aligned `initial` with an explicit
    /// page-aligned upper `limit` (`USER_MIN <= initial <= limit <= USER_MAX`).
    pub fn with_limit(initial: u64, limit: u64) -> Result<Self, VmError> {
        Self::with_limit_and_data(initial, limit, 0)
    }

    /// Like [`Self::with_limit`], also recording the loaded ELF's static data
    /// span (`end_data - start_data`) for Linux's `check_data_rlimit`.
    pub fn with_limit_and_data(initial: u64, limit: u64, elf_data_len: u64) -> Result<Self, VmError> {
        if !is_page_aligned(initial) || !is_page_aligned(limit) {
            return Err(VmError::Misaligned);
        }
        if initial < USER_MIN || limit > USER_MAX || initial > limit {
            return Err(VmError::InvalidRange);
        }
        Ok(Self { initial, current: initial, mapped_end: initial, limit, elf_data_len })
    }

    pub const fn initial(&self) -> u64 {
        self.initial
    }

    pub const fn current(&self) -> u64 {
        self.current
    }

    /// Exclusive page-aligned end of the pages currently claimed by `brk`.
    pub const fn mapped_end(&self) -> u64 {
        self.mapped_end
    }

    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Move the program break to `addr` (Linux `brk` semantics).
    ///
    /// - Returns the exact requested `addr` on success (`succeeded: true`).
    /// - On `addr < initial` (including `addr == 0` queries), overflow, limit
    ///   exceeded, or collision with an existing VMA, leaves `current` and
    ///   `vmas` unchanged and returns `succeeded: false` with the current break.
    /// - Grows/shrinks backing page-aligned `RW-` anonymous VMAs only when
    ///   `align_up_page(addr)` crosses a page boundary.
    pub fn set(&mut self, vmas: &mut VmaMap, addr: u64) -> BrkChange {
        self.set_with_limits(vmas, addr, VmLimits::UNLIMITED, StackBounds::EMPTY)
    }

    /// Move the program break to `addr`, enforcing `RLIMIT_DATA`
    /// (`check_data_rlimit` before the shrink/grow split, plus `may_expand_vm`
    /// on page growth) and `RLIMIT_AS`. On limit refusal, leaves `current` and
    /// `vmas` unchanged.
    pub fn set_with_limits(&mut self, vmas: &mut VmaMap, addr: u64, limits: VmLimits, stack: StackBounds) -> BrkChange {
        let unchanged = |cur| BrkChange { current: cur, succeeded: false, unmapped: Vec::new() };
        if addr < self.initial {
            return unchanged(self.current);
        }
        let Some(new_page_end) = align_up_page(addr) else {
            return unchanged(self.current);
        };
        if new_page_end > self.limit {
            return unchanged(self.current);
        }

        if limits.rlimit_data_cur != u64::MAX {
            // Linux v6.12 `include/linux/mm.h::check_data_rlimit` (called by
            // `mm/mmap.c::__do_sys_brk` before the shrink/grow split):
            // `(brk - start_brk) + (end_data - start_data) > rlim`, with no
            // Valgrind zero-limit exemption.
            if (addr - self.initial).saturating_add(self.elf_data_len) > limits.rlimit_data_cur {
                return unchanged(self.current);
            }
        }

        if new_page_end > self.mapped_end {
            let grow = new_page_end - self.mapped_end;
            if vmas.check_expand(limits, stack, grow, true, None).is_err() {
                return unchanged(self.current);
            }
            if vmas.map_fixed_noreplace(self.mapped_end, grow, Prot::READ | Prot::WRITE).is_err() {
                return unchanged(self.current);
            }
            self.mapped_end = new_page_end;
            self.current = addr;
            BrkChange { current: addr, succeeded: true, unmapped: Vec::new() }
        } else if new_page_end < self.mapped_end {
            let shrink = self.mapped_end - new_page_end;
            let unmapped = vmas.unmap(new_page_end, shrink).expect("brk shrink range is aligned and in bounds");
            self.mapped_end = new_page_end;
            self.current = addr;
            BrkChange { current: addr, succeeded: true, unmapped }
        } else {
            self.current = addr;
            BrkChange { current: addr, succeeded: true, unmapped: Vec::new() }
        }
    }
}

#[cfg(test)]
mod tests {
    const ANON: Backing = Backing::Anonymous;

    #[test]
    fn backing_sharing_is_independent_of_file_write_rights() {
        assert!(!ANON.is_shared());
        assert!(Backing::SharedAnon { object_id: 1, offset: 0 }.is_shared());
        for shared in [false, true] {
            for may_write in [false, true] {
                assert_eq!(
                    Backing::File(FileMapping { open_id: 0, file_id: 1, offset: 0, shared, may_write }).is_shared(),
                    shared
                );
            }
        }
    }

    extern crate std;
    use super::*;
    use std::format;
    use std::vec;

    const P: u64 = PAGE_SIZE;
    const RW: Prot = Prot::READ.union(Prot::WRITE);
    const RX: Prot = Prot::READ.union(Prot::EXEC);
    const RWX: Prot = Prot::ALL;

    fn assert_invariants(map: &VmaMap) {
        let mut prev: Option<Vma> = None;
        for (&key, &vma) in &map.vmas {
            assert_eq!(key, vma.start, "BTreeMap key must equal vma.start");
            assert!(is_page_aligned(vma.start) && is_page_aligned(vma.end), "unaligned {vma:?}");
            assert!(vma.start >= USER_MIN && vma.end <= USER_MAX, "out of user bounds {vma:?}");
            assert!(vma.start < vma.end, "empty or inverted {vma:?}");
            if let Backing::File(fm) = vma.backing {
                assert!(is_page_aligned(fm.offset), "unaligned file offset {vma:?}");
                assert!(fm.offset.checked_add(vma.len()).is_some(), "overflowing file range {vma:?}");
                if vma.prot.write() {
                    assert!(fm.may_write, "writable file VMA without may_write {vma:?}");
                }
            }
            if let Backing::Device { offset, .. } = vma.backing {
                assert!(is_page_aligned(offset), "unaligned device offset {vma:?}");
                assert!(offset.checked_add(vma.len()).is_some(), "overflowing device range {vma:?}");
                assert!(!vma.prot.exec(), "executable device VMA {vma:?}");
            }
            if let Some(p) = prev {
                assert!(p.end <= vma.start, "overlapping VMAs {p:?} and {vma:?}");
                assert!(!p.can_merge_with(&vma), "adjacent compatible VMAs were not merged: {p:?} and {vma:?}");
            }
            prev = Some(vma);
        }
    }

    #[test]
    fn prot_flags_and_display() {
        assert!(Prot::NONE.is_none());
        assert_eq!(format!("{}", Prot::NONE), "---");
        assert_eq!(format!("{}", Prot::READ), "r--");
        assert_eq!(format!("{}", RW), "rw-");
        assert_eq!(format!("{}", RX), "r-x");
        assert_eq!(format!("{}", RWX), "rwx");
        assert_eq!(Prot::from_bits(0), Some(Prot::NONE));
        assert_eq!(Prot::from_bits(7), Some(Prot::ALL));
        assert_eq!(Prot::from_bits(8), None);
        let mut p = Prot::READ;
        p |= Prot::WRITE;
        assert_eq!(p, RW);
        assert!(p.contains(Prot::READ) && p.contains(Prot::WRITE) && !p.contains(Prot::EXEC));
        p &= Prot::READ;
        assert_eq!(p, Prot::READ);
    }

    #[test]
    fn anonymous_sharing_survives_splits_and_controls_merging() {
        let mut map = VmaMap::new();
        let base = USER_MIN;
        let shared = Backing::SharedAnon { object_id: 1, offset: 0 };
        map.map(MapPlace::FixedNoReplace(base), 4 * P, RW, shared).unwrap();
        map.map_anon(MapPlace::FixedNoReplace(base + 4 * P), P, RW).unwrap();
        assert_eq!(map.len(), 2); // different sharing must not coalesce
        map.protect(base + P, P, Prot::NONE).unwrap();
        assert_eq!(map.len(), 4);
        for addr in [base, base + P, base + 2 * P, base + 3 * P] {
            assert_eq!(map.find(addr).unwrap().backing, shared.advance(map.find(addr).unwrap().start - base).unwrap());
        }
        map.protect(base + P, P, RW).unwrap();
        assert_eq!(map.len(), 2); // same sharing coalesces again
        let removed = map.unmap(base + P, P).unwrap();
        assert_eq!(removed[0].backing, shared.advance(P).unwrap());
        assert_eq!(map.find(base + 2 * P).unwrap().backing, shared.advance(2 * P).unwrap());
        let cloned = map.clone();
        map.map_anon(MapPlace::Fixed(base + 2 * P), P, RW).unwrap();
        assert_eq!(cloned.find(base + 2 * P).unwrap().backing, shared.advance(2 * P).unwrap());
        assert_eq!(map.find(base + 2 * P).unwrap().backing, ANON);
        assert_invariants(&map);
        assert_invariants(&cloned);
    }

    #[test]
    fn bounds_and_alignment_validation() {
        let mut map = VmaMap::new();
        // Zero length refused for map and unmap.
        assert_eq!(map.map_anon(MapPlace::Hint(None), 0, RW), Err(VmError::InvalidRange));
        assert_eq!(map.map_fixed(USER_MIN, 0, RW), Err(VmError::InvalidRange));
        assert_eq!(map.map_fixed_noreplace(USER_MIN, 0, RW), Err(VmError::InvalidRange));
        assert_eq!(map.unmap(USER_MIN, 0), Err(VmError::InvalidRange));
        // Misaligned start refused for fixed, unmap, protect.
        assert_eq!(map.map_fixed(USER_MIN + 1, P, RW), Err(VmError::Misaligned));
        assert_eq!(map.map_fixed_noreplace(USER_MIN + 8, P, RW), Err(VmError::Misaligned));
        assert_eq!(map.unmap(USER_MIN + 1, P), Err(VmError::Misaligned));
        assert_eq!(map.protect(USER_MIN + 1, P, Prot::READ), Err(VmError::Misaligned));
        assert_eq!(map.protect(USER_MIN + 1, 0, Prot::READ), Err(VmError::Misaligned));
        // Below USER_MIN (null guard) and at/above USER_MAX (boundary guard) refused.
        assert_eq!(map.map_fixed(0, P, RW), Err(VmError::InvalidRange));
        assert_eq!(map.map_fixed(USER_MIN - P, P, RW), Err(VmError::InvalidRange));
        assert_eq!(map.map_fixed(USER_MAX, P, RW), Err(VmError::InvalidRange));
        assert_eq!(map.map_fixed(USER_MAX - P, 2 * P, RW), Err(VmError::InvalidRange));
        assert_eq!(map.map_fixed(USER_MIN, u64::MAX, RW), Err(VmError::InvalidRange));
        assert_eq!(map.unmap(0, P), Err(VmError::InvalidRange));
        assert_eq!(map.unmap(USER_MAX, P), Err(VmError::InvalidRange));
        assert_eq!(map.protect(0, P, Prot::READ), Err(VmError::InvalidRange));
        assert_eq!(map.protect(USER_MAX, P, Prot::READ), Err(VmError::InvalidRange));
        // Exact boundary pages USER_MIN and USER_MAX - P succeed.
        assert_eq!(map.map_fixed_noreplace(USER_MIN, P, RW), Ok(USER_MIN));
        assert_eq!(map.map_fixed_noreplace(USER_MAX - P, P, RW), Ok(USER_MAX - P));
        assert!(map.find(USER_MIN).is_some());
        assert!(map.find(USER_MAX - 1).is_some());
        assert!(map.find(USER_MAX).is_none());
        assert!(map.find(USER_MIN - 1).is_none());
        assert_invariants(&map);
    }

    #[test]
    fn top_down_allocation_from_mmap_top_and_hints() {
        let mut map = VmaMap::new();
        // Top-down from MMAP_TOP.
        let a = map.map_anon(MapPlace::Hint(None), P, RW).unwrap();
        assert_eq!((a.start, a.end), (MMAP_TOP - P, MMAP_TOP));
        assert!(a.unmapped.is_empty());
        // Second allocation lands directly below the first (and coalesces since both are RW).
        let b = map.map_anon(MapPlace::Hint(Some(0)), 2 * P, RW).unwrap();
        assert_eq!((b.start, b.end), (MMAP_TOP - 3 * P, MMAP_TOP - P));
        assert_eq!(map.len(), 1);
        assert_eq!(map.find(MMAP_TOP - 3 * P).unwrap().end, MMAP_TOP);

        // Non-aligned length rounds up to page size.
        let c = map.map_anon(MapPlace::Hint(None), 1, Prot::READ).unwrap();
        assert_eq!((c.start, c.end), (MMAP_TOP - 4 * P, MMAP_TOP - 3 * P));
        assert_eq!(map.len(), 2);

        // Valid free hint is honoured.
        let hint = PIE_BASE;
        let h = map.map_anon(MapPlace::Hint(Some(hint)), 2 * P, RX).unwrap();
        assert_eq!((h.start, h.end), (hint, hint + 2 * P));

        // Overlapping hint falls back to top-down search.
        let fb = map.map_anon(MapPlace::Hint(Some(hint + P)), P, RX).unwrap();
        assert_eq!((fb.start, fb.end), (MMAP_TOP - 5 * P, MMAP_TOP - 4 * P));

        // Out-of-bounds hint (below USER_MIN) falls back to top-down search.
        let low = map.map_anon(MapPlace::Hint(Some(P)), P, Prot::NONE).unwrap();
        assert_eq!((low.start, low.end), (MMAP_TOP - 6 * P, MMAP_TOP - 5 * P));

        // Misaligned hint: aligned up when free, or falls back to top-down when
        // the rounded-up page overlaps or overflows.
        let mis_free = map.map_anon(MapPlace::Hint(Some(hint + 3 * P + 0x123)), P, RX).unwrap();
        assert_eq!((mis_free.start, mis_free.end), (hint + 4 * P, hint + 5 * P));
        let mis_overlap = map.map_anon(MapPlace::Hint(Some(hint + 0x123)), P, Prot::READ).unwrap();
        assert_eq!((mis_overlap.start, mis_overlap.end), (MMAP_TOP - 7 * P, MMAP_TOP - 6 * P));
        let mis_ovf = map.map_anon(MapPlace::Hint(Some(u64::MAX - 5)), P, Prot::WRITE).unwrap();
        assert_eq!((mis_ovf.start, mis_ovf.end), (MMAP_TOP - 8 * P, MMAP_TOP - 7 * P));

        // Out-of-bounds hints at or above USER_MAX fall back to top-down search.
        let at_max = map.map_anon(MapPlace::Hint(Some(USER_MAX)), P, RX).unwrap();
        assert_eq!((at_max.start, at_max.end), (MMAP_TOP - 9 * P, MMAP_TOP - 8 * P));
        let above_max = map.map_anon(MapPlace::Hint(Some(USER_MAX + P)), P, RW).unwrap();
        assert_eq!((above_max.start, above_max.end), (MMAP_TOP - 10 * P, MMAP_TOP - 9 * P));
        let kernel_hint = map.map_anon(MapPlace::Hint(Some(0xffff_8000_0000_0000)), P, Prot::NONE).unwrap();
        assert_eq!((kernel_hint.start, kernel_hint.end), (MMAP_TOP - 11 * P, MMAP_TOP - 10 * P));

        // A fixed mapping straddling MMAP_TOP does not fool top-down search.
        let mut m2 = VmaMap::new();
        m2.map_fixed_noreplace(MMAP_TOP - 2 * P, 4 * P, RW).unwrap();
        let below = m2.map_anon(MapPlace::Hint(None), P, Prot::READ).unwrap();
        assert_eq!((below.start, below.end), (MMAP_TOP - 3 * P, MMAP_TOP - 2 * P));

        // Request larger than available space returns NoMem.
        assert_eq!(m2.map_anon(MapPlace::Hint(None), MMAP_TOP, RW), Err(VmError::NoMem));
        assert_invariants(&map);
        assert_invariants(&m2);
    }

    #[test]
    fn map_fixed_replaces_and_returns_unmapped_subranges() {
        let mut map = VmaMap::new();
        let base = 0x20_0000;
        map.map_fixed_noreplace(base, 4 * P, RW).unwrap();
        map.map_fixed_noreplace(base + 6 * P, 4 * P, RX).unwrap();

        // MAP_FIXED spanning tail of first VMA, hole, and head of second VMA.
        let removed = map.map_fixed(base + 2 * P, 6 * P, Prot::READ).unwrap();
        assert_eq!(
            removed,
            vec![
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 2 * P,
                    end: base + 4 * P,
                    prot: RW,
                    backing: ANON,
                    stack: StackRole::None
                },
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 6 * P,
                    end: base + 8 * P,
                    prot: RX,
                    backing: ANON,
                    stack: StackRole::None
                },
            ]
        );
        let vmas: Vec<_> = map.iter().copied().collect();
        assert_eq!(
            vmas,
            vec![
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base,
                    end: base + 2 * P,
                    prot: RW,
                    backing: ANON,
                    stack: StackRole::None
                },
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 2 * P,
                    end: base + 8 * P,
                    prot: Prot::READ,
                    backing: ANON,
                    stack: StackRole::None
                },
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 8 * P,
                    end: base + 10 * P,
                    prot: RX,
                    backing: ANON,
                    stack: StackRole::None
                },
            ]
        );
        assert_invariants(&map);
    }

    #[test]
    fn map_fixed_noreplace_rejects_overlaps() {
        let mut map = VmaMap::new();
        let base = 0x40_0000;
        map.map_fixed_noreplace(base + 2 * P, 3 * P, RW).unwrap();
        let snapshot = map.clone();
        // Overlap from left, inside, right, exact, and enclosing.
        for (s, l) in [(base, 3 * P), (base + 2 * P, P), (base + 3 * P, P), (base + 4 * P, 2 * P), (base, 8 * P)] {
            assert_eq!(map.map_fixed_noreplace(s, l, Prot::READ), Err(VmError::Exists));
            assert_eq!(map, snapshot);
        }
        // Touching boundaries succeed.
        assert_eq!(map.map_fixed_noreplace(base, 2 * P, Prot::READ), Ok(base));
        assert_eq!(map.map_fixed_noreplace(base + 5 * P, 2 * P, Prot::READ), Ok(base + 5 * P));
        assert_invariants(&map);
    }

    #[test]
    fn unmap_splits_handles_holes_and_validates() {
        let mut map = VmaMap::new();
        let base = 0x50_0000;
        map.map_fixed_noreplace(base, 10 * P, RW).unwrap();

        // Split middle out of one VMA.
        let mid = map.unmap(base + 3 * P, 2 * P).unwrap();
        assert_eq!(
            mid,
            vec![Vma {
                flags: crate::VmaFlags::NONE,
                start: base + 3 * P,
                end: base + 5 * P,
                prot: RW,
                backing: ANON,
                stack: StackRole::None
            }]
        );
        assert_eq!(map.len(), 2);
        assert_eq!(map.find(base + 2 * P).unwrap().end, base + 3 * P);
        assert!(map.find(base + 3 * P).is_none());
        assert_eq!(map.find(base + 5 * P).unwrap().start, base + 5 * P);

        // Unmapping an unmapped hole returns empty Vec.
        assert_eq!(map.unmap(base + 3 * P, 2 * P), Ok(Vec::new()));

        // Unmapping across left tail, hole, and right head trims both cleanly.
        let span = map.unmap(base + 2 * P, 4 * P).unwrap();
        assert_eq!(
            span,
            vec![
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 2 * P,
                    end: base + 3 * P,
                    prot: RW,
                    backing: ANON,
                    stack: StackRole::None
                },
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 5 * P,
                    end: base + 6 * P,
                    prot: RW,
                    backing: ANON,
                    stack: StackRole::None
                },
            ]
        );
        let remaining: Vec<_> = map.iter().map(|v| (v.start, v.end)).collect();
        assert_eq!(remaining, vec![(base, base + 2 * P), (base + 6 * P, base + 10 * P)]);
        assert_invariants(&map);
    }

    #[test]
    fn protect_splits_merges_and_rejects_holes() {
        let mut map = VmaMap::new();
        let base = 0x60_0000;
        // Zero-length protect on page-aligned address succeeds even when unmapped.
        assert_eq!(map.protect(base, 0, Prot::READ), Ok(()));

        map.map_fixed_noreplace(base, 8 * P, RW).unwrap();
        // Carve a PROT_NONE guard page in the middle (musl mallocng pattern).
        map.protect(base + 3 * P, P, Prot::NONE).unwrap();
        assert_eq!(
            map.iter().map(|v| (v.start, v.end, v.prot)).collect::<Vec<_>>(),
            vec![(base, base + 3 * P, RW), (base + 3 * P, base + 4 * P, Prot::NONE), (base + 4 * P, base + 8 * P, RW),]
        );
        // Restoring RW coalesces all three back into one VMA.
        map.protect(base + 3 * P, P, RW).unwrap();
        assert_eq!(map.iter().map(|v| (v.start, v.end, v.prot)).collect::<Vec<_>>(), vec![(base, base + 8 * P, RW)]);

        // Partial protect across adjacent differently-protected VMAs coalesces cleanly.
        map.protect(base, 4 * P, Prot::READ).unwrap();
        map.protect(base + 2 * P, 4 * P, RW).unwrap();
        assert_eq!(
            map.iter().map(|v| (v.start, v.end, v.prot)).collect::<Vec<_>>(),
            vec![(base, base + 2 * P, Prot::READ), (base + 2 * P, base + 8 * P, RW)]
        );

        // Unmapped hole is refused atomically without changing existing VMAs.
        map.unmap(base + 4 * P, P).unwrap();
        let before = map.clone();
        assert_eq!(map.protect(base + 2 * P, 4 * P, RX), Err(VmError::NoMem));
        assert_eq!(map, before);
        // Trailing hole refused atomically too.
        assert_eq!(map.protect(base + 6 * P, 3 * P, RX), Err(VmError::NoMem));
        assert_eq!(map, before);
        // Leading hole refused atomically too.
        assert_eq!(map.protect(base - P, 2 * P, RX), Err(VmError::NoMem));
        assert_eq!(map, before);
        assert_invariants(&map);
    }

    #[test]
    fn brk_byte_granular_grow_shrink_and_collision() {
        let mut map = VmaMap::new();
        let init = 0x80_0000;
        assert_eq!(Brk::new(init + 1), Err(VmError::Misaligned));
        assert_eq!(Brk::new(0), Err(VmError::InvalidRange));
        assert_eq!(Brk::with_limit(init, init - P), Err(VmError::InvalidRange));

        let mut brk = Brk::new(init).unwrap();
        assert_eq!((brk.initial(), brk.current(), brk.mapped_end()), (init, init, init));

        // brk(0) queries current break without mutating.
        let q = brk.set(&mut map, 0);
        assert_eq!((q.current, q.succeeded), (init, false));
        assert!(map.is_empty());

        // Grow by 1 byte -> maps 1 page, returns exact byte address.
        let g1 = brk.set(&mut map, init + 1);
        assert_eq!((g1.current, g1.succeeded), (init + 1, true));
        assert!(g1.unmapped.is_empty());
        assert_eq!(brk.mapped_end(), init + P);
        assert_eq!(
            map.find(init).unwrap(),
            &Vma {
                flags: crate::VmaFlags::NONE,
                start: init,
                end: init + P,
                prot: RW,
                backing: ANON,
                stack: StackRole::None
            }
        );

        // Grow within same page -> no new VMA change.
        let g2 = brk.set(&mut map, init + 1234);
        assert_eq!((g2.current, g2.succeeded), (init + 1234, true));
        assert_eq!(brk.mapped_end(), init + P);

        // Grow across page boundary -> coalesces into single 3-page VMA.
        let g3 = brk.set(&mut map, init + 2 * P + 7);
        assert_eq!((g3.current, g3.succeeded), (init + 2 * P + 7, true));
        assert_eq!(brk.mapped_end(), init + 3 * P);
        assert_eq!(map.len(), 1);
        assert_eq!(map.find(init).unwrap().end, init + 3 * P);

        // Place a blocker VMA 1 page above current mapped_end.
        map.map_fixed_noreplace(init + 4 * P, P, Prot::READ).unwrap();
        // Growing into the blocker fails and leaves brk unchanged.
        let blocked = brk.set(&mut map, init + 4 * P + 1);
        assert_eq!((blocked.current, blocked.succeeded), (init + 2 * P + 7, false));
        assert_eq!(brk.mapped_end(), init + 3 * P);
        // Growing right up to the blocker succeeds.
        let touch = brk.set(&mut map, init + 4 * P);
        assert_eq!((touch.current, touch.succeeded), (init + 4 * P, true));
        assert_eq!(brk.mapped_end(), init + 4 * P);

        // Shrink within the last page unmaps nothing.
        let s1 = brk.set(&mut map, init + 3 * P + 5);
        assert_eq!((s1.current, s1.succeeded), (init + 3 * P + 5, true));
        assert!(s1.unmapped.is_empty());

        // Shrink across two pages returns exact unmapped sub-range.
        let s2 = brk.set(&mut map, init + P + 10);
        assert_eq!((s2.current, s2.succeeded), (init + P + 10, true));
        assert_eq!(
            s2.unmapped,
            vec![Vma {
                flags: crate::VmaFlags::NONE,
                start: init + 2 * P,
                end: init + 4 * P,
                prot: RW,
                backing: ANON,
                stack: StackRole::None
            }]
        );
        assert_eq!(brk.mapped_end(), init + 2 * P);
        assert!(map.find(init + 4 * P).is_some(), "blocker VMA untouched");

        // Below initial is refused.
        let below = brk.set(&mut map, init - 1);
        assert_eq!((below.current, below.succeeded), (init + P + 10, false));

        // Overflowing align_up_page is refused.
        let ovf = brk.set(&mut map, u64::MAX);
        assert_eq!((ovf.current, ovf.succeeded), (init + P + 10, false));

        // Shrink all the way back to initial unmaps the rest of brk.
        let s3 = brk.set(&mut map, init);
        assert_eq!((s3.current, s3.succeeded), (init, true));
        assert_eq!(
            s3.unmapped,
            vec![Vma {
                flags: crate::VmaFlags::NONE,
                start: init,
                end: init + 2 * P,
                prot: RW,
                backing: ANON,
                stack: StackRole::None
            }]
        );
        assert_eq!(brk.mapped_end(), init);
        assert_invariants(&map);
    }

    /// Deterministic xorshift64 PRNG for model checking.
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
    fn random_operations_match_page_array_model() {
        // Test inside a 64-page window `[BASE, BASE + N * P)` where BASE sits
        // well inside USER_MIN..MMAP_TOP, plus top-down hints constrained by a
        // sentinel VMA so every mapping stays inside the shadow array.
        const N: usize = 64;
        const BASE: u64 = 0x100_0000;
        const PROTS: [Prot; 6] = [Prot::NONE, Prot::READ, RW, RX, RWX, Prot::WRITE];

        // Track every outcome branch so no test path is vacuous:
        // [fixed_ok, noreplace_ok, noreplace_exists, hint_ok, unmap_ok, protect_ok, protect_nomem, brk_grow, brk_shrink, brk_fail]
        let mut outcomes = [0usize; 10];

        for seed in 1..=20u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut map = VmaMap::new();
            let mut model: [Option<Prot>; N] = [None; N];
            // Brk lives in the first 16 pages of the window.
            let mut brk = Brk::with_limit(BASE, BASE + 16 * P).unwrap();

            let check_model = |map: &VmaMap, model: &[Option<Prot>; N]| {
                assert_invariants(map);
                for (i, &want) in model.iter().enumerate() {
                    let addr = BASE + i as u64 * P;
                    let got = map.find(addr).map(|v| v.prot);
                    assert_eq!(got, want, "seed {seed} page {i} ({addr:#x})");
                    assert_eq!(map.find(addr + P - 1).map(|v| v.prot), want);
                }
            };

            let collect_removed = |model: &mut [Option<Prot>; N], lo: usize, hi: usize| -> Vec<Vma> {
                let mut out: Vec<Vma> = Vec::new();
                for (i, slot) in model[lo..hi].iter_mut().enumerate() {
                    if let Some(prot) = slot.take() {
                        let s = BASE + (lo + i) as u64 * P;
                        let e = s + P;
                        if let Some(last) = out.last_mut()
                            && last.end == s
                            && last.prot == prot
                        {
                            last.end = e;
                        } else {
                            out.push(Vma {
                                flags: crate::VmaFlags::NONE,
                                start: s,
                                end: e,
                                prot,
                                backing: ANON,
                                stack: StackRole::None,
                            });
                        }
                    }
                }
                out
            };

            for _ in 0..800 {
                let op = rng.below(10);
                let lo = rng.below(N as u64) as usize;
                let max_pages = (N - lo).min(12) as u64;
                let pages = 1 + rng.below(max_pages);
                let start = BASE + lo as u64 * P;
                let len = pages * P;
                let prot = PROTS[rng.below(PROTS.len() as u64) as usize];

                match op {
                    // MAP_FIXED
                    0 | 1 => {
                        let unmapped = map.map_fixed(start, len, prot).unwrap();
                        let want_unmapped = collect_removed(&mut model, lo, lo + pages as usize);
                        assert_eq!(unmapped, want_unmapped, "seed {seed} MAP_FIXED unmapped mismatch");
                        for slot in &mut model[lo..lo + pages as usize] {
                            *slot = Some(prot);
                        }
                        outcomes[0] += 1;
                    }
                    // MAP_FIXED_NOREPLACE
                    2 | 3 => {
                        let has_overlap = model[lo..lo + pages as usize].iter().any(Option::is_some);
                        let res = map.map_fixed_noreplace(start, len, prot);
                        if has_overlap {
                            assert_eq!(res, Err(VmError::Exists));
                            outcomes[2] += 1;
                        } else {
                            assert_eq!(res, Ok(start));
                            for slot in &mut model[lo..lo + pages as usize] {
                                *slot = Some(prot);
                            }
                            outcomes[1] += 1;
                        }
                    }
                    // Advisory Hint inside the window (only when free, so it stays in window)
                    4 => {
                        let free = model[lo..lo + pages as usize].iter().all(Option::is_none);
                        if free {
                            let m = map.map_anon(MapPlace::Hint(Some(start)), len, prot).unwrap();
                            assert_eq!((m.start, m.end), (start, start + len));
                            assert!(m.unmapped.is_empty());
                            for slot in &mut model[lo..lo + pages as usize] {
                                *slot = Some(prot);
                            }
                            outcomes[3] += 1;
                        }
                    }
                    // unmap
                    5 | 6 => {
                        let unmapped = map.unmap(start, len).unwrap();
                        let want_unmapped = collect_removed(&mut model, lo, lo + pages as usize);
                        assert_eq!(unmapped, want_unmapped, "seed {seed} unmap mismatch");
                        outcomes[4] += 1;
                    }
                    // protect
                    7 | 8 => {
                        let all_mapped = model[lo..lo + pages as usize].iter().all(Option::is_some);
                        let res = map.protect(start, len, prot);
                        if all_mapped {
                            assert_eq!(res, Ok(()));
                            for slot in &mut model[lo..lo + pages as usize] {
                                *slot = Some(prot);
                            }
                            outcomes[5] += 1;
                        } else {
                            assert_eq!(res, Err(VmError::NoMem));
                            outcomes[6] += 1;
                        }
                    }
                    // brk (byte-granular inside first 16 pages, occasionally beyond limit)
                    _ => {
                        let old_cur = brk.current();
                        let old_mapped_end = brk.mapped_end();
                        let target = BASE + rng.below(18 * P);
                        let change = brk.set(&mut map, target);
                        let new_page_end = align_up_page(target).unwrap();
                        if new_page_end > brk.limit() {
                            assert!(!change.succeeded && change.current == old_cur);
                            outcomes[9] += 1;
                        } else if new_page_end > old_mapped_end {
                            let m_lo = ((old_mapped_end - BASE) / P) as usize;
                            let m_hi = ((new_page_end - BASE) / P) as usize;
                            let blocked = model[m_lo..m_hi].iter().any(Option::is_some);
                            if blocked {
                                assert!(!change.succeeded && change.current == old_cur);
                                outcomes[9] += 1;
                            } else {
                                assert!(change.succeeded && change.current == target && change.unmapped.is_empty());
                                for slot in &mut model[m_lo..m_hi] {
                                    *slot = Some(RW);
                                }
                                outcomes[7] += 1;
                            }
                        } else if new_page_end < old_mapped_end {
                            let m_lo = ((new_page_end - BASE) / P) as usize;
                            let m_hi = ((old_mapped_end - BASE) / P) as usize;
                            let want_unmapped = collect_removed(&mut model, m_lo, m_hi);
                            assert!(change.succeeded && change.current == target);
                            assert_eq!(change.unmapped, want_unmapped);
                            outcomes[8] += 1;
                        } else {
                            assert!(change.succeeded && change.current == target && change.unmapped.is_empty());
                        }
                    }
                }
                check_model(&map, &model);
            }
        }
        assert!(outcomes.iter().all(|&n| n > 0), "outcomes {outcomes:?}");
    }

    #[test]
    fn file_mapping_validation_and_bounds() {
        let mut map = VmaMap::new();
        let ro_fm = FileMapping { open_id: 0, file_id: 1, offset: 0, shared: true, may_write: false };
        let rw_fm = FileMapping { open_id: 0, file_id: 1, offset: 0, shared: true, may_write: true };

        // Zero length refused.
        assert_eq!(map.map_file(MapPlace::Hint(None), 0, Prot::READ, rw_fm), Err(VmError::InvalidRange));

        // Misaligned file offset refused.
        let mis_fm = FileMapping { open_id: 0, file_id: 1, offset: 123, shared: true, may_write: true };
        assert_eq!(map.map_file(MapPlace::Hint(None), P, Prot::READ, mis_fm), Err(VmError::Misaligned));

        // Overflowing offset + aligned_len refused; max non-overflowing offset succeeds.
        let ovf_fm = FileMapping { open_id: 0, file_id: 1, offset: u64::MAX - P + 1, shared: true, may_write: false };
        assert_eq!(map.map_file(MapPlace::Hint(None), P, Prot::READ, ovf_fm), Err(VmError::InvalidRange));
        let ovf2_fm =
            FileMapping { open_id: 0, file_id: 1, offset: u64::MAX - 2 * P + 1, shared: true, may_write: false };
        assert_eq!(map.map_file(MapPlace::Hint(None), 2 * P, Prot::READ, ovf2_fm), Err(VmError::InvalidRange));
        let max_valid_fm =
            FileMapping { open_id: 0, file_id: 1, offset: u64::MAX - 2 * P + 1, shared: true, may_write: false };
        let ok = map.map_file(MapPlace::FixedNoReplace(0x20_0000), P, Prot::READ, max_valid_fm).unwrap();
        assert_eq!((ok.start, ok.end), (0x20_0000, 0x20_0000 + P));

        // PROT_WRITE on !may_write returns Access across all placement modes without mutating existing VMAs.
        let snapshot = map.clone();
        assert_eq!(map.map_file(MapPlace::Hint(None), P, Prot::WRITE, ro_fm), Err(VmError::Access));
        assert_eq!(map.map_file(MapPlace::FixedNoReplace(0x30_0000), P, RW, ro_fm), Err(VmError::Access));
        assert_eq!(map.map_file(MapPlace::Fixed(0x20_0000), P, RW, ro_fm), Err(VmError::Access));
        assert_eq!(map, snapshot);

        // PROT_READ on !may_write succeeds.
        map.map_file(MapPlace::FixedNoReplace(0x30_0000), P, Prot::READ, ro_fm).unwrap();
        assert_invariants(&map);
    }

    #[test]
    fn file_mapping_split_offset_and_unmap() {
        let mut map = VmaMap::new();
        let base = 0x30_0000;
        let fm = FileMapping { open_id: 0, file_id: 7, offset: 0x1_0000, shared: true, may_write: true };
        map.map_file(MapPlace::FixedNoReplace(base), 8 * P, RW, fm).unwrap();

        // Unmap middle [base + 3P, base + 5P): left keeps offset, removed & right advance.
        let removed = map.unmap(base + 3 * P, 2 * P).unwrap();
        assert_eq!(
            removed,
            vec![Vma {
                flags: VmaFlags::NONE,
                start: base + 3 * P,
                end: base + 5 * P,
                prot: RW,
                backing: Backing::File(FileMapping {
                    open_id: 0,
                    file_id: 7,
                    offset: 0x1_3000,
                    shared: true,
                    may_write: true
                }),
                stack: StackRole::None,
            }]
        );
        assert_eq!(
            map.iter().copied().collect::<Vec<_>>(),
            vec![
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base,
                    end: base + 3 * P,
                    prot: RW,
                    backing: Backing::File(fm),
                    stack: StackRole::None
                },
                Vma {
                    flags: VmaFlags::NONE,
                    start: base + 5 * P,
                    end: base + 8 * P,
                    prot: RW,
                    backing: Backing::File(FileMapping {
                        open_id: 0,
                        file_id: 7,
                        offset: 0x1_5000,
                        shared: true,
                        may_write: true
                    }),
                    stack: StackRole::None,
                },
            ]
        );

        // Protect middle [base + 6P, base + 7P) to Prot::READ, then back to RW -> coalesces with exact offset 0x1_5000.
        map.protect(base + 6 * P, P, Prot::READ).unwrap();
        assert_eq!(
            map.iter().copied().collect::<Vec<_>>(),
            vec![
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base,
                    end: base + 3 * P,
                    prot: RW,
                    backing: Backing::File(fm),
                    stack: StackRole::None
                },
                Vma {
                    flags: VmaFlags::NONE,
                    start: base + 5 * P,
                    end: base + 6 * P,
                    prot: RW,
                    backing: Backing::File(FileMapping {
                        open_id: 0,
                        file_id: 7,
                        offset: 0x1_5000,
                        shared: true,
                        may_write: true
                    }),
                    stack: StackRole::None,
                },
                Vma {
                    flags: VmaFlags::NONE,
                    start: base + 6 * P,
                    end: base + 7 * P,
                    prot: Prot::READ,
                    backing: Backing::File(FileMapping {
                        open_id: 0,
                        file_id: 7,
                        offset: 0x1_6000,
                        shared: true,
                        may_write: true
                    }),
                    stack: StackRole::None,
                },
                Vma {
                    flags: VmaFlags::NONE,
                    start: base + 7 * P,
                    end: base + 8 * P,
                    prot: RW,
                    backing: Backing::File(FileMapping {
                        open_id: 0,
                        file_id: 7,
                        offset: 0x1_7000,
                        shared: true,
                        may_write: true
                    }),
                    stack: StackRole::None,
                },
            ]
        );

        // Restoring RW coalesces [5P..8P) back into one VMA with offset 0x1_5000 (tests left-merge prev.backing!).
        map.protect(base + 6 * P, P, RW).unwrap();
        let right = map.find(base + 7 * P).unwrap();
        assert_eq!(
            *right,
            Vma {
                flags: VmaFlags::NONE,
                start: base + 5 * P,
                end: base + 8 * P,
                prot: RW,
                backing: Backing::File(FileMapping {
                    open_id: 0,
                    file_id: 7,
                    offset: 0x1_5000,
                    shared: true,
                    may_write: true
                }),
                stack: StackRole::None,
            }
        );

        // Direct Vma::subrange edge checks (out-of-bounds and overflow).
        assert_eq!(right.subrange(base + 4 * P, base + 6 * P, RW), None);
        assert_eq!(right.subrange(base + 6 * P, base + 6 * P, RW), None);
        let max_vma = Vma {
            flags: VmaFlags::NONE,
            start: base,
            end: base + 2 * P,
            prot: Prot::READ,
            backing: Backing::File(FileMapping {
                open_id: 0,
                file_id: 1,
                offset: u64::MAX - P + 1,
                shared: false,
                may_write: true,
            }),
            stack: StackRole::None,
        };
        assert_eq!(max_vma.subrange(base + P, base + 2 * P, Prot::READ), None);
        assert_invariants(&map);
    }

    #[test]
    fn file_mapping_coalescing_rules() {
        let base = 0x40_0000;
        let fm = |file_id, offset, shared, may_write| FileMapping { open_id: 0, file_id, offset, shared, may_write };

        // 1. Contiguous insertion in any order (left-to-right, right-to-left, middle-fill) coalesces.
        let mut map = VmaMap::new();
        map.map_file(MapPlace::FixedNoReplace(base), 2 * P, Prot::READ, fm(1, 0x0, true, false)).unwrap();
        map.map_file(MapPlace::FixedNoReplace(base + 4 * P), 2 * P, Prot::READ, fm(1, 0x4000, true, false)).unwrap();
        assert_eq!(map.len(), 2);
        // Filling the exact contiguous middle gap coalesces all three into one 6-page VMA with offset 0x0.
        map.map_file(MapPlace::FixedNoReplace(base + 2 * P), 2 * P, Prot::READ, fm(1, 0x2000, true, false)).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(
            *map.find(base).unwrap(),
            Vma {
                flags: crate::VmaFlags::NONE,
                start: base,
                end: base + 6 * P,
                prot: Prot::READ,
                backing: Backing::File(fm(1, 0x0, true, false)),
                stack: StackRole::None
            }
        );

        // 2. Non-merge on mismatched file_id, shared, may_write, non-contiguous offset, or Anonymous vs File.
        let mut sep = VmaMap::new();
        sep.map_file(MapPlace::FixedNoReplace(base), P, Prot::READ, fm(10, 0x1000, false, true)).unwrap();
        // Mismatched file_id
        sep.map_file(MapPlace::FixedNoReplace(base + P), P, Prot::READ, fm(11, 0x2000, false, true)).unwrap();
        // Mismatched shared
        sep.map_file(MapPlace::FixedNoReplace(base + 2 * P), P, Prot::READ, fm(11, 0x3000, true, true)).unwrap();
        // Mismatched may_write
        sep.map_file(MapPlace::FixedNoReplace(base + 3 * P), P, Prot::READ, fm(11, 0x4000, true, false)).unwrap();
        // Non-contiguous offset (gap or repeat)
        sep.map_file(MapPlace::FixedNoReplace(base + 4 * P), P, Prot::READ, fm(11, 0x6000, true, false)).unwrap();
        sep.map_file(MapPlace::FixedNoReplace(base + 5 * P), P, Prot::READ, fm(11, 0x6000, true, false)).unwrap();
        // Anonymous adjacent to File
        sep.map_fixed_noreplace(base + 6 * P, P, Prot::READ).unwrap();
        assert_eq!(sep.len(), 7);
        assert_invariants(&sep);

        // 3. can_merge_with handles near-u64::MAX offset without overflowing.
        let a = Vma {
            flags: VmaFlags::NONE,
            start: base,
            end: base + 2 * P,
            prot: Prot::READ,
            backing: Backing::File(fm(1, u64::MAX - P + 1, false, true)),
            stack: StackRole::None,
        };
        let b = Vma {
            flags: VmaFlags::NONE,
            start: base + 2 * P,
            end: base + 3 * P,
            prot: Prot::READ,
            backing: Backing::File(fm(1, 0, false, true)),
            stack: StackRole::None,
        };
        assert!(!a.can_merge_with(&b));
        assert_invariants(&map);
    }

    #[test]
    fn file_mapping_may_write_protect_enforcement() {
        let mut map = VmaMap::new();
        let base = 0x50_0000;
        let ro_shared = FileMapping { open_id: 0, file_id: 11, offset: 0x2000, shared: true, may_write: false };
        let rw_priv = FileMapping { open_id: 0, file_id: 12, offset: 0x0, shared: false, may_write: true };

        map.map_fixed_noreplace(base, 2 * P, RW).unwrap(); // Anonymous
        map.map_file(MapPlace::FixedNoReplace(base + 2 * P), 2 * P, Prot::READ, ro_shared).unwrap();
        map.map_file(MapPlace::FixedNoReplace(base + 4 * P), 2 * P, Prot::READ, rw_priv).unwrap();

        // NONE / READ / RX succeed on !may_write.
        map.protect(base + 2 * P, P, Prot::NONE).unwrap();
        map.protect(base + 2 * P, P, RX).unwrap();
        map.protect(base + 2 * P, P, Prot::READ).unwrap();

        // Zero-length protect with WRITE is a no-op even on !may_write.
        assert_eq!(map.protect(base + 2 * P, 0, Prot::WRITE), Ok(()));

        // WRITE / RW / RWX refused with Access atomically, even when spanning a leading anon VMA.
        let snapshot = map.clone();
        for p in [Prot::WRITE, RW, RWX] {
            assert_eq!(map.protect(base + 2 * P, P, p), Err(VmError::Access));
            assert_eq!(map, snapshot);
            assert_eq!(map.protect(base, 3 * P, p), Err(VmError::Access));
            assert_eq!(map, snapshot);
        }

        // MAP_PRIVATE (may_write: true) upgrades cleanly to RW.
        map.protect(base + 4 * P, 2 * P, RW).unwrap();
        assert_eq!(map.find(base + 4 * P).unwrap().prot, RW);
        assert_invariants(&map);
    }

    #[test]
    fn file_mapping_map_fixed_overwrite() {
        let mut map = VmaMap::new();
        let base = 0x60_0000;
        let fm = FileMapping { open_id: 0, file_id: 21, offset: 0x1_0000, shared: false, may_write: true };
        map.map_file(MapPlace::FixedNoReplace(base), 6 * P, RW, fm).unwrap();

        // Partial MAP_FIXED with anonymous memory splits left & right with exact offsets.
        let m = map.map_anon(MapPlace::Fixed(base + 2 * P), 2 * P, RW).unwrap();
        assert_eq!(
            m.unmapped,
            vec![Vma {
                flags: VmaFlags::NONE,
                start: base + 2 * P,
                end: base + 4 * P,
                prot: RW,
                backing: Backing::File(FileMapping {
                    open_id: 0,
                    file_id: 21,
                    offset: 0x1_2000,
                    shared: false,
                    may_write: true
                }),
                stack: StackRole::None,
            }]
        );
        assert_eq!(
            map.iter().copied().collect::<Vec<_>>(),
            vec![
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base,
                    end: base + 2 * P,
                    prot: RW,
                    backing: Backing::File(fm),
                    stack: StackRole::None
                },
                Vma {
                    flags: crate::VmaFlags::NONE,
                    start: base + 2 * P,
                    end: base + 4 * P,
                    prot: RW,
                    backing: ANON,
                    stack: StackRole::None
                },
                Vma {
                    flags: VmaFlags::NONE,
                    start: base + 4 * P,
                    end: base + 6 * P,
                    prot: RW,
                    backing: Backing::File(FileMapping {
                        open_id: 0,
                        file_id: 21,
                        offset: 0x1_4000,
                        shared: false,
                        may_write: true,
                    }),
                    stack: StackRole::None,
                },
            ]
        );

        // Overwriting the middle with matching contiguous FileMapping coalesces all 6 pages back.
        let mid_fm = FileMapping { open_id: 0, file_id: 21, offset: 0x1_2000, shared: false, may_write: true };
        let m2 = map.map_file(MapPlace::Fixed(base + 2 * P), 2 * P, RW, mid_fm).unwrap();
        assert_eq!(
            m2.unmapped,
            vec![Vma {
                flags: crate::VmaFlags::NONE,
                start: base + 2 * P,
                end: base + 4 * P,
                prot: RW,
                backing: ANON,
                stack: StackRole::None
            }]
        );
        assert_eq!(map.len(), 1);
        assert_eq!(
            *map.find(base).unwrap(),
            Vma {
                flags: crate::VmaFlags::NONE,
                start: base,
                end: base + 6 * P,
                prot: RW,
                backing: Backing::File(fm),
                stack: StackRole::None
            }
        );
        assert_invariants(&map);
    }

    #[test]
    fn file_open_identity_survives_split_remap_and_fork() {
        let mut map = VmaMap::new();
        let base = USER_MIN;
        let first = FileMapping { open_id: 1, file_id: 7, offset: 0, shared: true, may_write: true };
        let second = FileMapping { open_id: 2, offset: 2 * P, ..first };
        map.map_file(MapPlace::Fixed(base), 2 * P, RW, first).unwrap();
        map.map_file(MapPlace::Fixed(base + 2 * P), P, RW, second).unwrap();
        assert_eq!(map.len(), 2, "different descriptions must not coalesce");
        map.protect(base, P, Prot::READ).unwrap();
        let dest = base + 8 * P;
        map.remap_to(base + P, P, dest, 2 * P, StackBounds::EMPTY).unwrap();
        let child = map.fork_map();
        assert_eq!(child.find(base).unwrap().backing, Backing::File(first));
        assert_eq!(child.find(dest).unwrap().backing, Backing::File(FileMapping { offset: P, ..first }));
        assert_eq!(child.find(base + 2 * P).unwrap().backing, Backing::File(second));
        map.unmap(base, P).unwrap();
        map.unmap(dest, 2 * P).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map.find(base + 2 * P).unwrap().backing, Backing::File(second));
    }

    #[test]
    fn random_mixed_anon_and_file_operations_match_page_model() {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum PageBacking {
            Anon,
            File { open_id: u64, file_id: u64, offset: u64, shared: bool, may_write: bool },
        }

        const N: usize = 64;
        const BASE: u64 = 0x100_0000;
        const PROTS: [Prot; 6] = [Prot::NONE, Prot::READ, RW, RX, RWX, Prot::WRITE];

        // [anon_fixed, file_fixed, file_access_err, noreplace_ok, noreplace_exists, hint_ok,
        //  unmap_ok, protect_ok, protect_nomem, protect_access, brk_grow, brk_shrink, brk_fail]
        let mut outcomes = [0usize; 13];

        for seed in 1..=25u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let mut map = VmaMap::new();
            let mut model: [Option<(Prot, PageBacking)>; N] = [None; N];
            let mut brk = Brk::with_limit(BASE, BASE + 16 * P).unwrap();

            let to_vma_backing = |pb: PageBacking| -> Backing {
                match pb {
                    PageBacking::Anon => ANON,
                    PageBacking::File { open_id, file_id, offset, shared, may_write } => {
                        Backing::File(FileMapping { open_id, file_id, offset, shared, may_write })
                    }
                }
            };

            let can_coalesce = |a: (Prot, PageBacking), b: (Prot, PageBacking)| -> bool {
                if a.0 != b.0 {
                    return false;
                }
                match (a.1, b.1) {
                    (PageBacking::Anon, PageBacking::Anon) => true,
                    (
                        PageBacking::File { open_id: d1, file_id: f1, offset: o1, shared: s1, may_write: w1 },
                        PageBacking::File { open_id: d2, file_id: f2, offset: o2, shared: s2, may_write: w2 },
                    ) => d1 == d2 && f1 == f2 && s1 == s2 && w1 == w2 && o1 + P == o2,
                    _ => false,
                }
            };

            let check_model = |map: &VmaMap, model: &[Option<(Prot, PageBacking)>; N]| {
                assert_invariants(map);
                for (i, &want) in model.iter().enumerate() {
                    let addr = BASE + i as u64 * P;
                    let got = map.find(addr).map(|v| {
                        let pb = match v.backing {
                            Backing::Special { .. } | Backing::Device { .. } => {
                                unreachable!("model does not create special or device mappings")
                            }
                            Backing::Anonymous | Backing::SharedAnon { .. } => PageBacking::Anon,
                            Backing::File(fm) => PageBacking::File {
                                open_id: fm.open_id,
                                file_id: fm.file_id,
                                offset: fm.offset + (addr - v.start),
                                shared: fm.shared,
                                may_write: fm.may_write,
                            },
                        };
                        (v.prot, pb)
                    });
                    assert_eq!(got, want, "seed {seed} page {i} ({addr:#x})");
                }
            };

            let collect_removed = |model: &mut [Option<(Prot, PageBacking)>; N], lo: usize, hi: usize| -> Vec<Vma> {
                let mut out: Vec<Vma> = Vec::new();
                let mut prev_pb: Option<(Prot, PageBacking)> = None;
                for (i, slot) in model[lo..hi].iter_mut().enumerate() {
                    if let Some((prot, pb)) = slot.take() {
                        let s = BASE + (lo + i) as u64 * P;
                        let e = s + P;
                        if let (Some(last), Some(prev)) = (out.last_mut(), prev_pb)
                            && last.end == s
                            && can_coalesce(prev, (prot, pb))
                        {
                            last.end = e;
                        } else {
                            out.push(Vma {
                                flags: crate::VmaFlags::NONE,
                                start: s,
                                end: e,
                                prot,
                                backing: to_vma_backing(pb),
                                stack: StackRole::None,
                            });
                        }
                        prev_pb = Some((prot, pb));
                    } else {
                        prev_pb = None;
                    }
                }
                out
            };

            for _ in 0..900 {
                let op = rng.below(11);
                let lo = rng.below(N as u64) as usize;
                let max_pages = (N - lo).min(12) as u64;
                let pages = 1 + rng.below(max_pages);
                let start = BASE + lo as u64 * P;
                let len = pages * P;
                let prot = PROTS[rng.below(PROTS.len() as u64) as usize];

                let is_file = rng.below(2) == 0;
                let fm = FileMapping {
                    open_id: 1 + rng.below(3),
                    file_id: 1 + rng.below(3),
                    offset: rng.below(8) * P,
                    shared: rng.below(2) == 0,
                    may_write: rng.below(2) == 0,
                };
                let backing = if is_file { Backing::File(fm) } else { ANON };

                let fill_model = |model: &mut [Option<(Prot, PageBacking)>; N], lo: usize, pages: usize| {
                    for (idx, slot) in model[lo..lo + pages].iter_mut().enumerate() {
                        let pb = match backing {
                            Backing::Special { .. } | Backing::Device { .. } => {
                                unreachable!("model does not create special or device mappings")
                            }
                            Backing::Anonymous | Backing::SharedAnon { .. } => PageBacking::Anon,
                            Backing::File(f) => PageBacking::File {
                                open_id: f.open_id,
                                file_id: f.file_id,
                                offset: f.offset + idx as u64 * P,
                                shared: f.shared,
                                may_write: f.may_write,
                            },
                        };
                        *slot = Some((prot, pb));
                    }
                };

                match op {
                    // MAP_FIXED
                    0 | 1 => {
                        let res = map.map(MapPlace::Fixed(start), len, prot, backing);
                        if matches!(backing, Backing::File(f) if prot.write() && !f.may_write) {
                            assert_eq!(res, Err(VmError::Access));
                            outcomes[2] += 1;
                        } else {
                            let mapped = res.unwrap();
                            let want_unmapped = collect_removed(&mut model, lo, lo + pages as usize);
                            assert_eq!(mapped.unmapped, want_unmapped, "seed {seed} MAP_FIXED unmapped mismatch");
                            fill_model(&mut model, lo, pages as usize);
                            outcomes[if is_file { 1 } else { 0 }] += 1;
                        }
                    }
                    // MAP_FIXED_NOREPLACE
                    2 | 3 => {
                        let has_overlap = model[lo..lo + pages as usize].iter().any(Option::is_some);
                        let res = map.map(MapPlace::FixedNoReplace(start), len, prot, backing);
                        if matches!(backing, Backing::File(f) if prot.write() && !f.may_write) {
                            assert_eq!(res, Err(VmError::Access));
                            outcomes[2] += 1;
                        } else if has_overlap {
                            assert_eq!(res, Err(VmError::Exists));
                            outcomes[4] += 1;
                        } else {
                            assert_eq!(res.unwrap().start, start);
                            fill_model(&mut model, lo, pages as usize);
                            outcomes[3] += 1;
                        }
                    }
                    // Advisory Hint inside window when free
                    4 => {
                        let free = model[lo..lo + pages as usize].iter().all(Option::is_none);
                        if matches!(backing, Backing::File(f) if prot.write() && !f.may_write) {
                            assert_eq!(map.map(MapPlace::Hint(Some(start)), len, prot, backing), Err(VmError::Access));
                            outcomes[2] += 1;
                        } else if free {
                            let m = map.map(MapPlace::Hint(Some(start)), len, prot, backing).unwrap();
                            assert_eq!((m.start, m.end), (start, start + len));
                            fill_model(&mut model, lo, pages as usize);
                            outcomes[5] += 1;
                        }
                    }
                    // unmap
                    5 | 6 => {
                        let unmapped = map.unmap(start, len).unwrap();
                        let want_unmapped = collect_removed(&mut model, lo, lo + pages as usize);
                        assert_eq!(unmapped, want_unmapped, "seed {seed} unmap mismatch");
                        outcomes[6] += 1;
                    }
                    // protect (left-to-right semantics: first unmapped hole -> NoMem; first !may_write -> Access)
                    7..=9 => {
                        let mut expected = Ok(());
                        for slot in &model[lo..lo + pages as usize] {
                            match slot {
                                None => {
                                    expected = Err(VmError::NoMem);
                                    break;
                                }
                                Some((_, PageBacking::File { may_write: false, .. })) if prot.write() => {
                                    expected = Err(VmError::Access);
                                    break;
                                }
                                Some(_) => {}
                            }
                        }
                        let res = map.protect(start, len, prot);
                        assert_eq!(res, expected, "seed {seed} protect mismatch");
                        match res {
                            Ok(()) => {
                                for slot in &mut model[lo..lo + pages as usize] {
                                    let (_, pb) = slot.unwrap();
                                    *slot = Some((prot, pb));
                                }
                                outcomes[7] += 1;
                            }
                            Err(VmError::NoMem) => outcomes[8] += 1,
                            Err(VmError::Access) => outcomes[9] += 1,
                            Err(e) => panic!("unexpected protect err {e:?}"),
                        }
                    }
                    // brk
                    _ => {
                        let old_cur = brk.current();
                        let old_mapped_end = brk.mapped_end();
                        let target = BASE + rng.below(18 * P);
                        let change = brk.set(&mut map, target);
                        let new_page_end = align_up_page(target).unwrap();
                        if new_page_end > brk.limit() {
                            assert!(!change.succeeded && change.current == old_cur);
                            outcomes[12] += 1;
                        } else if new_page_end > old_mapped_end {
                            let m_lo = ((old_mapped_end - BASE) / P) as usize;
                            let m_hi = ((new_page_end - BASE) / P) as usize;
                            let blocked = model[m_lo..m_hi].iter().any(Option::is_some);
                            if blocked {
                                assert!(!change.succeeded && change.current == old_cur);
                                outcomes[12] += 1;
                            } else {
                                assert!(change.succeeded && change.current == target && change.unmapped.is_empty());
                                for slot in &mut model[m_lo..m_hi] {
                                    *slot = Some((RW, PageBacking::Anon));
                                }
                                outcomes[10] += 1;
                            }
                        } else if new_page_end < old_mapped_end {
                            let m_lo = ((new_page_end - BASE) / P) as usize;
                            let m_hi = ((old_mapped_end - BASE) / P) as usize;
                            let want_unmapped = collect_removed(&mut model, m_lo, m_hi);
                            assert!(change.succeeded && change.current == target);
                            assert_eq!(change.unmapped, want_unmapped);
                            outcomes[11] += 1;
                        } else {
                            assert!(change.succeeded && change.current == target && change.unmapped.is_empty());
                        }
                    }
                }
                check_model(&map, &model);
            }
        }
        assert!(outcomes.iter().all(|&n| n > 0), "outcomes {outcomes:?}");
    }

    #[test]
    fn rlimit_as_and_data_enforced_across_mmap_fixed_brk_and_mremap() {
        let mut map = VmaMap::new();
        // Stack VMA: counts only its committed extent toward RLIMIT_AS, not RLIMIT_DATA.
        let stack_bottom = USER_STACK_TOP - 4 * P;
        let stack = StackBounds::new(stack_bottom, stack_bottom);
        map.map_stack(stack_bottom, 4 * P, RW).unwrap();
        assert_eq!(map.total_bytes(stack), 4 * P);
        assert_eq!(map.data_bytes(), 0);

        // RLIMIT_AS: allows exact fit (stack 4P + 2P = 6P), refuses 7P.
        let as_limit = VmLimits { rlimit_as: 6 * P + 123, ..VmLimits::UNLIMITED };
        let m1 = map.map_with_limits(MapPlace::Hint(None), 2 * P, RW, ANON, as_limit, stack).unwrap();
        assert_eq!(map.total_bytes(stack), 6 * P);
        assert_eq!(map.data_bytes(), 2 * P);
        assert_eq!(
            map.map_with_limits(MapPlace::Hint(None), P, Prot::READ, ANON, as_limit, stack),
            Err(VmError::NoMem)
        );
        // MAP_FIXED_NOREPLACE past RLIMIT_AS -> NoMem (leaves map unchanged).
        assert_eq!(
            map.map_with_limits(MapPlace::FixedNoReplace(USER_MIN + 32 * P), P, Prot::READ, ANON, as_limit, stack),
            Err(VmError::NoMem)
        );
        // MAP_FIXED replacing an existing 2P mapping keeps total at 6P -> succeeds.
        let m1_rep = map.map_with_limits(MapPlace::Fixed(m1.start), 2 * P, Prot::READ, ANON, as_limit, stack).unwrap();
        assert_eq!(m1_rep.unmapped.len(), 1);
        assert_eq!(map.total_bytes(stack), 6 * P);
        assert_eq!(map.data_bytes(), 0);
        // MAP_FIXED replacing 2P of non-data mapping with 2P of data mapping subtracts
        // every replaced page (Linux `pglen - vms.nr_pages == 0`) -> allowed even under 1P RLIMIT_DATA.
        let tiny_data = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: P, rlimit_data_max: P };
        map.map_with_limits(MapPlace::Fixed(m1.start), 2 * P, RW, ANON, tiny_data, stack).unwrap();
        assert_eq!(map.data_bytes(), 2 * P);
        map.map_with_limits(MapPlace::Fixed(m1.start), 2 * P, Prot::READ, ANON, as_limit, stack).unwrap();
        assert_eq!(map.data_bytes(), 0);
        // MAP_FIXED extending 1P past the replaced range would reach 7P -> NoMem, map unchanged.
        assert_eq!(
            map.map_with_limits(MapPlace::Fixed(m1.start), 3 * P, Prot::READ, ANON, as_limit, stack),
            Err(VmError::NoMem)
        );
        assert_eq!(map.total_bytes(stack), 6 * P);

        // Partial-overlap MAP_FIXED: 4P VMA at BASE, Fixed(BASE + 2P, 4P) replaces 2P and adds 2P net.
        let partial_base = USER_MIN + 64 * P;
        map.map_with_limits(
            MapPlace::FixedNoReplace(partial_base),
            4 * P,
            Prot::READ,
            ANON,
            VmLimits::UNLIMITED,
            stack,
        )
        .unwrap();
        let before_partial = map.total_bytes(stack);
        // Limit = total + 1P refuses (net +2P > 1P); limit = total + 2P succeeds.
        let tight_partial = VmLimits { rlimit_as: before_partial + P, ..VmLimits::UNLIMITED };
        assert_eq!(
            map.map_with_limits(MapPlace::Fixed(partial_base + 2 * P), 4 * P, Prot::READ, ANON, tight_partial, stack),
            Err(VmError::NoMem)
        );
        assert_eq!(map.total_bytes(stack), before_partial);
        let fit_partial = VmLimits { rlimit_as: before_partial + 2 * P, ..VmLimits::UNLIMITED };
        map.map_with_limits(MapPlace::Fixed(partial_base + 2 * P), 4 * P, Prot::READ, ANON, fit_partial, stack)
            .unwrap();
        assert_eq!(map.total_bytes(stack), before_partial + 2 * P);

        // RLIMIT_DATA: counts private writable anon AND file-backed, excludes RO, PROT_NONE, shared, stack.
        let data_limit = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 3 * P, rlimit_data_max: 3 * P };
        let priv_file =
            Backing::File(FileMapping { open_id: 0, file_id: 1, offset: 0, shared: false, may_write: true });
        let shared_file =
            Backing::File(FileMapping { open_id: 0, file_id: 2, offset: 0, shared: true, may_write: true });
        let shared_anon = Backing::SharedAnon { object_id: 1, offset: 0 };
        // Private writable file mapping counts as data (2P).
        let pf = map.map_with_limits(MapPlace::Hint(None), 2 * P, RW, priv_file, data_limit, stack).unwrap();
        assert_eq!(map.data_bytes(), 2 * P);
        // Shared writable anon, shared writable file, and private read-only do NOT count as data.
        map.map_with_limits(MapPlace::Hint(None), 5 * P, RW, shared_anon, data_limit, stack).unwrap();
        map.map_with_limits(MapPlace::Hint(None), 5 * P, RW, shared_file, data_limit, stack).unwrap();
        map.map_with_limits(MapPlace::Hint(None), 5 * P, Prot::READ, priv_file, data_limit, stack).unwrap();
        map.map_with_limits(MapPlace::Hint(None), 5 * P, Prot::NONE, ANON, data_limit, stack).unwrap();
        assert_eq!(map.data_bytes(), 2 * P);
        // Adding 2P private writable anon would reach 4P > 3P -> refused (both Hint and FixedNoReplace); 1P reaches 3P -> allowed.
        assert_eq!(map.map_with_limits(MapPlace::Hint(None), 2 * P, RW, ANON, data_limit, stack), Err(VmError::NoMem));
        assert_eq!(
            map.map_with_limits(MapPlace::FixedNoReplace(USER_MIN + 128 * P), 2 * P, RW, ANON, data_limit, stack),
            Err(VmError::NoMem)
        );
        let pa = map.map_with_limits(MapPlace::Hint(None), P, RW, ANON, data_limit, stack).unwrap();
        assert_eq!(map.data_bytes(), 3 * P);
        // mremap growth helper refuses growing a data mapping past RLIMIT_DATA, allows non-data.
        let pf_vma = *map.find(pf.start).unwrap();
        assert_eq!(map.check_mremap_growth(data_limit, stack, &pf_vma, P), Err(VmError::NoMem));
        // Replacing existing 1P VMA `pa` while growing `pf` by 1P has net_add = 0 -> allowed.
        assert_eq!(map.check_expand(data_limit, stack, P, is_data_vma(&pf_vma), Some((pa.start, pa.end))), Ok(()));
        // Valgrind workaround: soft=0, hard=4P allows mmap up to 4P (current 3P + 1P), refuses 5P.
        let vg_limit = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 0, rlimit_data_max: 4 * P };
        assert_eq!(map.check_expand(vg_limit, stack, P, true, None), Ok(()));
        assert_eq!(map.check_expand(vg_limit, stack, 2 * P, true, None), Err(VmError::NoMem));
        // Soft=0, hard=0 refuses mmap of 1P.
        let zero_limit = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 0, rlimit_data_max: 0 };
        assert_eq!(map.check_expand(zero_limit, stack, P, true, None), Err(VmError::NoMem));

        // brk: Linux check_data_rlimit (`(brk - start_brk) + elf_data_len > rlim`) runs before
        // shrink/grow (no Valgrind zero-limit exemption; shrink staying above rlim still fails).
        let mut brk = Brk::with_limit(USER_MIN, USER_MIN + 16 * P).unwrap();
        assert!(!brk.set_with_limits(&mut map, USER_MIN + 1, vg_limit, stack).succeeded);
        let brk_ok_lim =
            VmLimits { rlimit_as: map.total_bytes(stack) + 2 * P, rlimit_data_cur: 5 * P, rlimit_data_max: 5 * P };
        let c1 = brk.set_with_limits(&mut map, USER_MIN + 2 * P, brk_ok_lim, stack);
        assert!(c1.succeeded && c1.current == USER_MIN + 2 * P);
        // Growing another page hits RLIMIT_AS -> unchanged.
        let c2 = brk.set_with_limits(&mut map, USER_MIN + 3 * P, brk_ok_lim, stack);
        assert!(!c2.succeeded && c2.current == USER_MIN + 2 * P);
        // Shrinking to USER_MIN + P under zero_limit still exceeds RLIMIT_DATA (P > 0) -> fails.
        let c_fail_shrink = brk.set_with_limits(&mut map, USER_MIN + P, zero_limit, stack);
        assert!(!c_fail_shrink.succeeded && c_fail_shrink.current == USER_MIN + 2 * P);
        // Shrinking to USER_MIN + P under exact 1P RLIMIT_DATA (P <= P) -> succeeds.
        let exact_1p = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: P, rlimit_data_max: P };
        let c3 = brk.set_with_limits(&mut map, USER_MIN + P, exact_1p, stack);
        assert!(c3.succeeded && c3.current == USER_MIN + P && c3.unmapped.len() == 1);
        // Shrinking all the way to initial under zero_limit (0 <= 0) -> succeeds.
        let c4 = brk.set_with_limits(&mut map, USER_MIN, zero_limit, stack);
        assert!(c4.succeeded && c4.current == USER_MIN && c4.unmapped.len() == 1);

        // Exact RLIMIT_DATA boundary on brk, including elf_data_len (`end_data - start_data`).
        let mut brk_elf = Brk::with_limit_and_data(USER_MIN, USER_MIN + 16 * P, P).unwrap();
        let mut brk_clean = VmaMap::new();
        let exact_2p = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 2 * P, rlimit_data_max: 2 * P };
        // elf_data_len = P -> brk can reach initial + P (used == 2P == rlim), not initial + P + 1.
        assert!(brk_elf.set_with_limits(&mut brk_clean, USER_MIN + P, exact_2p, stack).succeeded);
        assert!(!brk_elf.set_with_limits(&mut brk_clean, USER_MIN + P + 1, exact_2p, stack).succeeded);
        // Without elf_data_len: brk reaches exact 2P, fails at 2P + 1.
        let mut brk_plain = Brk::with_limit(USER_MIN, USER_MIN + 16 * P).unwrap();
        let mut brk_clean2 = VmaMap::new();
        assert!(brk_plain.set_with_limits(&mut brk_clean2, USER_MIN + 2 * P, exact_2p, stack).succeeded);
        assert!(!brk_plain.set_with_limits(&mut brk_clean2, USER_MIN + 2 * P + 1, exact_2p, stack).succeeded);
        assert_invariants(&map);
    }

    #[test]
    fn stack_reservation_charges_only_committed_pages_and_mprotect_enforces_rlimit_data() {
        let mut map = VmaMap::new();
        // 256 MiB stack reservation (unlimited RLIMIT_STACK), only 1 page committed.
        let res_bytes = 256 * 1024 * 1024;
        let stack_bottom = USER_STACK_TOP - res_bytes;
        let stack = StackBounds::new(stack_bottom, USER_STACK_TOP - P);
        map.map_stack(stack_bottom, res_bytes, RW).unwrap();
        assert_eq!(map.total_bytes(stack), P);
        assert_eq!(map.data_bytes(), 0);

        // Small RLIMIT_AS (4P) still permits mmap(2P) despite the 256 MiB stack reservation.
        let small_as = VmLimits { rlimit_as: 4 * P, ..VmLimits::UNLIMITED };
        let m = map.map_with_limits(MapPlace::Hint(None), 2 * P, Prot::READ, ANON, small_as, stack).unwrap();
        assert_eq!(map.total_bytes(stack), 3 * P);
        assert_eq!(
            map.map_with_limits(MapPlace::Hint(None), 2 * P, Prot::READ, ANON, small_as, stack),
            Err(VmError::NoMem)
        );
        // MAP_FIXED deep inside the uncommitted stack reservation does NOT replace committed
        // pages (overlap_bytes == 0), is charged in full (and as data if private writable),
        // and never merges with the surrounding stack reservation pieces.
        let deep = stack_bottom + 2 * P;
        let zero_headroom = VmLimits { rlimit_as: 3 * P, ..VmLimits::UNLIMITED };
        assert_eq!(map.map_with_limits(MapPlace::Fixed(deep), P, RW, ANON, zero_headroom, stack), Err(VmError::NoMem));
        map.map_with_limits(MapPlace::Fixed(deep), P, RW, ANON, small_as, stack).unwrap();
        assert_eq!(map.find(deep).unwrap().stack, StackRole::None);
        assert_eq!(map.find(stack_bottom).unwrap().stack, StackRole::Reservation);
        assert_eq!(map.find(deep + P).unwrap().stack, StackRole::Reservation);
        assert_eq!(map.total_bytes(stack), 4 * P);
        assert_eq!(map.data_bytes(), P);
        map.unmap(deep, P).unwrap();
        // Lowering stack committed mark by 2 pages raises total_bytes by 2 pages.
        let grown_stack = StackBounds::new(stack_bottom, USER_STACK_TOP - 3 * P);
        assert_eq!(map.total_bytes(grown_stack), 5 * P);
        map.unmap(m.start, 2 * P).unwrap();

        // mprotect: 64 MiB PROT_NONE private anon under 1 MiB RLIMIT_DATA -> mprotect(RW) = NoMem;
        // under unlimited RLIMIT_DATA -> Ok; mprotect does NOT check RLIMIT_AS even when RLIMIT_AS
        // is lowered below total_bytes.
        let mib = 1024 * 1024;
        let one_mib_data = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: mib, rlimit_data_max: mib };
        let big = map.map_with_limits(MapPlace::Hint(None), 64 * mib, Prot::NONE, ANON, one_mib_data, stack).unwrap();
        assert_eq!(map.data_bytes(), 0);
        assert_eq!(map.protect_with_limits(big.start, 64 * mib, RW, one_mib_data, stack), Err(VmError::NoMem));
        assert_eq!(map.find(big.start).unwrap().prot, Prot::NONE);
        // Upgrading only 1 MiB fits RLIMIT_DATA; upgrading 1 MiB + 1 page fails.
        assert_eq!(map.protect_with_limits(big.start, mib + P, RW, one_mib_data, stack), Err(VmError::NoMem));
        // Even with RLIMIT_AS lowered well below current total_bytes (64 MiB), mprotect RW
        // within RLIMIT_DATA succeeds (proves mprotect does not check RLIMIT_AS).
        let low_as_ok_data = VmLimits { rlimit_as: P, rlimit_data_cur: mib, rlimit_data_max: mib };
        assert_eq!(map.protect_with_limits(big.start, mib, RW, low_as_ok_data, stack), Ok(()));
        assert_eq!(map.data_bytes(), mib);
        // Re-protecting an already-writable data range charges 0 additional data pages.
        assert_eq!(map.protect_with_limits(big.start, mib, RW | Prot::EXEC, low_as_ok_data, stack), Ok(()));
        // Under unlimited RLIMIT_DATA (even with RLIMIT_AS == P), upgrading all 64 MiB succeeds.
        let low_as_unlim_data = VmLimits { rlimit_as: P, ..VmLimits::UNLIMITED };
        assert_eq!(map.protect_with_limits(big.start, 64 * mib, RW, low_as_unlim_data, stack), Ok(()));
        assert_eq!(map.data_bytes(), 64 * mib);
        assert_invariants(&map);
    }

    #[test]
    fn stack_growth_charges_only_reservation_pieces() {
        let bottom = USER_STACK_TOP - 32 * P;
        let committed = USER_STACK_TOP - 8 * P;
        let stack = StackBounds::new(bottom, committed);

        let check = |map: &VmaMap, new_committed: u64, want: u64| {
            assert_invariants(map);
            let before = map.total_bytes(stack);
            let after = map.total_bytes(StackBounds::new(stack.bottom, new_committed));
            let grow = map.stack_growth_bytes(stack, new_committed);
            assert_eq!(grow, want);
            assert_eq!(grow, after - before);
            let exact = VmLimits { rlimit_as: before + grow, ..VmLimits::UNLIMITED };
            assert_eq!(map.check_expand(exact, stack, grow, false, None), Ok(()));
            if grow > 0 {
                let under = VmLimits { rlimit_as: before + grow - P, ..VmLimits::UNLIMITED };
                assert_eq!(map.check_expand(under, stack, grow, false, None), Err(VmError::NoMem));
            }
        };

        // 1. Plain reservation: no-op at/above committed, exact delta below.
        let mut plain = VmaMap::new();
        plain.map_stack(bottom, 32 * P, RW).unwrap();
        assert_eq!(plain.stack_growth_bytes(stack, committed + P), 0);
        check(&plain, committed, 0);
        check(&plain, committed - 3 * P, 3 * P);
        check(&plain, bottom, 24 * P);

        // 2. Reservation split by `protect` inside the span: every piece stays
        //    `StackRole::Reservation`, so faulting at `committed - 6P` charges all 6P.
        let mut with_protect = plain.clone();
        with_protect.protect(committed - 4 * P, 2 * P, Prot::READ).unwrap();
        assert_eq!(with_protect.find(committed - 4 * P).unwrap().stack, StackRole::Reservation);
        assert_eq!(with_protect.find(committed - 4 * P).unwrap().prot, Prot::READ);
        check(&with_protect, committed - 6 * P, 6 * P);

        // 3. A `Moved` VMA in the span (committed stack page moved right below `committed`):
        //    growing 1 page past it charges 1P, not 2P.
        let mut with_moved = plain.clone();
        with_moved.remap_to(committed, P, committed - P, P, stack).unwrap();
        assert_eq!(with_moved.find(committed - P).unwrap().stack, StackRole::Moved);
        check(&with_moved, committed - 2 * P, P);
        check(&with_moved, committed - 5 * P, 4 * P);

        // 4. A `MAP_FIXED` non-stack VMA (`StackRole::None`) in the span:
        //    already charged in `total_bytes`, excluded from growth.
        let mut with_fixed = plain.clone();
        with_fixed.map_fixed(committed - 3 * P, 2 * P, RW).unwrap();
        assert_eq!(with_fixed.find(committed - 3 * P).unwrap().stack, StackRole::None);
        check(&with_fixed, committed - 4 * P, 2 * P);
        check(&with_fixed, committed - 6 * P, 4 * P);

        // 5. An unmapped hole in the span: nothing mapped there, excluded from growth.
        let mut with_hole = plain.clone();
        with_hole.unmap(committed - 4 * P, 2 * P).unwrap();
        assert!(with_hole.find(committed - 4 * P).is_none());
        check(&with_hole, committed - 5 * P, 3 * P);

        // 6. Combined: `Moved` VMA, `MAP_FIXED` non-stack VMA, and hole in the span,
        //    with a reservation piece straddling `committed`.
        //    Layout below `committed` (`c`, with `bottom = c - 24P`):
        //      [c - 2P, c)      : 2P Reservation
        //      [c - 3P, c - 2P) : 1P Moved
        //      [c - 5P, c - 3P) : 2P Reservation
        //      [c - 7P, c - 5P) : 2P None (MAP_FIXED)
        //      [c - 9P, c - 7P) : 2P Reservation
        //      [c - 12P, c - 9P): 3P hole
        //      [bottom, c - 12P): 12P Reservation
        let mut combined = plain.clone();
        combined.remap_to(committed + 2 * P, P, committed - 3 * P, P, stack).unwrap(); // 1P Moved
        combined.map_fixed(committed - 7 * P, 2 * P, Prot::READ).unwrap(); // 2P None
        combined.unmap(committed - 12 * P, 3 * P).unwrap(); // 3P hole
        assert_eq!(combined.find(committed - 3 * P).unwrap().stack, StackRole::Moved);
        assert_eq!(combined.find(committed - 7 * P).unwrap().stack, StackRole::None);
        assert!(combined.find(committed - 12 * P).is_none());
        assert_eq!(combined.find(bottom).unwrap().stack, StackRole::Reservation);
        // `new_committed` inside the `Moved` VMA (`c - 3P`): only [c - 2P, c) is Reservation -> 2P.
        check(&combined, committed - 3 * P, 2 * P);
        // `new_committed` inside the non-stack VMA (`c - 6P`): [c - 5P, c - 3P) (2P) + [c - 2P, c) (2P) -> 4P.
        check(&combined, committed - 6 * P, 4 * P);
        // `new_committed` inside the hole (`c - 11P`): [c - 9P, c - 7P) (2P) + [c - 5P, c - 3P) (2P) + [c - 2P, c) (2P) -> 6P.
        check(&combined, committed - 11 * P, 6 * P);
        // Fault in the lowest piece, strictly above `bottom` (lowest piece straddles `new_committed`):
        // span = 23P, obstacles = 1P Moved + 2P None + 3P hole = 6P -> 17P reservation growth.
        check(&combined, bottom + P, 17 * P);
        // Fault at the very bottom of the lowest piece: span = 24P, obstacles = 6P -> 18P growth.
        check(&combined, bottom, 18 * P);
    }
}

#[cfg(test)]
mod special_tests {
    use super::*;
    #[test]
    fn special_backings_never_merge_and_keep_split_offsets() {
        let a = USER_MIN + 16 * PAGE_SIZE;
        for kind in [SpecialKind::Vvar, SpecialKind::Vdso] {
            let mut map = VmaMap::new();
            let backing = Backing::Special { kind, offset: 0 };
            map.map(MapPlace::FixedNoReplace(a), 3 * PAGE_SIZE, Prot::READ, backing).unwrap();
            map.map(
                MapPlace::FixedNoReplace(a + 3 * PAGE_SIZE),
                PAGE_SIZE,
                Prot::READ,
                Backing::Special { kind, offset: 3 * PAGE_SIZE },
            )
            .unwrap();
            assert_eq!(map.iter().count(), 2);
            map.unmap(a + PAGE_SIZE, PAGE_SIZE).unwrap();
            assert_eq!(map.find(a + 2 * PAGE_SIZE).unwrap().backing, Backing::Special { kind, offset: 2 * PAGE_SIZE });
            assert_eq!(backing.advance(u64::MAX).unwrap().advance(1), None);
            assert!(!backing.is_shared());
        }
    }
    #[test]
    fn special_permissions_and_remaps_are_refused_without_changes() {
        let a = USER_MIN + 16 * PAGE_SIZE;
        for kind in [SpecialKind::Vvar, SpecialKind::Vdso] {
            let mut map = VmaMap::new();
            let backing = Backing::Special { kind, offset: 0 };
            assert_eq!(map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::WRITE, backing), Err(VmError::Access));
            assert_eq!(
                map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ, Backing::Special { kind, offset: 1 }),
                Err(VmError::Misaligned)
            );
            if kind == SpecialKind::Vvar {
                assert_eq!(
                    map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ | Prot::EXEC, backing),
                    Err(VmError::Access)
                );
            }
            map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ, backing).unwrap();
            let before = *map.find(a).unwrap();
            assert_eq!(map.protect(a, PAGE_SIZE, Prot::WRITE), Err(VmError::Access));
            assert_eq!(*map.find(a).unwrap(), before);
            assert_eq!(
                map.protect(a, PAGE_SIZE, Prot::READ | Prot::EXEC),
                if kind == SpecialKind::Vvar { Err(VmError::Access) } else { Ok(()) }
            );
            if kind == SpecialKind::Vvar {
                assert_eq!(*map.find(a).unwrap(), before);
            }
            let before = *map.find(a).unwrap();
            for dest in [a, a + 4 * PAGE_SIZE] {
                assert_eq!(map.remap_to(a, PAGE_SIZE, dest, PAGE_SIZE, StackBounds::EMPTY), Err(VmError::InvalidRange));
                assert_eq!(*map.find(a).unwrap(), before);
            }
        }
    }
}

#[cfg(test)]
mod device_tests {
    use super::*;

    const P: u64 = PAGE_SIZE;
    const RW: Prot = Prot::READ.union(Prot::WRITE);

    #[test]
    fn device_backings_properties_and_never_merge() {
        let base = USER_MIN + 32 * P;
        for kind in [DeviceKind::Bar, DeviceKind::DmaBlock, DeviceKind::MsixShadow] {
            assert_eq!(kind.is_uncached(), kind == DeviceKind::Bar);
            let mut map = VmaMap::new();
            let b0 = Backing::Device { object: 7, kind, offset: 0 };
            let b1 = Backing::Device { object: 7, kind, offset: 2 * P };
            assert!(b0.is_shared());
            assert!(b0.is_device());
            assert!(!b0.allows_discard());
            assert_eq!(b0.offset(), Some(0));
            assert_eq!(b0.advance(2 * P), Some(b1));
            assert_eq!(b0.advance(u64::MAX).unwrap().advance(1), None);
            assert!(!is_data_mapping(RW, b0, StackRole::None));

            let mut aliases = VmaMap::new();
            for addr in [base, base + P] {
                aliases.map(MapPlace::Fixed(addr), P, RW, b0).unwrap();
            }
            assert_eq!(aliases.len(), 2);
            assert_eq!(aliases.find(base + P).unwrap().start, base + P);
            assert_eq!(aliases.find(base + P).unwrap().backing, b0);

            // Contiguous adjacent device VMAs for the exact same object never merge.
            map.map(MapPlace::FixedNoReplace(base), 2 * P, RW, b0).unwrap();
            map.map(MapPlace::FixedNoReplace(base + 2 * P), 2 * P, RW, b1).unwrap();
            assert_eq!(map.len(), 2);
            assert!(!map.find(base).unwrap().can_merge_with(map.find(base + 2 * P).unwrap()));

            // Partial mprotect splits into 3 pieces, advancing offsets, and restoring RW never re-merges.
            map.protect(base + P, P, Prot::READ).unwrap();
            assert_eq!(map.len(), 3);
            assert_eq!(map.find(base).unwrap().backing, Backing::Device { object: 7, kind, offset: 0 });
            assert_eq!(map.find(base + P).unwrap().backing, Backing::Device { object: 7, kind, offset: P });
            assert_eq!(map.find(base + 2 * P).unwrap().backing, Backing::Device { object: 7, kind, offset: 2 * P });
            map.protect(base + P, P, Prot::NONE).unwrap();
            assert_eq!(map.find(base + P).unwrap().prot, Prot::NONE);
            map.protect(base + P, P, RW).unwrap();
            assert_eq!(map.find(base + P).unwrap().prot, RW);
            assert_eq!(map.len(), 3, "restoring prot must never merge device VMAs");
        }
    }

    #[test]
    fn device_refusals_mprotect_exec_mremap_and_alignment() {
        let base = USER_MIN + 64 * P;
        for kind in [DeviceKind::Bar, DeviceKind::DmaBlock, DeviceKind::MsixShadow] {
            let mut map = VmaMap::new();
            let backing = Backing::Device { object: 11, kind, offset: P };

            // EXEC refused at map time; misaligned or overflowing offset refused.
            for exec_prot in [Prot::EXEC, Prot::READ | Prot::EXEC, Prot::ALL] {
                assert_eq!(map.map(MapPlace::Fixed(base), 2 * P, exec_prot, backing), Err(VmError::Access));
            }
            assert_eq!(
                map.map(MapPlace::Fixed(base), P, RW, Backing::Device { object: 11, kind, offset: 1 }),
                Err(VmError::Misaligned)
            );
            assert_eq!(
                map.map(
                    MapPlace::Fixed(base),
                    2 * P,
                    RW,
                    Backing::Device { object: 11, kind, offset: u64::MAX - P + 1 }
                ),
                Err(VmError::InvalidRange)
            );
            assert!(map.is_empty());

            // Valid map succeeds; mprotect adding EXEC is refused atomically.
            map.map(MapPlace::Fixed(base), 3 * P, RW, backing).unwrap();
            let before = map.clone();
            for exec_prot in [Prot::EXEC, Prot::READ | Prot::EXEC, Prot::ALL] {
                assert_eq!(map.protect(base + P, P, exec_prot), Err(VmError::Access));
                assert_eq!(map, before);
            }

            // Every mremap shape (in-place, move, shrink, grow, zero-len) is refused atomically.
            for (old_len, dest, new_len) in [
                (3 * P, base, 3 * P),
                (3 * P, base, 2 * P),
                (3 * P, base, 4 * P),
                (3 * P, base + 8 * P, 3 * P),
                (0, base + 8 * P, P),
            ] {
                assert_eq!(
                    map.validate_remap(base, old_len, dest, new_len, StackBounds::EMPTY),
                    Err(VmError::InvalidRange)
                );
                assert_eq!(map.remap_to(base, old_len, dest, new_len, StackBounds::EMPTY), Err(VmError::InvalidRange));
                assert_eq!(
                    map.remap_in_place(base, old_len, dest, new_len, StackBounds::EMPTY),
                    Err(VmError::InvalidRange)
                );
                assert_eq!(map, before);
            }
        }
    }

    #[test]
    fn device_protection_ceiling_and_holes_follow_address_order() {
        let mut map = VmaMap::new();
        let base = USER_MIN + P;
        let dev = Backing::Device { object: 1, kind: DeviceKind::MsixShadow, offset: 0 };
        map.map(MapPlace::Fixed(base), P, Prot::READ, dev).unwrap();
        let before = map.clone();
        for (start, error) in [(base, VmError::Access), (base - P, VmError::NoMem)] {
            assert_eq!(
                map.protect_with_limits_if(start, 2 * P, RW, VmLimits::UNLIMITED, StackBounds::EMPTY, |v| !v
                    .backing
                    .is_device()),
                Err(error)
            );
            assert_eq!(map, before);
        }

        let allows = |v: &Vma| !v.backing.is_device();
        map.map(MapPlace::Fixed(USER_MAX - P), P, Prot::READ, dev).unwrap();
        assert_eq!(
            map.protect_with_limits_if(USER_MAX - P, 2 * P, RW, VmLimits::UNLIMITED, StackBounds::EMPTY, allows),
            Err(VmError::Access)
        );
        map.map(MapPlace::Fixed(base - P), P, Prot::READ, Backing::Anonymous).unwrap();
        let before = map.clone();
        let exhausted = VmLimits { rlimit_data_cur: 0, rlimit_data_max: 0, ..VmLimits::UNLIMITED };
        for (limits, error) in [(exhausted, VmError::NoMem), (VmLimits::UNLIMITED, VmError::Access)] {
            assert_eq!(map.protect_with_limits_if(base - P, 2 * P, RW, limits, StackBounds::EMPTY, allows), Err(error));
            assert_eq!(map, before);
        }
    }

    #[test]
    fn device_map_preparation_precedes_fixed_displacement() {
        let mut map = VmaMap::new();
        let dev = Backing::Device { object: 1, kind: DeviceKind::DmaBlock, offset: 0 };
        map.map(MapPlace::Fixed(USER_MIN), P, RW, Backing::Anonymous).unwrap();
        let before = map.clone();
        assert_eq!(
            map.map_with_limits_prepared(
                MapPlace::Fixed(USER_MIN),
                P + 1,
                RW,
                dev,
                VmLimits::UNLIMITED,
                StackBounds::EMPTY,
                |start, end| {
                    assert_eq!((start, end), (USER_MIN, USER_MIN + 2 * P));
                    Err(VmError::NoMem)
                }
            ),
            Err(VmError::NoMem)
        );
        assert_eq!(map, before);
    }

    #[test]
    fn device_lock_skips_only_the_device_and_rejects_combined_flags() {
        let mut map = VmaMap::new();
        let base = USER_MIN;
        map.map_anon(MapPlace::Fixed(base), 3 * P, RW).unwrap();
        let dev = Backing::Device { object: 42, kind: DeviceKind::Bar, offset: 0 };
        map.map(MapPlace::Fixed(base + P), P, RW, dev).unwrap();
        let before = map.clone();
        for mask in [VmaFlags::NONE, VmaFlags::DONTFORK.with(VmaFlags::LOCKED, true)] {
            assert_eq!(map.set_flag(base + P, P, mask, true), Err(VmError::InvalidRange));
            assert_eq!(map, before);
            assert_eq!(map.locked_bytes(), 0);
        }
        map.set_flag(base, 3 * P, VmaFlags::LOCKED, true).unwrap();
        assert_eq!(map.locked_bytes(), 2 * P);
        assert!(map.find(base).unwrap().flags.contains(VmaFlags::LOCKED));
        assert_eq!(map.find(base + P).unwrap().flags, VmaFlags::NONE);
        assert!(map.find(base + 2 * P).unwrap().flags.contains(VmaFlags::LOCKED));
        map.set_flag(base, 3 * P, VmaFlags::LOCKED, false).unwrap();
        assert_eq!(map, before);
    }

    #[test]
    fn device_partial_unmap_mlock_skip_and_fork_preserve_offsets() {
        let base = USER_MIN + 96 * P;
        let mut map = VmaMap::new();
        let dev = Backing::Device { object: 42, kind: DeviceKind::Bar, offset: P };
        map.map_anon(MapPlace::FixedNoReplace(base), P, RW).unwrap();
        map.map(MapPlace::FixedNoReplace(base + P), 3 * P, RW, dev).unwrap();

        // Locking across anon + device locks only anon, skips device without splitting, and counts only anon.
        map.set_flag(base, 4 * P, VmaFlags::LOCKED, true).unwrap();
        assert_eq!(map.locked_bytes(), P);
        assert!(map.find(base).unwrap().flags.contains(VmaFlags::LOCKED));
        assert!(!map.find(base + P).unwrap().flags.contains(VmaFlags::LOCKED));
        assert_eq!(map.find(base + P).unwrap().len(), 3 * P);
        // Partial lock inside device VMA does not split it; hole still returns NoMem.
        map.set_flag(base + 2 * P, P, VmaFlags::LOCKED, true).unwrap();
        assert_eq!(map.find(base + P).unwrap().len(), 3 * P);
        assert_eq!(map.locked_bytes(), P);
        assert_eq!(map.set_flag(base + P, 4 * P, VmaFlags::LOCKED, true), Err(VmError::NoMem));

        // Partial unmap of middle page splits into left (offset P) and right (offset 3P).
        let removed = map.unmap(base + 2 * P, P).unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].backing, Backing::Device { object: 42, kind: DeviceKind::Bar, offset: 2 * P });
        assert_eq!(map.find(base + P).unwrap().end, base + 2 * P);
        assert_eq!(
            map.find(base + P).unwrap().backing,
            Backing::Device { object: 42, kind: DeviceKind::Bar, offset: P }
        );
        assert!(map.find(base + 2 * P).is_none());
        assert_eq!(map.find(base + 3 * P).unwrap().start, base + 3 * P);
        assert_eq!(
            map.find(base + 3 * P).unwrap().backing,
            Backing::Device { object: 42, kind: DeviceKind::Bar, offset: 3 * P }
        );

        // fork_map copies device VMAs (unless DONTFORK) and clears LOCKED on anon.
        map.set_flag(base + 3 * P, P, VmaFlags::DONTFORK, true).unwrap();
        let child = map.fork_map();
        assert_eq!(child.locked_bytes(), 0);
        assert_eq!(
            child.find(base + P).unwrap().backing,
            Backing::Device { object: 42, kind: DeviceKind::Bar, offset: P }
        );
        assert!(child.find(base + 3 * P).is_none());
    }
}
