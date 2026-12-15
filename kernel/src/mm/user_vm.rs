//! Per-process user address spaces (`AddressSpace`), ELF64 segment loading,
//! anonymous and file-backed VM operations (`mmap`/`munmap`/`mprotect`/`brk`),
//! demand paging (zero-fill, the page cache's pages, copy-on-write), and safe
//! teardown.
//!
//! See `docs/ARCHITECTURE.md` §5 ("Per-process address spaces and user VM")
//! and §8 ("Static ELF64 loader and initial stack").

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
#[cfg(feature = "ktest")]
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use lumen_elf::loader::{ElfLoadError, LoadedElf, MappedRange, PageAction, Perm};
use lumen_elf::stack::{AuxvInfo, InitialStack, StackBuildError, build_initial_stack};
use lumen_mm::paging::{Attrs, Cache, MapError as PagingMapError, WalkEnd};
use lumen_mm::{FRAME_SIZE, PhysFrame, VirtAddr};
use lumen_proc::budget::{LeafReservation, MemBudget, PageCharges, Reservation};
use lumen_trace::kind::FaultOutcome;
pub use lumen_trace::kind::Resolution;
use lumen_vfs::{AccessMode, DevId, Ino, OpenFile, OpenGuard, VfsError, VfsInode, VfsLock};
use lumen_vm::maps::ImageRange;
use lumen_vm::{
    Backing, Brk, DeviceKind, FileMapping, MMAP_TOP, MapPlace, PAGE_SIZE, Prot, SpecialKind, StackBounds, USER_MAX,
    USER_MIN, USER_STACK_TOP, VmError, VmLimits, Vma, VmaFlags, VmaMap, is_data_vma, vma_charged_len,
};

const _: () = assert!(lumen_elf::stack::USER_STACK_TOP == lumen_vm::USER_STACK_TOP);

use super::tlb::{self, Shoot};
use super::{frame, paging};
use crate::arch;
use crate::linux::{errno, general};
use crate::sync::{SleepMutex, SpinLock};
use crate::vfs::page_cache::{self, CachePage, WritableMap};
use crate::vfs::{MappedPage, mmap_page};

// The initial user stack's size and bottom live in `lumen_vm`, next to
// `USER_STACK_TOP`. USER_STACK_BOTTOM is only the default: maps labels
// each address space's [stack_bottom, USER_STACK_TOP) as `[stack]`.
use lumen_vm::USER_STACK_BOTTOM;

#[derive(Debug)]
enum MapError {
    OutOfMemory,
    Budget,
    Paging(PagingMapError),
}
impl From<PagingMapError> for MapError {
    fn from(error: PagingMapError) -> Self {
        if error == PagingMapError::OutOfMemory { Self::OutOfMemory } else { Self::Paging(error) }
    }
}

const _: () = {
    assert!(FRAME_SIZE == PAGE_SIZE);
    assert!(USER_STACK_BOTTOM > USER_MIN + PAGE_SIZE);
    assert!(USER_STACK_TOP < USER_MAX);
};

/// Result of loading a static ELF64 program into an [`AddressSpace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedProgram {
    /// Entry-point user virtual address (`load_bias + e_entry`).
    pub entry: u64,
    /// Initial 16-byte-aligned user stack pointer pointing at `argc`.
    pub rsp: u64,
    /// Initial page-aligned program break above the highest `PT_LOAD` segment.
    pub initial_brk: u64,
}

impl LoadedProgram {
    /// argc, argv pointers + NULL, envp pointers + NULL precede the auxv pairs.
    pub(crate) fn aux_start(&self, argc: usize, envc: usize) -> u64 {
        self.rsp + ((argc + envc + 3) * 8) as u64
    }
}

/// One ELF image to map: its header plan, the source to stream, and
/// its optional file identity, which names the image's `/proc/<pid>/maps` lines.
/// PT_INTERP contents must separately pass `validate_interp` before loading
/// an interpreter.
#[derive(Clone, Copy)]
pub struct ElfImage<'a> {
    pub plan: &'a LoadedElf,
    pub source: &'a ImageSource<'a>,
    pub file: Option<&'a ImageFile>,
}

/// Open reference held on an executable or interpreter across `execve` /
/// `linux` loading and while any address space runs the loaded image. Emits
/// `IN_CLOSE_NOWRITE` and runs inotify's last-open cleanup when the last
/// reference drops (at process exit or replacement `execve`).
pub struct ExecGuard {
    guard: OpenGuard,
    watch_parent: Option<lumen_vfs::WatchParent>,
}

impl ExecGuard {
    /// Wrap a validated executable open reference.
    pub fn new(guard: OpenGuard, watch_parent: Option<lumen_vfs::WatchParent>) -> Self {
        Self { guard, watch_parent }
    }

    /// Borrow the guarded executable inode.
    pub fn inode(&self) -> &Arc<dyn VfsInode> {
        self.guard.inode()
    }

    pub fn location(&self) -> Option<lumen_vfs::Path> {
        self.guard.path()
    }

    /// Emit `IN_ACCESS` for this executable file (must hold no Lock 1–9b).
    pub fn notify_access(&self) {
        crate::vfs::inotify::notify_open_inode(
            self.guard.inode(),
            self.watch_parent.as_ref(),
            lumen_inotify::IN_ACCESS,
            true,
        );
    }
}

impl Drop for ExecGuard {
    fn drop(&mut self) {
        crate::vfs::inotify::notify_open_inode(
            self.guard.inode(),
            self.watch_parent.as_ref(),
            lumen_inotify::IN_CLOSE_NOWRITE,
            true,
        );
        crate::vfs::inotify::release_open(&self.guard);
    }
}

/// An executable file held open, or bytes supplied by a boot module/test image.
pub enum ImageSource<'a> {
    File(Arc<ExecGuard>),
    Bytes(alloc::borrow::Cow<'a, [u8]>),
}

impl ImageSource<'_> {
    pub fn location(&self) -> Option<lumen_vfs::Path> {
        match self {
            Self::File(file) => file.location(),
            Self::Bytes(_) => None,
        }
    }

    /// Emit `IN_ACCESS` for a file-backed image source (no-op for in-memory bytes).
    pub fn notify_access(&self) {
        if let Self::File(file) = self {
            file.notify_access();
        }
    }

    /// The current source length; files may shrink after this snapshot.
    pub fn len(&self) -> Result<u64, VfsError> {
        match self {
            Self::File(file) => Ok(file.inode().stat()?.size),
            Self::Bytes(bytes) => Ok(bytes.len() as u64),
        }
    }

    /// Read the entire requested range, returning EIO on a short read.
    pub fn read_exact(&self, offset: u64, bytes: &mut [u8]) -> Result<(), VfsError> {
        match self {
            Self::File(file) => {
                if file.inode().read_at(offset, bytes)? != bytes.len() {
                    return Err(VfsError::Io);
                }
            }
            Self::Bytes(source) => copy_image_bytes(source, offset, bytes)?,
        }
        Ok(())
    }
}

fn copy_image_bytes(source: &[u8], offset: u64, bytes: &mut [u8]) -> Result<(), VfsError> {
    let end = offset.checked_add(bytes.len() as u64).ok_or(VfsError::Io)?;
    let from = source.get(offset as usize..end as usize).ok_or(VfsError::Io)?;
    bytes.copy_from_slice(from);
    Ok(())
}

/// Which parts of a program's layout collide ([`UserVmError::Layout`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutClash {
    /// The main image reaches the user stack or its guard page.
    MainOnStack,
    /// The interpreter is not wholly below the user stack's guard page.
    InterpNotBelowStack,
    /// The main image and its interpreter overlap.
    ImagesOverlap,
    /// An image overlaps the reserved vDSO range.
    VdsoOverlap,
}

impl fmt::Display for LayoutClash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LayoutClash::MainOnStack => "the binary reaches the user stack or its guard page",
            LayoutClash::InterpNotBelowStack => "the interpreter is not below the user stack's guard page",
            LayoutClash::VdsoOverlap => "the image overlaps the vDSO",
            LayoutClash::ImagesOverlap => "the binary and its interpreter overlap",
        })
    }
}

#[cfg(feature = "ktest")]
static FAULT_FAILURES: crate::sync::SpinLock<(u64, usize)> = crate::sync::SpinLock::new((0, 0));

/// Policy for demand downward stack growth during a page fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackGrowth {
    /// Permit downward growth of a [`lumen_vm::StackRole::Reservation`] VMA up to the
    /// faulting process's soft `RLIMIT_AS` (`u64::MAX` for unlimited).
    Allow { rlimit_as: u64 },
    /// Disallow stack growth (Linux GUP paths: `fault_in_writable`,
    /// `MADV_POPULATE_*`).
    Deny,
}

/// Outcome of [`AddressSpace::handle_page_fault_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultResult {
    /// Fault was resolved by demand-paging (or spurious TLB refresh); retry.
    /// Carries the resolved [`Resolution`] for X-ray tracing (M11, X).
    Resolved(Resolution),
    /// Access violated VMA permissions, hit `PROT_NONE`, or hit an unmapped address.
    Invalid,
    /// Valid demand-paging fault, but physical memory is exhausted.
    OutOfMemory,
    /// The address space's sandbox refused a resident-page reservation.
    BudgetExceeded,
    /// A file-backed page that can't be had: wholly past the file's end, its
    /// disk read failed (`ext4` logs that, naming the device, inode and
    /// page), or the page cache refused it for any other reason than a
    /// missing frame (a quota or the `ext4` hard limit, `NoSpc`; an unlinked
    /// inode, `NoEnt`; a `WARN` once per streak for a ring-3 fault, from
    /// `file_page`). A ring-3
    /// fault ends the process with `UserExit::BusError` (`SIGBUS` from M8);
    /// a kernel user copy fails with `-EFAULT`.
    BusError,
    /// A file fault encountered a closed snapshot gate while holding Lock 1;
    /// Lock 1 was released and this thread waited for the gate to reopen (or
    /// returned early on `SIGKILL`). Every caller checks
    /// `sched::current_fatal_pending()` and repeats the fault (like Linux's
    /// `VM_FAULT_RETRY`; #655).
    Retry,
}

/// Fatal signal became pending while [`AddressSpace::handle_page_fault_retrying`]
/// waited at a closed snapshot gate (#655).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Killed;

/// Outcome of [`AddressSpace::handle_page_fault_retrying`]: every non-`Retry`
/// variant of [`FaultResult`] (#655).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetriedFault {
    Resolved(Resolution),
    Invalid,
    OutOfMemory,
    BudgetExceeded,
    BusError,
}

impl FaultResult {
    pub const fn is_out_of_memory(self) -> bool {
        matches!(self, Self::OutOfMemory | Self::BudgetExceeded)
    }

    /// Whether the fault was resolved and the faulting instruction can retry.
    pub const fn is_resolved(self) -> bool {
        matches!(self, Self::Resolved(_))
    }

    /// Canonical [`FaultOutcome`] for `PAGE_FAULT` trace events and counters.
    pub const fn outcome(self) -> FaultOutcome {
        match self {
            Self::Resolved(r) => r.outcome(),
            Self::Invalid => FaultOutcome::Segv,
            Self::BusError => FaultOutcome::Bus,
            Self::OutOfMemory | Self::BudgetExceeded => FaultOutcome::Oom,
            Self::Retry => FaultOutcome::Spurious,
        }
    }
}

/// Error returned by [`AddressSpace`] construction, ELF loading, or VM calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVmError {
    OutOfMemory,
    LockedLimit,
    LockPermission,
    Elf(ElfLoadError),
    Stack(StackBuildError),
    /// The program's images and stack collide (`EEXIST`, as Linux's
    /// `MAP_FIXED_NOREPLACE` ELF mappings).
    Layout(LayoutClash),
    Vm(VmError),
    InvalidArg,
    /// `mmap` of a file with no pages to map: anything but a regular `ext4`
    /// or `tmpfs` file.
    NoDev,
    /// `mmap` refused by a file seal (`-EPERM`).
    Permission,
    ImageRead(VfsError),
}

impl From<ElfLoadError> for UserVmError {
    fn from(error: ElfLoadError) -> Self {
        if error == ElfLoadError::NoMemory { Self::OutOfMemory } else { Self::Elf(error) }
    }
}

impl UserVmError {
    /// Corresponding Linux `errno` value for syscall returns.
    pub const fn to_errno(self) -> u32 {
        match self {
            UserVmError::OutOfMemory | UserVmError::Vm(VmError::NoMem) => errno::ENOMEM,
            UserVmError::Vm(VmError::Exists) | UserVmError::Layout(_) => errno::EEXIST,
            UserVmError::Vm(VmError::Access) => errno::EACCES,
            UserVmError::Vm(VmError::Misaligned | VmError::InvalidRange) | UserVmError::InvalidArg => errno::EINVAL,
            UserVmError::Elf(_) => errno::ENOEXEC,
            UserVmError::Stack(_) => errno::E2BIG,
            UserVmError::NoDev => errno::ENODEV,
            UserVmError::LockedLimit => errno::EAGAIN,
            UserVmError::LockPermission | UserVmError::Permission => errno::EPERM,
            UserVmError::ImageRead(e) => e.to_errno(),
        }
    }

    /// Linux `mprotect(2)` `errno` mapping: out-of-range `[addr, addr + len)`
    /// (`VmError::InvalidRange`) returns `ENOMEM`, while misaligned `addr`
    /// remains `EINVAL`.
    pub const fn to_mprotect_errno(self) -> u32 {
        match self {
            UserVmError::Vm(VmError::InvalidRange) => errno::ENOMEM,
            other => other.to_errno(),
        }
    }
}

impl From<VmError> for UserVmError {
    fn from(e: VmError) -> Self {
        Self::Vm(e)
    }
}

impl fmt::Display for UserVmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            UserVmError::OutOfMemory => f.write_str("out of physical frames"),
            UserVmError::Elf(e) => write!(f, "ELF load error: {e}"),
            UserVmError::Layout(c) => write!(f, "layout error: {c}"),
            UserVmError::Stack(e) => write!(f, "initial stack error: {e}"),
            UserVmError::Vm(e) => write!(f, "VM error: {e}"),
            UserVmError::InvalidArg => f.write_str("invalid argument"),
            UserVmError::NoDev => f.write_str("the file can't be mapped"),
            UserVmError::LockedLimit => f.write_str("memory-lock limit exceeded"),
            UserVmError::LockPermission => f.write_str("memory locking is not permitted"),
            UserVmError::Permission => f.write_str("file seal prevents mapping"),
            UserVmError::ImageRead(e) => write!(f, "executable read: {e}"),
        }
    }
}

/// Convert `lumen_vm::Prot` to `lumen_mm::paging::Attrs` for a user page.
#[inline]
pub const fn prot_to_attrs(prot: Prot) -> Attrs {
    Attrs::for_user(prot.read(), prot.write(), prot.exec())
}

/// Next populated leaf, including PROT_NONE, skipping missing subtrees.
/// Callers hold the space's Lock 1 throughout the walk and any mutation.
fn next_user_leaf(root: PhysFrame, addr: &mut u64, end: u64) -> Option<(VirtAddr, lumen_mm::paging::Mapping)> {
    while *addr < end {
        let va = VirtAddr::new(*addr).expect("user address");
        match paging::walk_user(root, va).end() {
            WalkEnd::Mapped(mapping) | WalkEnd::ProtNone(mapping) => {
                *addr += PAGE_SIZE;
                return Some((va, mapping));
            }
            WalkEnd::NotPresent(level) => {
                let span = level.span();
                *addr = (*addr & !(span - 1)).saturating_add(span).min(end);
            }
            WalkEnd::Unreadable(level, frame) => panic!("unreadable user table {frame} at {level:?} for {va}"),
        }
    }
    None
}

fn map_error_vm(err: MapError) -> UserVmError {
    match err {
        MapError::OutOfMemory => UserVmError::OutOfMemory,
        MapError::Budget => UserVmError::Vm(VmError::NoMem),
        _ => UserVmError::InvalidArg,
    }
}

/// Map a counted reference, releasing it on error and transferring it to
/// the leaf only on success. `PTE_SHARED` is reserved for uncounted cache leaves.
///
/// # Safety
/// The caller holds the root's address-space lock and meets map_user_page's
/// root, address and private-write exclusion requirements.
unsafe fn map_user_frame(
    space: &AddressSpace,
    va: VirtAddr,
    reference: frame::UserFrame,
    attrs: Attrs,
    reservation: &mut impl LeafReservation,
) -> Result<(), MapError> {
    assert!(!attrs.shared(), "a counted leaf cannot be a page-cache leaf");
    assert!(!attrs.device(), "a counted leaf cannot be a device leaf");
    // SAFETY: caller holds Lock 1 and supplies valid root/address/rights;
    // the token keeps the frame allocated until the leaf takes it.
    unsafe { space.map_leaf(va, reference.frame(), attrs, reservation) }?;
    let _ = reference.into_raw();
    Ok(())
}

/// Map a fresh zero-filled counted page, releasing it if mapping fails.
///
/// # Safety
/// The caller meets map_user_frame's locking and mapping requirements.
unsafe fn map_zeroed_user_page(space: &AddressSpace, va: VirtAddr, attrs: Attrs) -> Result<(), MapError> {
    let mut reservation = space.reserve(1)?;
    // SAFETY: caller supplies the same locking and mapping requirements.
    unsafe { map_zeroed_reserved(space, va, attrs, &mut reservation) }
}

unsafe fn map_zeroed_reserved(
    space: &AddressSpace,
    va: VirtAddr,
    attrs: Attrs,
    reservation: &mut Reservation<'_>,
) -> Result<(), MapError> {
    let reference = frame::alloc_user().ok_or(MapError::OutOfMemory)?;
    // SAFETY: caller supplies the required lock, root, address and rights.
    unsafe { map_user_frame(space, va, reference, attrs, reservation) }
}

/// Translate allocation failure; any other mapping error violates fork's
/// missing-leaf/user-attributes invariant and panics with the original error.
fn fork_map_error(err: MapError) -> UserVmError {
    match err {
        MapError::OutOfMemory => UserVmError::OutOfMemory,
        MapError::Budget => UserVmError::Vm(VmError::NoMem),
        MapError::Paging(err) => panic!("fork maps a missing lower-half leaf with valid user attributes: {err:?}"),
    }
}

/// Snapshot sizes while Lock 1 keeps every mapped-file reference live.
/// A stale backing inode (e.g. retired by live `undo`, #658) yields `None` so
/// `fork_copy` succeeds and preserves existing private CoW leaves while
/// non-resident pages keep faulting with `SIGBUS`.
fn file_sizes(inner: &AddressSpaceInner) -> Result<BTreeMap<u64, Option<u64>>, UserVmError> {
    inner
        .mapped_files
        .iter()
        .map(|(&id, file)| match file.inode().stat() {
            Ok(stat) => Ok((id, Some(stat.size))),
            Err(VfsError::Stale) => Ok((id, None)),
            Err(err) => {
                log::error!(target: "mm", "fork stat failed for mapped file {id}: {err:?}");
                Err(UserVmError::OutOfMemory)
            }
        })
        .collect()
}

/// Convert `lumen_elf::Perm` to `lumen_vm::Prot`.
#[inline]
const fn perm_to_prot(perm: Perm) -> Prot {
    let mut bits = 0u8;
    if perm.read {
        bits |= Prot::READ.bits();
    }
    if perm.write {
        bits |= Prot::WRITE.bits();
    }
    if perm.exec {
        bits |= Prot::EXEC.bits();
    }
    match Prot::from_bits(bits) {
        Some(p) => p,
        None => Prot::NONE,
    }
}

/// Parse Linux `PROT_*` syscall flags into [`Prot`], rejecting unknown bits.
#[inline]
pub fn prot_from_linux(raw: u64) -> Option<Prot> {
    let allowed = u64::from(general::PROT_READ | general::PROT_WRITE | general::PROT_EXEC);
    if raw & !allowed != 0 {
        return None;
    }
    Prot::from_bits(raw as u8)
}

/// One page of a [`DeviceObject`]: physical frame and explicit user cache attribute.
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevicePage {
    pub phys: PhysFrame,
    pub cache: Cache,
    /// Only a BAR may substitute WB RAM for a hardware page.
    pub msix_shadow: bool,
}

/// A kernel object (PCI BAR, passthrough DMA block, or MSI-X shadow) whose
/// physical pages may be mapped into user address spaces as uncounted
/// `PTE_DEVICE` leaves.
///
/// The device-object registry keeps the `Arc<dyn DeviceObject>` alive until
/// all [`DeviceHandle`]s and every VMA use reference have been
/// dropped (after clearing leaves and completing TLB shootdowns).
///
/// # Safety
/// The object must own every page it returns and permit user access up to
/// `max_prot`. Ownership lasts for as long as any reference exists, including
/// through the shootdown preceding the last VMA use reference's release.
/// During that lifetime the frames must never be returned to the frame
/// allocator, used by the heap, or used as page tables.
///
/// The kind is fixed. `page_at` is pure: the same offset always yields the
/// same result, including physical frame and cache type. All aliases must
/// agree on the cache type. BAR pages use UC except for dedicated RAM
/// reported by `DevicePage::msix_shadow`. Shadow and DMA pages use WB.
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
pub unsafe trait DeviceObject: Send + Sync {
    /// Mapping kind recorded in `lumen_vm::Backing::Device`.
    fn kind(&self) -> DeviceKind;

    /// Total mappable byte length (must be a non-zero multiple of `PAGE_SIZE`).
    fn len(&self) -> u64;

    /// Whether the object has zero mappable length.
    #[allow(dead_code)] // pairs with `len()` for clippy::len_without_is_empty
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Physical frame and cache attribute (`Cache::WriteBack` or
    /// `Cache::Uncached`) for page-aligned byte `offset` (`offset < self.len()`).
    fn page_at(&self, offset: u64) -> Option<DevicePage>;

    /// Registration fixes this ceiling for all aliases. Only NONE, READ
    /// and READ | WRITE are representable (x86 writes imply reads).
    fn max_prot(&self) -> Prot {
        Prot::READ | Prot::WRITE
    }
}

/// Resolve every page once, before a fixed map can displace any old leaves.
fn device_pages(
    kind: DeviceKind,
    offsets: core::ops::Range<u64>,
    mut lookup: impl FnMut(u64) -> Option<DevicePage>,
) -> Result<Vec<DevicePage>, UserVmError> {
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(((offsets.end - offsets.start) / PAGE_SIZE) as usize)
        .map_err(|_| UserVmError::OutOfMemory)?;
    for offset in offsets.step_by(PAGE_SIZE as usize) {
        let page = lookup(offset).ok_or(UserVmError::InvalidArg)?;
        let expected = match (kind, page.msix_shadow) {
            (DeviceKind::Bar, false) => Cache::Uncached,
            (DeviceKind::Bar, true) | (_, false) => Cache::WriteBack,
            (_, true) => return Err(UserVmError::InvalidArg),
        };
        if page.cache != expected {
            return Err(UserVmError::InvalidArg);
        }
        pages.push(page);
    }
    Ok(pages)
}

// Never wrap or reuse a device object ID: futex keys hold the ID without a reference.
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
static NEXT_DEVICE_OBJECT_ID: AtomicU64 = AtomicU64::new(1);

struct DeviceEntry {
    object: Arc<dyn DeviceObject>,
    max_prot: Prot,
    handles: u64,
    uses: u64,
}

struct DeviceRegistry {
    entries: BTreeMap<u64, DeviceEntry>,
    by_pointer: BTreeMap<usize, u64>,
}

impl DeviceRegistry {
    fn key(object: &Arc<dyn DeviceObject>) -> usize {
        Arc::as_ptr(object).cast::<()>() as usize
    }

    /// Return the last registry reference for destruction outside the lock.
    fn retire_if_unused(&mut self, id: u64) -> Option<DeviceEntry> {
        let entry = &self.entries[&id];
        if entry.handles != 0 || entry.uses != 0 {
            return None;
        }
        self.by_pointer.remove(&Self::key(&entry.object));
        self.entries.remove(&id)
    }
}

/// Both indexes share the section 9 level 10c leaf lock. The registry's
/// strong reference keeps each data pointer unique until retirement.
static DEVICE_OBJECTS: SpinLock<DeviceRegistry> =
    SpinLock::new(DeviceRegistry { entries: BTreeMap::new(), by_pointer: BTreeMap::new() });

/// An owner registration. All handles to the same live object share its
/// futex identity. The last handle and the last VMA use (after shootdown)
/// together determine when the registry releases the object.
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
#[must_use = "keep the handle alive to retain registration when there are no device VMAs"]
pub struct DeviceHandle {
    id: u64,
}

#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
impl DeviceHandle {
    /// Reuse a live registration or assign a fresh, never-reused ID.
    pub fn register(object: Arc<dyn DeviceObject>) -> Result<Self, UserVmError> {
        // Never call object methods while holding the registry lock.
        let len = object.len();
        let max_prot = object.max_prot();
        let key = DeviceRegistry::key(&object);
        let mut reg = DEVICE_OBJECTS.lock();
        if let Some(&id) = reg.by_pointer.get(&key) {
            let entry = reg.entries.get_mut(&id).expect("live device registration");
            entry.handles = entry.handles.checked_add(1).ok_or(UserVmError::OutOfMemory)?;
            return Ok(Self { id });
        }
        if len == 0 || !lumen_vm::is_page_aligned(len) || max_prot.exec() || (max_prot.write() && !max_prot.read()) {
            return Err(UserVmError::InvalidArg);
        }
        let id = NEXT_DEVICE_OBJECT_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| UserVmError::OutOfMemory)?;
        reg.entries.insert(id, DeviceEntry { object, max_prot, handles: 1, uses: 0 });
        reg.by_pointer.insert(key, id);
        Ok(Self { id })
    }

    /// The never-reused object id stored in `Backing::Device::object` and
    /// `FutexKey::Device::object_id`.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// Current active VMA use references on this object.
    pub fn use_count(&self) -> u64 {
        device_use_count(self.id)
    }
}

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        let dead = {
            let mut reg = DEVICE_OBJECTS.lock();
            let entry = reg.entries.get_mut(&self.id).expect("live device registration");
            entry.handles -= 1;
            reg.retire_if_unused(self.id)
        };
        drop(dead);
    }
}

/// Active VMA use count for registered device object `id` (0 if retired).
#[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
pub fn device_use_count(id: u64) -> u64 {
    DEVICE_OBJECTS.lock().entries.get(&id).map_or(0, |e| e.uses)
}

/// One VMA's active use reference on a registered device object.
///
/// Intentionally not `Clone`: each device VMA (`mmap_device`, `fork_copy`, or
/// split piece) holds its own reference, dropped only after its leaves are
/// cleared and shot down.
struct DeviceUseRef {
    id: u64,
    max_prot: Prot,
    object: Arc<dyn DeviceObject>,
}

impl DeviceUseRef {
    fn object(&self) -> &Arc<dyn DeviceObject> {
        &self.object
    }
}

impl Drop for DeviceUseRef {
    fn drop(&mut self) {
        let dead = {
            let mut reg = DEVICE_OBJECTS.lock();
            let entry = reg.entries.get_mut(&self.id).expect("live device registration");
            entry.uses -= 1;
            reg.retire_if_unused(self.id)
        };
        // Drop the registry's Arc outside DEVICE_OBJECTS; `self.object` then
        // drops immediately after this method, also outside DEVICE_OBJECTS.
        drop(dead);
    }
}

fn acquire_device_use(id: u64) -> Option<DeviceUseRef> {
    let mut reg = DEVICE_OBJECTS.lock();
    let entry = reg.entries.get_mut(&id)?;
    entry.uses = entry.uses.checked_add(1)?;
    Some(DeviceUseRef { id, max_prot: entry.max_prot, object: Arc::clone(&entry.object) })
}

fn ensure_device_ref(refs: &mut BTreeMap<u64, DeviceUseRef>, vma: &Vma) {
    if let Backing::Device { object, .. } = vma.backing {
        refs.entry(vma.start)
            .or_insert_with(|| acquire_device_use(object).expect("live device VMA must be in device registry"));
    }
}

/// A split can only create a new VMA start at a cut boundary.
fn acquire_split_device_ref(inner: &mut AddressSpaceInner, boundary: u64) {
    if let Some(vma) = inner.vmas.find(boundary)
        && vma.start == boundary
    {
        ensure_device_ref(&mut inner.device_refs, vma);
    }
}

fn release_unmapped_device_refs(inner: &mut AddressSpaceInner, range: core::ops::Range<u64>, gone: &mut GoneFiles) {
    let stale = inner.device_refs.extract_if(range, |&start, _| {
        !inner.vmas.find(start).is_some_and(|vma| vma.start == start && vma.backing.is_device())
    });
    gone.2.extend(stale.map(|(_, reference)| reference));
}

fn assert_device_refs_consistent(inner: &AddressSpaceInner) {
    if cfg!(debug_assertions) {
        let mut count = 0usize;
        for vma in inner.vmas.iter() {
            if let Backing::Device { object, .. } = vma.backing {
                count += 1;
                let dev_ref = inner.device_refs.get(&vma.start).expect("device VMA missing DeviceUseRef");
                assert_eq!(dev_ref.id, object, "device VMA ref id mismatch at {:#x}", vma.start);
            }
        }
        assert_eq!(inner.device_refs.len(), count, "device_refs count out of step with device VMAs");
    }
}

// IDs can outlive objects in futex queues. Never wrap or reuse an ID, even
// after the last VMA disappears; keys retain no object/frame reference.
static NEXT_SHARED_ANON_ID: AtomicU64 = AtomicU64::new(1);
static SHARED_ANON_PAGES: AtomicUsize = AtomicUsize::new(0);

/// Resident object pages, counted once across fork/aliases. Without swap these
/// pages cannot be reclaimed, even when no present leaf maps them.
pub fn shared_anon_pages() -> usize {
    SHARED_ANON_PAGES.load(Ordering::Relaxed)
}

/// Shared anonymous storage outlives individual leaves. Offsets, rather than
/// virtual addresses, identify pages across fork and zero-size mremap aliases.
struct SharedAnon {
    /// Immutable shmem i_size; mremap changes VMAs, never the object size.
    size: u64,
    pages: SleepMutex<BTreeMap<u64, frame::UserFrame>>,
    spaces: SleepMutex<Vec<Weak<AddressSpace>>>,
}

impl SharedAnon {
    fn register(&self, space: &Arc<AddressSpace>) {
        let mut spaces = self.spaces.lock();
        spaces.retain(|s| s.strong_count() != 0);
        if !spaces.iter().any(|s| s.ptr_eq(&Arc::downgrade(space))) {
            spaces.push(Arc::downgrade(space));
        }
    }

    fn page(&self, offset: u64) -> Result<frame::UserFrame, MapError> {
        let mut pages = self.pages.lock();
        let page = match pages.entry(offset) {
            alloc::collections::btree_map::Entry::Vacant(slot) => {
                let page = frame::alloc_user().ok_or(MapError::OutOfMemory)?;
                SHARED_ANON_PAGES.fetch_add(1, Ordering::Relaxed);
                slot.insert(page)
            }
            alloc::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
        };
        // SAFETY: the object owns a counted reference under its pages lock.
        unsafe { frame::UserFrame::share_leaf(page.frame()) }.ok_or(MapError::OutOfMemory)
    }

    fn remove(self: &Arc<Self>, start: u64, end: u64) {
        // Drop the object's references first. Existing leaves keep their
        // frames alive until each space completes its shootdown.
        {
            let mut pages = self.pages.lock();
            let before = pages.len();
            drop_range(&mut pages, start, end);
            SHARED_ANON_PAGES.fetch_sub(before - pages.len(), Ordering::Relaxed);
        }
        let spaces = self.spaces.lock().clone();
        for space in spaces.into_iter().filter_map(|s| s.upgrade()) {
            let mut inner = space.inner.lock();
            let mut cursor = USER_MIN;
            while let Some(vma) = next_vma(&inner.vmas, cursor, USER_MAX) {
                cursor = vma.end;
                let Backing::SharedAnon { object_id, offset } = vma.backing else {
                    continue;
                };
                if !inner.shmem.get(&object_id).is_some_and(|object| Arc::ptr_eq(object, self)) {
                    continue;
                }
                let a = start.max(offset);
                let b = end.min(offset + vma.len());
                if a < b {
                    space.unmap_range_locked(&mut inner, vma.start + a - offset, vma.start + b - offset);
                }
            }
        }
    }
}

impl Drop for SharedAnon {
    fn drop(&mut self) {
        SHARED_ANON_PAGES.fetch_sub(self.pages.get_mut().len(), Ordering::Relaxed);
    }
}

fn fork_inherits(
    parent: &AddressSpaceInner,
    vma: &Vma,
    va: VirtAddr,
    leaf: &lumen_mm::paging::Mapping,
    sizes: &BTreeMap<u64, Option<u64>>,
) -> bool {
    if leaf.shared || vma.flags.contains(VmaFlags::DONTFORK) {
        return false;
    }
    if let Backing::SharedAnon { .. } = vma.backing {
        let Some((object, offset)) = shared_anon_page(parent, vma, va.as_u64()) else {
            return false;
        };
        if !object.pages.lock().get(&offset).is_some_and(|p| p.frame() == leaf.phys) {
            return false;
        }
    }
    if let Backing::File(fm) = vma.backing
        && let Some(size) = *sizes.get(&fm.file_id).expect("every file VMA has a mapped_files entry and a size")
        && fm.offset + (va.as_u64() - vma.start) >= size
    {
        return false; // never inherit a private copy wholly past EOF
    }
    true
}

/// Resolve an in-bounds object page; callers distinguish non-shmem from EOF.
fn shared_anon_page<'a>(inner: &'a AddressSpaceInner, vma: &Vma, addr: u64) -> Option<(&'a Arc<SharedAnon>, u64)> {
    let Backing::SharedAnon { object_id, offset } = vma.backing else {
        return None;
    };
    let object = inner.shmem.get(&object_id)?;
    let offset = offset.checked_add(addr.checked_sub(vma.start)?)?;
    (addr < vma.end && offset < object.size).then_some((object, offset))
}

struct AddressSpaceInner {
    stack_bottom: u64,
    /// Lowest page-aligned user stack address committed so far. Initialized at
    /// `exec` to `max(stack_bottom, align_down(eager_start - 128 KiB))`
    /// (matching Linux `setup_arg_pages`'s initial downward expansion), and
    /// lowered only by stack-growth page faults after passing `RLIMIT_AS`
    /// (never by `mmap`). Only `[stack_committed, USER_STACK_TOP)` of a
    /// [`lumen_vm::StackRole::Reservation`] VMA is charged to `RLIMIT_AS` and `/proc/<pid>/statm`.
    stack_committed: u64,
    /// Page count of the main executable's code (`PF_X`) segments, matching
    /// Linux's `(PAGE_ALIGN(end_code) - (start_code & PAGE_MASK)) >> PAGE_SHIFT`
    /// reported as the `text` field of `/proc/<pid>/statm`.
    text_pages: u64,
    /// Objects referenced by SharedAnon VMAs; offsets live only in the VMA map.
    shmem: BTreeMap<u64, Arc<SharedAnon>>,
    vmas: VmaMap,
    brk: Brk,
    torn_down: bool,
    /// An open reference and mappers-list registration on each file some VMA
    /// maps, keyed by its `FileMapping::file_id` ([`file_id_of`]): kept while
    /// any VMA (or a piece of one split by `mprotect` or `munmap`) references
    /// it, so closing the descriptor after `mmap` keeps the mapping valid.
    /// Entries removed are dropped only after `inner` is released, which
    /// unregisters the space from the inode's [`Mappers`] list.
    mapped_files: BTreeMap<u64, Mapped>,
    /// The ELF images' file-backed parts, loaded by copying into anonymous
    /// VMAs, as `/proc/<pid>/maps` names them (recorded by
    /// `commit_loaded_elf` with the pages they name): trimmed wherever their
    /// VMAs are unmapped or replaced, so a later mapping in their place
    /// isn't named after them.
    images: Vec<ImageRange<Arc<ImageFile>>>,
    /// Open references on the executed binary (and optional `PT_INTERP`
    /// interpreter) kept alive for the lifetime of this address space (cloned
    /// across `fork`, released in [`AddressSpace::teardown`]), so
    /// `IN_CLOSE_NOWRITE` fires at process exit or replacement `execve` rather
    /// than before the new image starts running.
    exe_files: Vec<Arc<ExecGuard>>,
    /// The cache page under every `PTE_SHARED` leaf (present or
    /// `PTE_PROTNONE`), keyed by its page-aligned user address: the pin that
    /// keeps the page cached, and its frame allocated, while the PTE maps
    /// it. Released after the PTE is cleared and the TLB flushed.
    pinned_pages: BTreeMap<u64, Arc<CachePage>>,
    /// The [`WritableMap`] of every `PRESENT | WRITABLE | PTE_SHARED` leaf,
    /// keyed like `pinned_pages`: a page's `writable_maps` counts exactly
    /// these. Each is dropped (uncounting it) only after its PTE is cleared
    /// or made read-only and the TLB flushed (ARCHITECTURE section 5's
    /// unmap order).
    writable_maps: BTreeMap<u64, WritableMap>,
    /// One active use reference per `Backing::Device` VMA, keyed by `vma.start`.
    /// Device VMAs never merge, so each piece holds its own reference, dropped
    /// only after its leaves are cleared and shot down.
    device_refs: BTreeMap<u64, DeviceUseRef>,
    /// The file and error of the last file-fault failure warned about, so a
    /// streak of the same failure warns once (`file_page`).
    fault_warned: Option<(u64, VfsError)>,
    /// MCL_FUTURE: charge new mappings using the current syscall limit.
    lock_future: bool,
    #[cfg(feature = "ktest")]
    fail_remap_reserve: bool,
}

/// Virtual memory counters used by /proc/<pid>/status, in bytes.
pub struct VmStatus {
    pub locked_bytes: u64,
    pub page_table_bytes: u64,
}

const FAULT_PRESENT: u64 = 1;
const FAULT_WRITE: u64 = 1 << 1;
const FAULT_USER: u64 = 1 << 2;
const FAULT_RESERVED: u64 = 1 << 3;
const FAULT_FETCH: u64 = 1 << 4;

fn next_vma(vmas: &VmaMap, start: u64, end: u64) -> Option<Vma> {
    vmas.overlapping(start, end).next().copied()
}

fn set_all_locked(inner: &mut AddressSpaceInner, locked: bool) {
    let mut cursor = USER_MIN;
    while let Some(vma) = next_vma(&inner.vmas, cursor, USER_MAX) {
        cursor = vma.end;
        if !matches!(vma.backing, Backing::Special { .. } | Backing::Device { .. }) {
            inner.vmas.set_flag(vma.start, vma.len(), VmaFlags::LOCKED, locked).expect("existing VMA");
        }
    }
    sync_writable_vmas(inner);
}

/// Unknown advice is rejected, with one warning per boot (no allocation).
fn log_unsupported_madvise(advice: i32) {
    static WARNED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    warn_once(&WARNED, format_args!("unsupported madvise advice={advice}"));
}

fn warn_once(warned: &core::sync::atomic::AtomicBool, message: fmt::Arguments<'_>) {
    if !warned.swap(true, Ordering::Relaxed) {
        log::warn!(target: "linux", "{message}");
    }
}

/// Per-call mmap lock request and current RLIMIT_MEMLOCK (never cached).
#[derive(Clone, Copy)]
pub struct MapLock {
    requested: bool,
    limit: u64,
}
impl MapLock {
    pub const UNLIMITED: Self = Self { requested: false, limit: u64::MAX };
    pub fn new(flags: u64, limit: u64) -> Self {
        Self { requested: flags & u64::from(general::MAP_LOCKED) != 0, limit }
    }
}
/// Mark newly mapped pages locked and validate the resulting total charge.
fn lock_mapping(vmas: &mut VmaMap, start: u64, len: u64, limit: u64) -> Result<(), UserVmError> {
    vmas.set_flag(start, len, VmaFlags::LOCKED, true)?;
    if vmas.locked_bytes() > limit {
        return Err(UserVmError::LockedLimit);
    }
    Ok(())
}

impl AddressSpaceInner {
    fn map_locked(
        &mut self,
        lock: MapLock,
        map: impl FnOnce(&mut VmaMap) -> Result<lumen_vm::Mapped, VmError>,
    ) -> Result<lumen_vm::Mapped, UserVmError> {
        if lock.requested && lock.limit == 0 {
            return Err(UserVmError::LockPermission);
        }
        if !self.lock_future && !lock.requested {
            return Ok(map(&mut self.vmas)?);
        }
        let mut next = self.vmas.clone();
        let mapped = map(&mut next)?;
        lock_mapping(&mut next, mapped.start, mapped.end - mapped.start, lock.limit)?;
        self.vmas = next;
        Ok(mapped)
    }
}

impl AddressSpaceInner {
    #[inline]
    fn stack_bounds(&self) -> StackBounds {
        StackBounds::new(self.stack_bottom, self.stack_committed)
    }
}

/// How a mapping shares writes (`mmap(2)`'s `MAP_SHARED` or
/// `MAP_PRIVATE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    /// `MAP_PRIVATE`: copy-on-write; may always be made writable.
    Private,
    /// `MAP_SHARED`: anonymous pages share writes across fork. For file
    /// mappings, stores reach the file if the [`MappedFile`] it maps
    /// may write it (`VM_MAYWRITE`, not `PROT_WRITE`: its description is
    /// open `O_RDWR`). Without that the mapping is shared only as Linux's
    /// without `VM_SHARED` is: `PROT_WRITE` is refused, at `mmap` and at
    /// `mprotect`, and `msync` writes nothing back for it.
    Shared,
}

/// The `FileMapping::file_id` of a file mapped from `inode`: its `lock_id`,
/// unique among all inodes of every filesystem and fixed for its lifetime
/// (unlike `ino`, which a detached unlink changes). [`invalidate_file_mappings`]
/// names the file to [`AddressSpace::invalidate_file_from`] by it.
pub fn file_id_of(inode: &dyn VfsInode) -> u64 {
    inode.lock_id()
}

/// Multiset of address spaces currently mapping one file (ARCHITECTURE
/// section 5, B7; section 9 level 10c leaf spinlock, never acquired under
/// the inode's `pages` lock).
///
/// Entries are owned by [`Mapped`] values inside each space's `mapped_files`.
/// Keeping a multiset (register always pushes; drop removes one matching
/// entry via `Weak::ptr_eq`) ensures a `Mapped` dropped after Lock 1 is
/// released can never erase a fresh registration from a concurrent `mmap_file`
/// of the same file. Dead `Weak`s are pruned at each registration.
pub struct Mappers {
    spaces: SpinLock<Vec<Weak<AddressSpace>>>,
    writable_vmas: AtomicU64,
}

/// RAII reservation holding one tentative `+1` on [`Mappers::writable_vmas`]
/// from [`Mappers::reserve_writable_vma`] until `sync_writable_vmas` commits
/// the permanent count (or until a failed `mmap` unwinds).
pub(crate) struct WritableReservation<'a>(&'a Mappers);

impl Drop for WritableReservation<'_> {
    fn drop(&mut self) {
        self.0.sub_writable_vmas(1);
    }
}

impl Mappers {
    /// Number of shared VMAs whose original descriptor permits writes.
    /// Read under Lock 4 by `F_ADD_SEALS(F_SEAL_WRITE)`; `mprotect` never grants may-write.
    pub fn writable_vmas(&self) -> u64 {
        self.writable_vmas.load(Ordering::Acquire)
    }

    /// Reserve one tentative writable-VMA count (`+1`) and return an RAII guard
    /// that subtracts it on drop. Called under Lock 4 by
    /// `TmpfsInode::try_add_writable_mapping`.
    pub(crate) fn reserve_writable_vma(&self) -> WritableReservation<'_> {
        self.add_writable_vmas(1);
        WritableReservation(self)
    }

    fn add_writable_vmas(&self, n: u64) {
        self.writable_vmas.fetch_add(n, Ordering::AcqRel);
    }
    fn sub_writable_vmas(&self, n: u64) {
        let prev = self.writable_vmas.fetch_sub(n, Ordering::AcqRel);
        debug_assert!(prev >= n);
    }
    pub const fn new() -> Self {
        Self { spaces: SpinLock::new(Vec::new()), writable_vmas: AtomicU64::new(0) }
    }

    fn register(&self, space: &Arc<AddressSpace>) {
        let mut list = self.spaces.lock();
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(space));
    }

    fn unregister_one(&self, space: &Weak<AddressSpace>) {
        let mut list = self.spaces.lock();
        let found = list.iter().position(|w| Weak::ptr_eq(w, space));
        debug_assert!(
            found.is_some() || space.strong_count() == 0,
            "unregister_one called for a live space absent from Mappers"
        );
        if let Some(idx) = found {
            list.swap_remove(idx);
        }
        if list.is_empty() {
            // Release the backing buffer once no space maps the file.
            *list = Vec::new();
        }
    }

    fn snapshot(&self) -> Vec<Arc<AddressSpace>> {
        let weaks = self.spaces.lock().clone();
        weaks.into_iter().filter_map(|w| w.upgrade()).collect()
    }

    fn try_snapshot(&self) -> Result<Vec<Arc<AddressSpace>>, VfsError> {
        let mut out: Vec<Arc<AddressSpace>> = Vec::new();
        loop {
            let need = self.spaces.lock().len();
            if out.capacity() < need {
                out.try_reserve_exact(need).map_err(|_| VfsError::NoMem)?;
            }
            let list = self.spaces.lock();
            if list.len() <= out.capacity() {
                // `Weak::upgrade` only increments strong counts (never drops
                // under the SpinLock) and `out` already has capacity >= list.len().
                for w in list.iter() {
                    if let Some(space) = w.upgrade() {
                        out.push(space);
                    }
                }
                return Ok(out);
            }
        }
    }

    /// True if no live address space currently maps this file.
    pub(crate) fn is_empty(&self) -> bool {
        self.spaces.lock().iter().all(|w| w.strong_count() == 0)
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn len(&self) -> usize {
        self.spaces.lock().len()
    }
}

/// Unmap every page of `inode` at or past `align_up_page(new_size)` in every
/// address space currently mapping it (ARCHITECTURE section 5, B7).
///
/// Must be called once the inode's truncate has returned, with no VFS or
/// address-space lock held and interrupts enabled. Snapshots `inode`'s
/// [`Mappers`] list (upgrading each `Weak` outside the list's spinlock) and
/// calls [`AddressSpace::invalidate_file_from`] on each space in turn, each
/// under its own Lock 1 with its own cross-CPU TLB shootdown. Returns the
/// total number of unmapped leaves across all spaces.
pub fn invalidate_file_mappings(inode: &dyn VfsInode, new_size: u64) -> usize {
    invalidate_file_mappings_with(inode, new_size, || {})
}

fn invalidate_file_mappings_with(inode: &dyn VfsInode, new_size: u64, after_snapshot: impl FnOnce()) -> usize {
    let spaces = page_cache::page_cache_mappers(inode).map_or_else(Vec::new, Mappers::snapshot);
    after_snapshot();
    let file_id = file_id_of(inode);
    spaces.into_iter().map(|space| space.invalidate_file_from(file_id, new_size)).sum()
}

/// Write-protect every shared writable PTE of `inode` in every address space
/// currently mapping it (M11 N1, #655, `ARCHITECTURE.md` section 8).
///
/// Must be called by the snap gate closer after draining, with no VFS or
/// address-space lock held and interrupts enabled. Clears the write bit of
/// every shared writable leaf mapping `inode`, shoots down the TLB across
/// active CPUs, and drops its `WritableMap` guard (marking the page dirty and
/// lowering `writable_maps`). A later store faults, try-enters the gate, and
/// lands in the new snapshot layer.
pub fn write_protect_file_mappings(inode: &dyn VfsInode) -> usize {
    let spaces = page_cache::page_cache_mappers(inode).map_or_else(Vec::new, Mappers::snapshot);
    let file_id = file_id_of(inode);
    spaces.into_iter().map(|space| space.write_protect_shared_file(file_id)).sum()
}

/// Unmap every page-cache-backed (`PTE_SHARED`) leaf of `inode` in every
/// address space currently mapping it, leaving already-CoW'd private pages
/// mapped (M11 N2, #658, `ARCHITECTURE.md` section 8).
///
/// Must be called by live `undo` (step 2) while holding `GateClosed`, with no
/// VFS or address-space lock held and interrupts enabled. Returns `NoMem` if
/// snapshot buffers cannot be allocated before the undo commit point; a `NoMem`
/// on a later space may follow partial unmaps of earlier spaces (harmless: those
/// leaves simply refault from the untouched page cache).
pub fn invalidate_file_cache_mappings(inode: &dyn VfsInode) -> Result<usize, VfsError> {
    let spaces = match page_cache::page_cache_mappers(inode) {
        Some(mappers) => mappers.try_snapshot()?,
        None => Vec::new(),
    };
    let file_id = file_id_of(inode);
    let mut total = 0usize;
    for space in spaces {
        total += space.invalidate_file_cache_leaves(file_id)?;
    }
    Ok(total)
}

/// A file description as [`AddressSpace::mmap_file`] maps it: what the
/// address space keeps of the file (a [`KeptFile`]: its open reference and
/// path) and the description's shared-write right (`VM_MAYWRITE`), which
/// `mmap_file` copies into the new VMA's `FileMapping::may_write` and
/// keeps nowhere else.
pub struct MappedFile {
    guard: OpenGuard,
    kept: KeptFile,
    /// The description is open `O_RDWR` and its mount was writable when
    /// mapped: a `MAP_SHARED` mapping of it may be made writable, and its
    /// stores reach the file. (`openat` refuses `O_RDWR` on a read-only
    /// mount with `EROFS`, but an `ext4` volume can go read-only after the
    /// open, `errors=remount-ro`, #349, so the caller says;
    /// `OpenFile::new_unchecked_flags`, which skips the open's check, is
    /// used only by ktests and kernel-internal constructors such as
    /// `KernelFile::new_memfd`, `new_anon`, `new_pipe_end`, `attach_tty_end`,
    /// and `new_sock`.)
    may_write: bool,
}

impl MappedFile {
    /// The file open description `file` has open, by its path: a clone of
    /// the description's own open reference, so never refused and never on
    /// a freed inode. Its shared-write right is the description's, `O_RDWR`
    /// or not, while `mount_writable` (the file's volume isn't read-only
    /// now: `page_cache::mapped_read_only`). Never an `O_PATH` description:
    /// `mmap` refuses one (`EBADF`) before getting here.
    pub fn of<L: VfsLock<u64>>(file: &OpenFile<L>, mount_writable: bool) -> Self {
        debug_assert!(!file.is_path(), "a mapping of an O_PATH description");
        let kept = KeptFile {
            open_id: file.id.0,
            inode: file.inode().clone(),
            mount: KeptMount::Read(None),
            path: Arc::clone(&file.path),
            watch_parent: file.watch_parent_raw().cloned(),
            writable: file.is_writable(),
            close_refs: file.clone_close_ref(),
            close_released: false,
        };
        let guard = file.open_guard().clone();
        let mount_writable = mount_writable && guard.path().is_none_or(|p| !p.mount().readonly());
        Self { guard, kept, may_write: mount_writable && file.access_mode() == AccessMode::ReadWrite }
    }
}

enum KeptMount {
    Read(Option<lumen_vfs::MountUse>),
    Write(lumen_vfs::MountWriteGuard),
}

impl Clone for KeptMount {
    fn clone(&self) -> Self {
        match self {
            Self::Read(mount) => Self::Read(mount.clone()),
            Self::Write(writer) => Self::Write(writer.clone()),
        }
    }
}

/// One mapped open description. Each inode's `Mapped` retains one per
/// `FileMapping::open_id`, preserving distinct mounts and writer references
/// even when two binds expose the same inode. Each VMA keeps its own
/// `FileMapping::may_write`. `Mapped` owns the shared inode guard that
/// keeps all these descriptions valid after close and unlink. Each description
/// retains its open path, which `/proc/<pid>/maps` shows. Where Linux prints the file's `d_path` (canonical, following
/// renames), this is the descriptor's path as `/proc/<pid>/fd` shows it
/// (a relative open's joined to its directory's, not normalised; a later
/// rename isn't seen; an unlink is, as ` (deleted)`), and the first
/// live mapping's for other mappings of the same inode.
struct KeptFile {
    open_id: u64,
    inode: Arc<dyn VfsInode>,
    mount: KeptMount,
    path: Arc<[u8]>,
    watch_parent: Option<lumen_vfs::WatchParent>,
    writable: bool,
    close_refs: Arc<AtomicU32>,
    close_released: bool,
}

impl Clone for KeptFile {
    fn clone(&self) -> Self {
        debug_assert!(!self.close_released, "cloning KeptFile after close_ref release");
        let prev = self.close_refs.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "KeptFile::clone with zero close_refs");
        Self {
            open_id: self.open_id,
            inode: self.inode.clone(),
            mount: self.mount.clone(),
            path: Arc::clone(&self.path),
            watch_parent: self.watch_parent.clone(),
            writable: self.writable,
            close_refs: Arc::clone(&self.close_refs),
            close_released: false,
        }
    }
}

impl KeptFile {
    /// Stable while any clone of this open description remains alive.
    fn open_id(&self) -> u64 {
        self.open_id
    }

    /// The mapped file's inode.
    fn inode(&self) -> &Arc<dyn VfsInode> {
        &self.inode
    }

    /// Release this mapping's share of the open description's `close_refs`.
    /// Returns `true` if this was the final reference (`close(fd)` already ran
    /// and no other mapping holds it), meaning `IN_CLOSE_*` should fire now.
    fn take_close_ref(&mut self) -> bool {
        if self.close_released {
            return false;
        }
        self.close_released = true;
        let prev = self.close_refs.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0, "KeptFile close_refs underflow");
        prev == 1
    }
}

impl Drop for KeptFile {
    fn drop(&mut self) {
        if !self.close_released {
            self.close_released = true;
            let prev = self.close_refs.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev > 0, "KeptFile close_refs underflow on drop");
        }
    }
}

/// An address space's live registration on a mapped file's [`Mappers`] list,
/// paired with one inode guard and its mapped [`KeptFile`] descriptions.
/// Intentionally not `Clone`:
/// copying into a forked child must go through [`Self::fork_for`], which
/// registers the child; dropping removes one matching entry from the inode's
/// mappers list (taking only the level 10c leaf spinlock, never a sleeping
/// lock).
struct Mapped {
    /// One inode open count per address space; mounts belong to each kept open.
    guard: OpenGuard,
    writable_vmas: u64,
    tracks_writable: bool,
    /// Scratch count computed before retiring the previous writable-VMA charge.
    next_writable_vmas: u64,
    kept: Vec<KeptFile>,
    space: Weak<AddressSpace>,
}

impl Mapped {
    fn register(kept: KeptFile, guard: OpenGuard, space: &Arc<AddressSpace>) -> Self {
        page_cache::page_cache_mappers(&**kept.inode()).expect("every mapped file has a mappers list").register(space);
        Self {
            guard,
            kept: alloc::vec![kept],
            space: Arc::downgrade(space),
            writable_vmas: 0,
            tracks_writable: false,
            next_writable_vmas: 0,
        }
    }

    fn fork_for(&self, child: &Arc<AddressSpace>, vmas: &VmaMap) -> Self {
        let mut kept = self.kept.iter().filter(|k| vmas_reference_open(vmas, k.open_id())).cloned();
        let mut mapped = Self::register(kept.next().expect("a child VMA retains an open"), self.guard.clone(), child);
        mapped.kept.extend(kept);
        mapped.tracks_writable = self.tracks_writable;
        mapped
    }

    fn inode(&self) -> &Arc<dyn VfsInode> {
        self.guard.inode()
    }

    fn path(&self) -> &[u8] {
        &self.kept[0].path
    }

    fn guard(&self) -> &OpenGuard {
        &self.guard
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let mappers = page_cache::page_cache_mappers(&**self.inode()).expect("mappers");
        mappers.sub_writable_vmas(self.writable_vmas);
        mappers.unregister_one(&self.space);
    }
}

/// Drop `Mapped` entries after Lock 1 and the TLB shootdown have completed,
/// emitting deferred `IN_CLOSE_*` when the last mapping of a closed open
/// description goes away, then running inotify's post-unmap cleanup
/// (`OPEN_RENAMES` clear + `IN_DELETE_SELF` + `IN_IGNORED` checkpoint).
fn finish_gone_files(gone: impl IntoIterator<Item = Mapped>) {
    for mut mapped in gone {
        let inode = Arc::clone(mapped.inode());
        for kept in &mut mapped.kept {
            notify_mapped_close(kept);
        }
        drop(mapped);
        crate::vfs::inotify::recheck_after_drop(&inode);
    }
}

fn notify_mapped_close(kept: &mut KeptFile) {
    if kept.take_close_ref() {
        let mask = if kept.writable { lumen_inotify::IN_CLOSE_WRITE } else { lumen_inotify::IN_CLOSE_NOWRITE };
        crate::vfs::inotify::notify_open_inode(&kept.inode, kept.watch_parent.as_ref(), mask, true);
    }
}

fn finish_gone_opens(gone: impl IntoIterator<Item = KeptFile>) {
    for mut kept in gone {
        let inode = Arc::clone(kept.inode());
        notify_mapped_close(&mut kept);
        drop(kept);
        crate::vfs::inotify::recheck_after_drop(&inode);
    }
}

/// Guard holding unmapped [`Mapped`], [`KeptFile`], and [`DeviceUseRef`] entries
/// declared before Lock 1 (`inner`) so its [`Drop`] unregisters mappers, drops
/// `OpenGuard`s and device use references, and checks inotify deletion only
/// after Lock 1 and TLB shootdowns have finished.
struct GoneFiles(Vec<Mapped>, Vec<KeptFile>, Vec<DeviceUseRef>);

impl GoneFiles {
    const fn new() -> Self {
        Self(Vec::new(), Vec::new(), Vec::new())
    }
}

impl Drop for GoneFiles {
    fn drop(&mut self) {
        finish_gone_files(core::mem::take(&mut self.0));
        finish_gone_opens(core::mem::take(&mut self.1));
        self.2.clear();
    }
}

/// Named test seams for [`AddressSpace::fork_copy_inner`]; no-ops in
/// production calls.
struct ForkSeams<R, S, P> {
    before_register: R,
    before_sizes: S,
    after_precount: P,
}

/// A file as `/proc/<pid>/maps` names an ELF image's lines: its device,
/// inode number and path when it was loaded. A snapshot, holding no
/// reference: unlike a file mapping's, an image's lines don't show
/// ` (deleted)` once the file is unlinked, and keep the inode number it
/// had (Linux maps the segments from the file, so it shows both). The raw
/// canonical path is escaped only when maps text is formatted; later renames
/// can leave this snapshot stale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageFile {
    pub dev: DevId,
    pub ino: Ino,
    pub path: Arc<[u8]>,
}

impl ImageFile {
    /// `inode`, read from `path`, as its maps lines name it.
    pub fn of(inode: &dyn VfsInode, path: Arc<[u8]>) -> Self {
        Self { dev: inode.dev_id(), ino: inode.ino(), path }
    }
}

/// Where `mmap(2)`'s `flags` and `hint` place a new mapping:
/// `MAP_FIXED_NOREPLACE` before `MAP_FIXED` (Linux sets both for the
/// former), else `hint` as a hint (0: none). The anonymous and file paths
/// place alike through this.
pub fn map_place(hint: u64, flags: u64) -> MapPlace {
    if (flags & u64::from(general::MAP_FIXED_NOREPLACE)) != 0 {
        MapPlace::FixedNoReplace(hint)
    } else if (flags & u64::from(general::MAP_FIXED)) != 0 {
        MapPlace::Fixed(hint)
    } else {
        MapPlace::Hint((hint != 0).then_some(hint))
    }
}

/// Page-unit counts reported by `/proc/<pid>/statm` (Linux v6.12 `task_statm`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statm {
    /// Total virtual program size in pages (`mm->total_vm`).
    pub size: u64,
    /// Resident pages mapped in user page tables (`Present` and `PTE_PROTNONE`).
    pub resident: u64,
    /// Resident file-backed (`PTE_SHARED`) and shared-anonymous pages.
    pub shared: u64,
    /// Main executable code pages (`PF_X` span).
    pub text: u64,
    /// Data + stack virtual pages (`mm->data_vm + mm->stack_vm`).
    pub data_stack: u64,
}

impl fmt::Display for Statm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} {} {} {} 0 {} 0", self.size, self.resident, self.shared, self.text, self.data_stack)
    }
}

/// What `msync(MS_SYNC)` must write back over a range, found under the
/// address space's lock and used after it is released
/// ([`AddressSpace::msync_files`]).
pub struct MsyncFiles {
    /// An open reference on each file a `MAP_SHARED` VMA in the range maps,
    /// once each.
    pub shared: Vec<OpenGuard>,
    /// Whether part of the range is mapped by no VMA (`ENOMEM`, after the
    /// mapped parts are written back, as Linux).
    pub hole: bool,
}

/// A VMA's file missing from `mapped_files` was logged by `format_maps`.
static MAPS_MISS_WARNED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Record the pages of each `PT_LOAD` segment of `plan` that hold its file
/// bytes as `file`'s, for `/proc/<pid>/maps` (Linux maps the segments from
/// the file, so its lines show the file; Lumen copies them into anonymous
/// memory, so names them by range: [`ImageRange::from_segment`]). A
/// segment `from_segment` refuses, one whose file offset and address lie at
/// different offsets in their pages (which Linux couldn't map) or whose end
/// overflows, is left unnamed, logged at `debug`.
fn name_image_locked(images: &mut Vec<ImageRange<Arc<ImageFile>>>, plan: &LoadedElf, file: &ImageFile) {
    let file = Arc::new(file.clone());
    for seg in plan.segments() {
        let (vaddr, filesz, offset) = (seg.vaddr, seg.filesz as u64, seg.file_offset as u64);
        match ImageRange::from_segment(vaddr, filesz, offset, Arc::clone(&file)) {
            Some(range) => images.push(range),
            None if filesz > 0 => log::debug!(
                target: "mm",
                "maps: {}'s segment at {vaddr:#x} (file offset {offset:#x}, {filesz:#x} bytes) left unnamed",
                lumen_vfs::Escaped(&file.path)
            ),
            None => {}
        }
    }
}

/// Remove every entry of `map` keyed in `[start, end)` (dropping it), with
/// no allocation.
fn drop_range<V>(map: &mut BTreeMap<u64, V>, start: u64, end: u64) {
    while let Some(&va) = map.range(start..end).next().map(|(va, _)| va) {
        map.remove(&va);
    }
}

/// Per-process 4-level x86-64 user address space.
///
/// Owns a dedicated lower-half page-table hierarchy (`L4[0..256]`) sharing
/// kernel `L4[256..512]` (including the 6 pre-allocated dynamic kernel L3
/// tables), a [`VmaMap`], and a byte-granular [`Brk`] cursor, all synchronized
/// under a sleeping, interrupt-enabled [`SleepMutex`].
pub struct AddressSpace {
    /// Processes using this space, independent of observer `Arc`s. A new
    /// space starts at one; whoever drops the last user (`drop_user`, after
    /// detaching its CPU) tears it down. Threads of one process do not
    /// raise it.
    users: AtomicU32,
    /// Bitmask of CPUs (bit `cpu`) that currently have this space's root
    /// loaded in `CR3`. Set before `write_cr3`, cleared after switching away
    /// ([`Self::switch_loaded`]).
    active: AtomicU64,
    /// Private expedited registration is shared by CLONE_VM, copied by fork,
    /// and cleared by exec through creation of a fresh address space.
    membarrier_registered: AtomicBool,
    root: PhysFrame,
    /// Immutable creator budget and its resident/table accounting. Fork and
    /// exec inherit this authority; namespace changes cannot replace it.
    charges: PageCharges,
    pub(crate) oom: super::oom::Record,
    inner: SleepMutex<AddressSpaceInner>,
}

impl AddressSpace {
    /// Allocate an unbudgeted empty space copying kernel `L4[256..512]`.
    /// Exec and fork pass their inherited budget explicitly.
    pub fn new() -> Result<Self, UserVmError> {
        Self::new_with_budget(None)
    }

    /// Construct with the creator's immutable budget; exec and fork retain it.
    pub fn new_with_budget(budget: Option<Arc<MemBudget>>) -> Result<Self, UserVmError> {
        let root = paging::new_user_root().ok_or(UserVmError::OutOfMemory)?;
        let brk = Brk::with_limit(USER_MIN, MMAP_TOP).expect("USER_MIN..MMAP_TOP is valid");
        Ok(Self {
            users: AtomicU32::new(1),
            active: AtomicU64::new(0),
            membarrier_registered: AtomicBool::new(false),
            root,
            charges: PageCharges::new(budget),
            oom: super::oom::Record::new(),
            inner: SleepMutex::new(AddressSpaceInner {
                stack_bottom: USER_STACK_BOTTOM,
                stack_committed: USER_STACK_TOP,
                text_pages: 0,
                shmem: BTreeMap::new(),
                vmas: VmaMap::new(),
                brk,
                torn_down: false,
                mapped_files: BTreeMap::new(),
                images: Vec::new(),
                exe_files: Vec::new(),
                pinned_pages: BTreeMap::new(),
                writable_maps: BTreeMap::new(),
                device_refs: BTreeMap::new(),
                fault_warned: None,
                lock_future: false,
                #[cfg(feature = "ktest")]
                fail_remap_reserve: false,
            }),
        })
    }

    fn reserve(&self, pages: u64) -> Result<Reservation<'_>, MapError> {
        Reservation::new(self.budget().map(Arc::as_ref), pages).map_err(|_| MapError::Budget)
    }
    /// The immutable creator budget, shared across fork and retained by exec.
    pub(crate) fn budget(&self) -> Option<&Arc<MemBudget>> {
        self.charges.budget()
    }
    fn uncharge_tables(&self) {
        self.charges.clear_tables();
    }

    /// Resident user leaves, including shared and PROT_NONE leaves, without a walk.
    pub(crate) fn rss_pages(&self) -> u64 {
        self.charges.resident()
    }

    /// Lower-half page-table frames, excluding the root, without taking Lock 1.
    pub(crate) fn table_pages(&self) -> u64 {
        self.charges.tables()
    }

    /// Install one leaf, consume its own budget reservation only on success,
    /// and account for every lower-half table allocated along the walk.
    ///
    /// # Safety
    /// The caller holds Lock 1 (or exclusive lower-half ownership), the leaf
    /// is missing, and phys meets paging::map_user_page_counted's rules: a
    /// counted private reference, or a pinned cache frame with attrs.shared().
    unsafe fn map_leaf(
        &self,
        va: VirtAddr,
        phys: PhysFrame,
        attrs: Attrs,
        reservation: &mut impl LeafReservation,
    ) -> Result<(), MapError> {
        // SAFETY: caller guarantees the mapping's lifetime, rights and exclusion.
        unsafe { paging::map_user_page_counted(self.root, va, phys, attrs, &self.charges) }?;
        self.charges.install(reservation);
        Ok(())
    }

    /// Install one uncounted `PTE_DEVICE` leaf, charging only allocated
    /// intermediate page tables (never resident pages or frame refcounts).
    ///
    /// # Safety
    /// The caller holds Lock 1 (or exclusive lower-half ownership), the leaf
    /// is missing, `attrs.device() && !attrs.shared()`, and a live
    /// `DeviceUseRef` keeps `phys` valid until after unmap and TLB shootdown.
    unsafe fn map_device_leaf(&self, va: VirtAddr, phys: PhysFrame, attrs: Attrs) -> Result<(), MapError> {
        assert!(attrs.device() && !attrs.shared(), "map_device_leaf requires PTE_DEVICE without PTE_SHARED");
        // SAFETY: caller guarantees Lock 1, missing leaf, and DeviceUseRef lifetime.
        unsafe { paging::map_user_page_counted(self.root, va, phys, attrs, &self.charges) }?;
        Ok(())
    }

    /// Remove populated leaves including PROT_NONE, refunding only non-device charges.
    ///
    /// # Safety
    /// The caller exclusively owns the lower half (Lock 1 or &mut self),
    /// supplies an aligned user range, and retires translations before freeing
    /// each removed frame or cache pin, as paging::unmap_user_range requires.
    unsafe fn unmap_leaves(&self, start: u64, end: u64, removed: impl FnMut(paging::UserLeaf)) {
        // SAFETY: forwarded caller contract, with ordinary charge refunds.
        unsafe {
            self.unmap_leaves_accounted(start, end, /* refund */ true, removed)
        }
    }
    unsafe fn unmap_leaves_accounted(
        &self,
        start: u64,
        end: u64,
        refund: bool,
        mut removed: impl FnMut(paging::UserLeaf),
    ) {
        // SAFETY: the caller guarantees exclusion, range and retirement order.
        unsafe {
            paging::unmap_user_range(self.root, start, end, |leaf| {
                if !leaf.was_device {
                    if refund {
                        self.charges.remove();
                    } else {
                        self.charges.remove_moved();
                    }
                }
                removed(leaf);
            });
        }
    }

    /// Register private expedited barriers for every thread sharing this space.
    pub fn register_membarrier(&self) {
        self.membarrier_registered.store(true, Ordering::Release);
    }

    /// Whether private expedited barriers have been registered on this space.
    pub fn membarrier_registered(&self) -> bool {
        self.membarrier_registered.load(Ordering::Acquire)
    }

    /// Bitmask of CPUs that currently have this address space loaded in `CR3`.
    #[inline]
    pub(crate) fn active_mask(&self) -> u64 {
        self.active.load(Ordering::SeqCst)
    }

    /// Switch this CPU's `CR3` to `next`'s root (or `kernel_root()` if `None`),
    /// updating [`Self::active`] and `PerCpu::loaded_space` in shootdown-safe
    /// order: set this CPU's bit in `next` before `write_cr3`, and clear it in
    /// the previously recorded space after `write_cr3`.
    ///
    /// Skips the `CR3` reload when the recorded space is unchanged, so two
    /// threads sharing one address space keep the bit set.
    ///
    /// # Safety
    /// Interrupts must be disabled on this CPU. `next` (if `Some`) must stay
    /// alive until a later [`Self::switch_loaded`] on this CPU replaces or
    /// clears it (as `percpu::set_loaded_space` requires), and the space
    /// currently recorded in `PerCpu::loaded_space` (if non-null) must remain
    /// alive for the duration of this call.
    pub(crate) unsafe fn switch_loaded(next: Option<&AddressSpace>) {
        debug_assert!(!arch::irq::enabled(), "AddressSpace::switch_loaded called with interrupts enabled");
        let cpu = arch::cpu_index();
        let bit = 1u64 << cpu;
        let prev_ptr = arch::percpu::loaded_space();
        let next_ptr = next.map_or(core::ptr::null(), |s| s as *const AddressSpace);
        let target_root = next.map_or_else(paging::kernel_root, AddressSpace::root);
        if prev_ptr == next_ptr {
            debug_assert_eq!(
                arch::paging::active_root(),
                target_root,
                "CR3 out of step with PerCpu::loaded_space on cpu {cpu}"
            );
            return;
        }
        if let Some(next_space) = next {
            // Set before `write_cr3` so a concurrent `tlb::shoot_down` either
            // observes this CPU in `active` or orders its PTE writes before
            // our serializing `write_cr3`.
            next_space.active.fetch_or(bit, Ordering::SeqCst);
        }
        // SAFETY: `target_root` is either `kernel_root()` or a user L4 root
        // sharing kernel `L4[256..512]` verbatim, and this function maintains
        // `AddressSpace::active` and `PerCpu::loaded_space` around the write.
        unsafe { arch::paging::write_cr3(target_root.as_u64()) };
        // SAFETY: interrupts are disabled, `write_cr3` just loaded `next_ptr`'s
        // root, and the caller guarantees `next` stays alive until the next
        // `switch_loaded` replaces or clears it on this CPU.
        unsafe { arch::percpu::set_loaded_space(next_ptr) };
        if !prev_ptr.is_null() {
            // SAFETY: caller guarantees the previously recorded space stays
            // alive until after this switch completes.
            let prev_space = unsafe { &*prev_ptr };
            // Clear after `write_cr3` so every non-global TLB entry of
            // `prev_space` has been flushed from this CPU first.
            prev_space.active.fetch_and(!bit, Ordering::SeqCst);
        }
    }

    /// Add a process user, refusing zero so a retired space never revives.
    /// Panics on count overflow. Observer `Arc`s do not count as users.
    #[must_use = "a refused add means the space is retired; the caller must not use it"]
    pub fn add_user(&self) -> bool {
        self.users
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n != 0).then(|| n.checked_add(1).expect("address-space users overflow"))
            })
            .is_ok()
    }

    /// Release one process user, tearing down the space at zero.
    /// The process must first detach its CPU from this space. Panics if
    /// no user remains; observers may keep the bare root alive afterwards.
    pub fn drop_user(&self) {
        let previous = self
            .users
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .expect("dropping an address-space user at zero");
        if previous == 1 {
            self.teardown();
        }
    }

    /// Process users, excluding observer `Arc`s (exit and the ktests).
    pub fn users(&self) -> u32 {
        self.users.load(Ordering::Acquire)
    }

    /// Parse and load a static ELF64 image into a brand-new [`AddressSpace`]
    /// (`PT_INTERP` refused, as in M6).
    ///
    /// On any validation or allocation error, leaves kernel frames unchanged.
    pub fn from_elf(
        image: &[u8],
        argv: &[&[u8]],
        envp: &[&[u8]],
        execfn: &[u8],
        random: [u8; 16],
    ) -> Result<(Self, LoadedProgram), UserVmError> {
        let plan = LoadedElf::parse(image).map_err(UserVmError::from)?;
        Self::from_images(
            ElfImage { plan: &plan, source: &ImageSource::Bytes(alloc::borrow::Cow::Borrowed(image)), file: None },
            None,
            argv,
            envp,
            execfn,
            random,
        )
    }

    /// Load a main image and, when it names one, its interpreter into a
    /// brand-new [`AddressSpace`] (ARCHITECTURE section 8, "Dynamic linking").
    ///
    /// `main` is planned by `LoadedElf::parse`, `parse_headers` or `parse_headers_with_pie_base`
    /// (`ET_DYN` at `PIE_BASE`, `ET_EXEC` where it says); `interp` by
    /// `LoadedElf::parse_interp_headers` at `INTERP_BASE`, given exactly when `main`
    /// has `PT_INTERP` (`InvalidArg` otherwise), after `validate_interp`
    /// accepts the separately read path. With an interpreter,
    /// `AT_BASE` is its load bias, `AT_PHDR`/`AT_ENTRY` stay the main image's,
    /// and the process starts at the interpreter's entry; `brk` is always the
    /// main image's. The images and the user stack with its guard page are
    /// checked to be disjoint ([`LayoutClash`]) before any frame is mapped.
    ///
    /// On any validation or allocation error, leaves kernel frames unchanged.
    pub fn from_images(
        main: ElfImage<'_>,
        interp: Option<ElfImage<'_>>,
        argv: &[&[u8]],
        envp: &[&[u8]],
        execfn: &[u8],
        random: [u8; 16],
    ) -> Result<(Self, LoadedProgram), UserVmError> {
        Self::from_images_with_stack(
            main,
            interp,
            argv,
            envp,
            execfn,
            random,
            lumen_vm::StackSize::DEFAULT,
            u64::MAX,
            None,
            false,
        )
    }

    /// Load with `stack_size`'s page-rounded 128 KiB..=256 MiB reservation,
    /// enforcing `rlimit_as` (`RLIMIT_AS`) against the new image's ELF segments
    /// plus initial committed stack pages before mapping frames.
    #[allow(clippy::too_many_arguments)]
    pub fn from_images_with_stack(
        main: ElfImage<'_>,
        interp: Option<ElfImage<'_>>,
        argv: &[&[u8]],
        envp: &[&[u8]],
        execfn: &[u8],
        random: [u8; 16],
        stack_size: lumen_vm::StackSize,
        rlimit_as: u64,
        budget: Option<Arc<MemBudget>>,
        vdso: bool,
    ) -> Result<(Self, LoadedProgram), UserVmError> {
        // Validate the initial stack before allocating any page-table root.
        let stack = StackPages::build(main, interp, argv, envp, execfn, random, stack_size, vdso)?;
        let space = Self::new_with_budget(budget)?;
        let prog = space.commit_loaded_elf(main, interp, &stack, rlimit_as)?;
        Ok((space, prog))
    }

    /// Physical frame of this address space's L4 root (lock-free, immutable).
    #[inline]
    pub fn root(&self) -> PhysFrame {
        self.root
    }

    /// Copy VM metadata and counted user leaves, including `PROT_NONE`,
    /// into a new space. Leaves of private VMAs become read-only in both spaces;
    /// shared anonymous pages are populated first so untouched pages share.
    /// Page-cache leaves are never copied, nor private file copies wholly past
    /// EOF; both refault in the child. Mapping sharing is unrelated to `PTE_SHARED`,
    /// which marks an uncounted page-cache leaf.
    ///
    /// Allocation/count exhaustion and failed file-size reads return
    /// `OutOfMemory`; a torn-down parent also returns `OutOfMemory` (and
    /// asserts in debug builds). Invalid page-table states are invariant
    /// violations. Missing shared anonymous pages are counted before
    /// population; a conservative table allowance and 16-frame reserve
    /// refuse requests that would exhaust the current free-frame snapshot.
    /// Other allocations can still consume those frames after the check.
    /// On failure the child is released outside both locks, parent private
    /// leaves may remain read-only, and newly populated shared anonymous
    /// pages stay as demand-zero-equivalent pages; the object owns a reference
    /// in addition to each leaf. DONTFORK VMAs are skipped, LOCKED is cleared,
    /// and mapped_files/shmem retain only objects referenced by child VMAs.
    pub fn fork_copy(self: &Arc<Self>) -> Result<Arc<Self>, UserVmError> {
        self.fork_copy_inner(ForkSeams { before_register: || {}, before_sizes: || {}, after_precount: || {} })
    }

    /// Run a test hook after child mapper registration, `file_sizes`, and the
    /// shared-anonymous precount, without bypassing the production check,
    /// population, or rollback paths (used for allocator contention and for
    /// B7's post-registration truncate race).
    #[cfg(feature = "ktest")]
    pub(super) fn fork_copy_after_precount(
        self: &Arc<Self>,
        after_precount: impl FnOnce(),
    ) -> Result<Arc<Self>, UserVmError> {
        self.fork_copy_inner(ForkSeams { before_register: || {}, before_sizes: || {}, after_precount })
    }

    fn fork_copy_inner<R: FnOnce(), S: FnOnce(), P: FnOnce()>(
        self: &Arc<Self>,
        seams: ForkSeams<R, S, P>,
    ) -> Result<Arc<Self>, UserVmError> {
        // Declared first: rollback drops the child (and its `Mapped` entries)
        // only after both Lock 1s are released.
        let child = Arc::new(Self::new_with_budget(self.budget().cloned())?);
        child.membarrier_registered.store(self.membarrier_registered(), Ordering::Release);
        let parent = self.inner.lock();
        if parent.torn_down {
            debug_assert!(false, "fork_copy requires a live parent");
            return Err(UserVmError::OutOfMemory);
        }
        let mut copied = child.inner.lock();
        copied.vmas = parent.vmas.fork_map();
        let AddressSpaceInner { vmas, device_refs, .. } = &mut *copied;
        for vma in vmas.iter() {
            ensure_device_ref(device_refs, vma);
        }
        assert_device_refs_consistent(&copied);
        copied.brk = parent.brk;
        copied.stack_bottom = parent.stack_bottom;
        copied.stack_committed = parent.stack_committed;
        copied.text_pages = parent.text_pages;
        copied.images = parent.images.clone();
        copied.shmem = parent
            .shmem
            .iter()
            .filter(|(id, _)| vmas_reference_object(&copied.vmas, **id))
            .map(|(&id, object)| (id, object.clone()))
            .collect();
        for object in copied.shmem.values() {
            object.register(&child);
        }
        for v in parent.vmas.iter().filter(|v| v.flags.contains(VmaFlags::DONTFORK)) {
            ImageRange::trim(&mut copied.images, v.start, v.end);
        }
        (seams.before_register)();
        // Register the child before reading sizes, while both Lock 1s exclude
        // faults and invalidation (ARCHITECTURE section 5, B7): a truncate
        // that snapshotted mappers before this registration has already set
        // the new size that `file_sizes` reads next; one snapshotting after
        // holds `child` and waits on `child.inner` until this copy finishes.
        copied.mapped_files = parent
            .mapped_files
            .iter()
            .filter(|(id, _)| copied.vmas.iter().any(|v| matches!(v.backing, Backing::File(f) if f.file_id == **id)))
            .map(|(&id, m)| (id, m.fork_for(&child, &copied.vmas)))
            .collect();
        copied.exe_files = parent.exe_files.clone();
        sync_writable_vmas(&mut copied);
        (seams.before_sizes)();
        let mut populated = 0;
        let result = file_sizes(&copied).and_then(|sizes| {
            self.fork_check_shared_anon(&parent)?;
            (seams.after_precount)();
            self.fork_populate_shared_anon(&parent, &mut populated)?;
            self.fork_share_leaves(&parent, &child, &mut copied, &sizes)
        });
        tlb::shoot_down(self, Shoot::Full);
        drop(copied);
        drop(parent);
        if let Err(error) = &result
            && populated != 0
        {
            log::warn!(target: "mm", "failed fork ({error:?}) retained {populated} demand-zero shared anonymous pages");
        }
        result?;
        Ok(child)
    }

    /// Refuse eager population that would consume the free-frame snapshot,
    /// leaving 16 frames (64 KiB) for other work. Count each missing leaf and
    /// conservatively allow every intermediate table its walk could need.
    /// Lock 1 stabilizes the leaves; this check does not reserve physical RAM.
    fn fork_check_shared_anon(&self, parent: &AddressSpaceInner) -> Result<(), UserVmError> {
        const RESERVE: usize = 16;
        let budget = frame::free_frames().saturating_sub(RESERVE);
        let mut needed = 0;
        for vma in parent.vmas.iter() {
            if vma.flags.contains(VmaFlags::DONTFORK) {
                continue;
            }
            let Backing::SharedAnon { .. } = vma.backing else {
                continue;
            };
            for addr in (vma.start..vma.end).step_by(PAGE_SIZE as usize) {
                if shared_anon_page(parent, vma, addr).is_none() {
                    break;
                }
                let va = VirtAddr::new(addr).expect("valid VMA");
                match paging::walk_user(self.root, va).end() {
                    WalkEnd::Mapped(_) | WalkEnd::ProtNone(_) => {}
                    WalkEnd::NotPresent(level) => {
                        needed += usize::from(level.number());
                        if needed > budget {
                            return Err(UserVmError::OutOfMemory);
                        }
                    }
                    WalkEnd::Unreadable(level, frame) => panic!("unreadable user table {frame} at {level:?} for {va}"),
                }
            }
        }
        Ok(())
    }

    /// Populate missing shared anonymous leaves under parent Lock 1,
    /// recording successful pages even if a later allocation fails.
    fn fork_populate_shared_anon(&self, parent: &AddressSpaceInner, populated: &mut usize) -> Result<(), UserVmError> {
        for vma in parent.vmas.iter() {
            if matches!(vma.backing, Backing::SharedAnon { .. }) && !vma.flags.contains(VmaFlags::DONTFORK) {
                for addr in (vma.start..vma.end).step_by(PAGE_SIZE as usize) {
                    let Some((object, offset)) = shared_anon_page(parent, vma, addr) else {
                        break;
                    };
                    let va = VirtAddr::new(addr).expect("valid VMA");
                    match paging::walk_user(self.root, va).end() {
                        WalkEnd::Mapped(_) | WalkEnd::ProtNone(_) => {}
                        WalkEnd::NotPresent(_) => {
                            let mut reservation = self.reserve(1).map_err(fork_map_error)?;
                            // SAFETY: parent Lock 1 is held; this missing
                            // leaf takes a counted reference to the object-owned page.
                            unsafe {
                                self.map_shared_anon(object, offset, va, prot_to_attrs(vma.prot), &mut reservation)
                            }
                            .map_err(fork_map_error)?;
                            *populated += 1;
                        }
                        WalkEnd::Unreadable(level, frame) => {
                            panic!("unreadable user table {frame} at {level:?} for {va}")
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Copy counted and device leaves while both Lock 1 guards remain held. `_copied`
    /// proves the child's lock is held; fork_copy flushes the parent before
    /// publishing the child or releasing either guard on failure.
    fn fork_share_leaves(
        &self,
        parent: &AddressSpaceInner,
        child: &Self,
        _copied: &mut AddressSpaceInner,
        sizes: &BTreeMap<u64, Option<u64>>,
    ) -> Result<(), UserVmError> {
        let mut count = 0;
        let mut addr = USER_MIN;
        while let Some((va, leaf)) = next_user_leaf(self.root, &mut addr, USER_MAX) {
            let vma = parent.vmas.find(va.as_u64()).expect("every user leaf has a VMA");
            if !fork_inherits(parent, vma, va, &leaf, sizes) {
                continue;
            }
            if !leaf.device {
                count += 1;
            }
        }
        let mut reservation = child.reserve(count).map_err(fork_map_error)?;
        let mut addr = USER_MIN;
        while let Some((va, leaf)) = next_user_leaf(self.root, &mut addr, USER_MAX) {
            let vma = parent.vmas.find(va.as_u64()).expect("every user leaf has a VMA");
            if !fork_inherits(parent, vma, va, &leaf, sizes) {
                continue;
            }
            let mut attrs =
                if leaf.present { Attrs::for_user(true, leaf.writable, leaf.executable) } else { Attrs::USER_NONE };
            if leaf.device {
                let cache = leaf.cache().expect("device leaf has an explicit cache attribute");
                let attrs = attrs.with_user_cache(cache).with_device(true);
                // SAFETY: child Lock 1 is held, its leaf is missing, and the
                // child holds its own DeviceUseRef in `copied.device_refs`.
                unsafe { child.map_device_leaf(va, leaf.phys, attrs) }.map_err(fork_map_error)?;
                continue;
            }
            if !vma.backing.is_shared() {
                attrs = attrs.without_writable();
                if leaf.writable {
                    // SAFETY: parent Lock 1 excludes mutations. The full
                    // flush in fork_copy retires removed rights on success
                    // and failure, before child publication or release.
                    unsafe { paging::protect_user_page(self.root, va, attrs) }
                        .expect("walk just found the parent leaf");
                }
            }
            // SAFETY: the parent's leaf keeps a reference under Lock 1;
            // its private PTE is write-protected. The full flush follows
            // before the child is published, retiring cached write access.
            let reference = unsafe { frame::UserFrame::share_leaf(leaf.phys) }.ok_or_else(|| {
                log::error!(target: "mm", "fork reference count overflow for frame {}", leaf.phys);
                UserVmError::OutOfMemory
            })?;
            // SAFETY: child Lock 1 is held and its missing leaf takes the
            // additional counted reference.
            unsafe { map_user_frame(child, va, reference, attrs, &mut reservation) }.map_err(fork_map_error)?;
        }
        Ok(())
    }

    /// Parse and load a static ELF64 image into this empty address space.
    ///
    /// Validates the ELF and stack before mutating page tables; on any error,
    /// rolls back so no frames are leaked and the address space stays empty.
    #[allow(dead_code)] // public AddressSpace API
    pub fn load_elf(
        &self,
        image: &[u8],
        argv: &[&[u8]],
        envp: &[&[u8]],
        execfn: &[u8],
        random: [u8; 16],
    ) -> Result<LoadedProgram, UserVmError> {
        let plan = LoadedElf::parse(image).map_err(UserVmError::from)?;
        let main =
            ElfImage { plan: &plan, source: &ImageSource::Bytes(alloc::borrow::Cow::Borrowed(image)), file: None };
        let stack = StackPages::build(main, None, argv, envp, execfn, random, lumen_vm::StackSize::DEFAULT, false)?;
        self.commit_loaded_elf(main, None, &stack, u64::MAX)
    }

    /// Map `main`, its interpreter if any, and the initial stack into this
    /// empty address space, starting at the interpreter's entry if there is
    /// one (else the main image's) with the main image's `brk`.
    ///
    /// The images' page ranges and the user stack with its guard page are
    /// checked to be disjoint (and within `rlimit_as` when finite) before any
    /// frame is mapped; on any later error every image's pages and the stack's
    /// are unmapped and released.
    fn commit_loaded_elf(
        &self,
        main: ElfImage<'_>,
        interp: Option<ElfImage<'_>>,
        stack: &StackPages,
        rlimit_as: u64,
    ) -> Result<LoadedProgram, UserVmError> {
        let mut inner = self.inner.lock();
        if inner.torn_down || !inner.vmas.is_empty() {
            return Err(UserVmError::InvalidArg);
        }
        debug_assert!(inner.images.is_empty(), "image names in an address space with no VMAs");

        let main_ranges = main.plan.mapped_ranges();
        let interp_ranges = interp.map(|i| i.plan.mapped_ranges()).unwrap_or_default();
        check_layout(&main_ranges, &interp_ranges, stack.bottom, stack.vdso)?;
        let mapped_ranges: alloc::vec::Vec<MappedRange> = main_ranges.into_iter().chain(interp_ranges).collect();

        let mut new_vmas = VmaMap::new();
        for range in &mapped_ranges {
            new_vmas.map_fixed_noreplace(range.start, range.end - range.start, perm_to_prot(range.perm))?;
        }
        if stack.vdso {
            new_vmas.map(
                MapPlace::FixedNoReplace(VVAR_BASE),
                PAGE_SIZE,
                Prot::READ,
                Backing::Special { kind: SpecialKind::Vvar, offset: 0 },
            )?;
            new_vmas.map(
                MapPlace::FixedNoReplace(VDSO_BASE),
                VDSO_PAGES as u64 * PAGE_SIZE,
                Prot::READ | Prot::EXEC,
                Backing::Special { kind: SpecialKind::Vdso, offset: 0 },
            )?;
        }
        new_vmas.map_stack(stack.bottom, USER_STACK_TOP - stack.bottom, Prot::READ | Prot::WRITE)?;

        let stack_buf = stack.buf.as_slice();
        let stack_eager_start = USER_STACK_TOP - stack_buf.len() as u64;
        // Linux v6.12 `fs/exec.c::setup_arg_pages` expands the initial stack
        // VMA downward by 128 KiB (capped by the reservation bottom).
        const INITIAL_STACK_EXPAND: u64 = 128 * 1024;
        let stack_committed =
            stack.bottom.max(lumen_vm::align_down_page(stack_eager_start.saturating_sub(INITIAL_STACK_EXPAND)));
        let stack_bounds = StackBounds::new(stack.bottom, stack_committed);
        new_vmas.check_expand(VmLimits { rlimit_as, ..VmLimits::UNLIMITED }, stack_bounds, 0, false, None)?;

        let initial_brk = main.plan.initial_brk;
        // `brk` grows up to the mmap area, or, for an image above it, up to
        // the stack's guard page (never over it: `Brk::set` stops only at
        // VMAs, and the guard page is none), or to the top of user space.
        let brk_limit = if initial_brk <= MMAP_TOP {
            MMAP_TOP
        } else if initial_brk < stack.bottom {
            stack.bottom - PAGE_SIZE
        } else {
            USER_MAX
        };
        // Single pass over main's `PT_LOAD` segments matching Linux v6.12
        // `fs/binfmt_elf.c::load_elf_binary`:
        // - `start_data = max(p_vaddr)` and `end_data = max(p_vaddr + p_filesz)`
        //   across every `PT_LOAD` (no write/filesz filter) for `check_data_rlimit`;
        // - `start_code..end_code` across executable segments for `statm.text`.
        let mut data_start = 0u64;
        let mut data_end = 0u64;
        let mut code_start = u64::MAX;
        let mut code_end = 0u64;
        for seg in main.plan.segments() {
            let seg_end = seg.vaddr.saturating_add(seg.filesz as u64);
            data_start = data_start.max(seg.vaddr);
            data_end = data_end.max(seg_end);
            if seg.perm.exec && seg.filesz > 0 {
                code_start = code_start.min(seg.vaddr);
                code_end = code_end.max(seg_end);
            }
        }
        let elf_data_len = data_end.saturating_sub(data_start);
        let text_pages = if code_start < code_end {
            let start = lumen_vm::align_down_page(code_start);
            let end = lumen_vm::align_up_page(code_end).unwrap_or(lumen_vm::align_down_page(code_end));
            end.saturating_sub(start) / PAGE_SIZE
        } else {
            0
        };
        let new_brk = Brk::with_limit_and_data(initial_brk, brk_limit, elf_data_len)?;

        let load_result = (|| -> Result<(), UserVmError> {
            for image in core::iter::once(main).chain(interp) {
                self.map_elf_image_locked(image)?;
            }

            // Eagerly map ONLY the top pages required by `build_initial_stack`.
            let mut va_addr = stack_eager_start;
            while va_addr < USER_STACK_TOP {
                let va = VirtAddr::new(va_addr).ok_or(UserVmError::InvalidArg)?;
                // SAFETY: Lock 1 is held and this is a fresh stack leaf.
                unsafe { map_zeroed_user_page(self, va, Attrs::USER_RW) }.map_err(map_error_vm)?;
                va_addr += PAGE_SIZE;
            }
            self.write_mapped_bytes_locked(stack_eager_start, stack_buf)?;
            if stack.vdso {
                for vma in new_vmas.iter().filter(|v| matches!(v.backing, Backing::Special { .. })) {
                    let mut addr = vma.start;
                    while addr < vma.end {
                        self.map_special(vma, VirtAddr::new(addr).expect("user address"))?;
                        addr += PAGE_SIZE;
                    }
                }
            }
            Ok(())
        })();

        if let Err(err) = load_result {
            // Roll back all partially mapped pages so no frames leak.
            for range in &mapped_ranges {
                self.unmap_range_locked(&mut inner, range.start, range.end);
            }
            self.unmap_range_locked(&mut inner, stack_eager_start, USER_STACK_TOP);
            if stack.vdso {
                self.unmap_range_locked(&mut inner, VVAR_BASE, MMAP_TOP);
            }
            return Err(err);
        }

        inner.vmas = new_vmas;
        inner.brk = new_brk;
        inner.stack_bottom = stack.bottom;
        inner.stack_committed = stack_committed;
        inner.text_pages = text_pages;
        for image in core::iter::once(main).chain(interp) {
            if let Some(file) = image.file {
                name_image_locked(&mut inner.images, image.plan, file);
            }
            if let ImageSource::File(guard) = image.source {
                inner.exe_files.push(Arc::clone(guard));
            }
        }
        let entry = interp.map_or(main.plan.entry, |i| i.plan.entry);
        Ok(LoadedProgram { entry, rsp: stack.initial.rsp, initial_brk })
    }

    /// Map one validated ELF image's pages (`plan.plan_pages()`), copying its
    /// file bytes from `image.source`. The caller holds `inner` and has checked
    /// the image's ranges are free; on error it unmaps what was mapped.
    fn map_elf_image_locked(&self, image: ElfImage<'_>) -> Result<(), UserVmError> {
        for action in image.plan.plan_pages() {
            match action {
                PageAction::MapZero { vaddr, page_count, perm } => {
                    let attrs = prot_to_attrs(perm_to_prot(perm));
                    for i in 0..page_count {
                        let va = VirtAddr::new(vaddr + i * PAGE_SIZE).ok_or(UserVmError::InvalidArg)?;
                        // SAFETY: Lock 1 is held and the validated ELF page is missing.
                        unsafe { map_zeroed_user_page(self, va, attrs) }.map_err(map_error_vm)?;
                    }
                }
                PageAction::UpdatePerm { vaddr, perm } => {
                    let va = VirtAddr::new(vaddr).ok_or(UserVmError::InvalidArg)?;
                    let attrs = prot_to_attrs(perm_to_prot(perm));
                    // SAFETY: `self.root` is owned by `self` and `inner` lock is held.
                    unsafe { paging::protect_user_page(self.root, va, attrs) }.map_err(|_| UserVmError::InvalidArg)?;
                    tlb::shoot_down(self, Shoot::Pages(va.as_u64()..va.as_u64() + PAGE_SIZE));
                }
                PageAction::CopyBytes { vaddr, file_offset, len } => {
                    let mut buffer = [0u8; PAGE_SIZE as usize];
                    for off in (0..len).step_by(buffer.len()) {
                        let count = (len - off).min(buffer.len());
                        // Nested ext4 snap-gate read (depth > 0, #658): exec
                        // has held the volume's gate since `execve` /
                        // `Image::parse` (before taking Lock 1), so this read
                        // passes immediately without blocking on a closer.
                        image
                            .source
                            .read_exact((file_offset + off) as u64, &mut buffer[..count])
                            .map_err(UserVmError::ImageRead)?;
                        self.write_mapped_bytes_locked(vaddr + off as u64, &buffer[..count])?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Eagerly map a fixed page-aligned user region `[start, start + aligned_len)`
    /// with `prot` and copy `bytes` into it at offset 0 (for kernel test runners).
    pub fn map_eager_with_bytes(&self, start: u64, len: u64, prot: Prot, bytes: &[u8]) -> Result<(), UserVmError> {
        let aligned_len = lumen_vm::align_up_page(len.max(PAGE_SIZE)).ok_or(UserVmError::InvalidArg)?;
        if (bytes.len() as u64) > aligned_len {
            return Err(UserVmError::InvalidArg);
        }
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Err(UserVmError::InvalidArg);
        }
        inner.vmas.map_fixed_noreplace(start, aligned_len, prot)?;
        let attrs = prot_to_attrs(prot);
        let mut addr = start;
        let end = start + aligned_len;
        while addr < end {
            let va = VirtAddr::new(addr).ok_or(UserVmError::InvalidArg)?;
            // SAFETY: Lock 1 is held and the new VMA's leaf is missing.
            if let Err(err) = unsafe { map_zeroed_user_page(self, va, attrs) } {
                self.unmap_range_locked(&mut inner, start, addr);
                let _ = inner.vmas.unmap(start, aligned_len);
                return Err(map_error_vm(err));
            }
            addr += PAGE_SIZE;
        }
        if !bytes.is_empty() {
            self.write_mapped_bytes_locked(start, bytes)?;
        }
        Ok(())
    }

    /// Unlimited convenience wrapper around [`Self::mmap_anon_with_limits`] for ktests.
    #[cfg(feature = "ktest")]
    pub fn mmap_anon(
        self: &Arc<Self>,
        hint: u64,
        len: u64,
        prot: Prot,
        flags: u64,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        self.mmap_anon_with_limits(hint, len, prot, flags, VmLimits::UNLIMITED, lock)
    }

    /// Register a lazy anonymous VMA (`mmap(2)` with `MAP_ANONYMOUS`), enforcing
    /// `limits` (`RLIMIT_AS` and `RLIMIT_DATA`).
    ///
    /// Supports `MAP_PRIVATE` or `MAP_SHARED`, `MAP_FIXED`, `MAP_FIXED_NOREPLACE`,
    /// and `PROT_NONE`. For `MAP_FIXED`, unmaps and releases any replaced leaves
    /// and flushes the TLB. The flags checked, [`Self::map_anon_at_with_limits`] maps.
    pub fn mmap_anon_with_limits(
        self: &Arc<Self>,
        hint: u64,
        len: u64,
        prot: Prot,
        flags: u64,
        limits: VmLimits,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        let anon = u64::from(general::MAP_ANONYMOUS);
        let priv_flag = u64::from(general::MAP_PRIVATE);
        let shared_flag = u64::from(general::MAP_SHARED);
        if (flags & anon) == 0 {
            return Err(UserVmError::InvalidArg);
        }
        let share_bits = flags & (priv_flag | shared_flag);
        if share_bits != priv_flag && share_bits != shared_flag {
            return Err(UserVmError::InvalidArg);
        }
        self.map_anon_at_with_limits(
            map_place(hint, flags),
            len,
            prot,
            if share_bits == shared_flag { Sharing::Shared } else { Sharing::Private },
            limits,
            lock,
        )
    }

    /// Unlimited convenience wrapper around [`Self::map_anon_at_with_limits`] for ktests.
    #[cfg(feature = "ktest")]
    pub fn map_anon_at(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        sharing: Sharing,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        self.map_anon_at_with_limits(place, len, prot, sharing, VmLimits::UNLIMITED, lock)
    }

    /// Register a lazy anonymous VMA of `len` bytes with `prot` where `place`
    /// says, sharing across fork exactly when `sharing` is `Shared` (used by
    /// `mmap_anon_with_limits` and `mmap` of `/dev/zero`), enforcing `RLIMIT_AS`
    /// and `RLIMIT_DATA`.
    pub fn map_anon_at_with_limits(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        sharing: Sharing,
        limits: VmLimits,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        self.mmap_zero_with_limits(place, len, prot, sharing, limits, lock, false)
    }

    /// Anonymous zero pages with a file mount's execute ceiling. Linux v6.12
    /// do_mmap applies path_noexec before mmap_zero replaces the file backing;
    /// the cleared VM_MAYEXEC remains effective for later mprotect calls.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_zero_with_limits(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        sharing: Sharing,
        limits: VmLimits,
        lock: MapLock,
        noexec: bool,
    ) -> Result<u64, UserVmError> {
        if noexec && prot.exec() {
            return Err(UserVmError::Permission);
        }
        // Declared before `inner`, so dropped after it is released.
        let mut gone_files = GoneFiles::new();
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Err(UserVmError::OutOfMemory);
        }
        let object = if sharing == Sharing::Shared {
            Some((
                NEXT_SHARED_ANON_ID
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                    .map_err(|_| UserVmError::OutOfMemory)?,
                Arc::new(SharedAnon {
                    size: lumen_vm::align_up_page(len).ok_or(UserVmError::InvalidArg)?,
                    pages: SleepMutex::new(BTreeMap::new()),
                    spaces: SleepMutex::new(Vec::new()),
                }),
            ))
        } else {
            None
        };
        let backing = object.as_ref().map_or(Backing::Anonymous, |o| Backing::SharedAnon { object_id: o.0, offset: 0 });
        let stack = inner.stack_bounds();
        let mapped = inner.map_locked(lock, |vmas| vmas.map_with_limits(place, len, prot, backing, limits, stack))?;
        if noexec {
            inner.vmas.set_flag(mapped.start, len, VmaFlags::NOEXEC, true)?;
        }
        if let Some((id, object)) = object {
            object.register(self);
            inner.shmem.insert(id, object);
        }
        self.unmap_vmas_locked(&mut inner, &mapped.unmapped, &mut gone_files);
        Ok(mapped.start)
    }

    /// Unlimited convenience wrapper around [`Self::mmap_file_with_limits`] for ktests.
    #[cfg(feature = "ktest")]
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_file(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        file: MappedFile,
        offset: u64,
        sharing: Sharing,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        self.mmap_file_with_limits(place, len, prot, file, offset, sharing, VmLimits::UNLIMITED, lock)
    }

    /// Ktest-only variant of [`Self::mmap_file`] that runs `after_seal_check`
    /// right after `TmpfsInode::try_add_writable_mapping` returns `Writable`
    /// or `StripMayWrite` (with Lock 1 held and Lock 4 released) and before
    /// `map_locked` / `sync_writable_vmas`.
    #[cfg(feature = "ktest")]
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_file_with_seal_hook(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        file: MappedFile,
        offset: u64,
        sharing: Sharing,
        lock: MapLock,
        after_seal_check: impl FnOnce(),
    ) -> Result<u64, UserVmError> {
        self.mmap_file_with_limits_inner(
            place,
            len,
            prot,
            file,
            offset,
            sharing,
            VmLimits::UNLIMITED,
            lock,
            after_seal_check,
        )
    }

    /// Register a lazy file-backed VMA over `[offset, offset + len)` of the
    /// file `file` holds open (`mmap(2)` of a file descriptor, whose open
    /// reference it is), shared or private as `sharing` says, enforcing
    /// `RLIMIT_AS` and `RLIMIT_DATA`. A `Shared` mapping may be made writable
    /// only if `file`'s description is open `O_RDWR` ([`MappedFile::of`]):
    /// `PROT_WRITE` on one that isn't is refused (`Access`), now and at a later
    /// `mprotect`. A file with no pages to map (anything but a regular `ext4`
    /// or `tmpfs` file) is `NoDev`. `offset` must be page-aligned (`Misaligned`).
    ///
    /// It doesn't check that the descriptor is open for reading: Linux
    /// refuses `mmap` of one that isn't (`EACCES`), and the syscall checks
    /// that before calling this.
    ///
    /// Nothing is mapped until a fault ([`Self::handle_page_fault_with`]). Takes
    /// `self: &Arc<Self>` so it can register this space on the inode's
    /// [`Mappers`] list (via [`Mapped`]) when inserting the file's
    /// `mapped_files` entry under Lock 1, before any fault can map a page of
    /// it. The address space keeps one inode open reference and registration
    /// while any VMA maps the file. Each mapped description separately retains
    /// its mount and writer references until its last VMA disappears; retired
    /// references drop after `inner` and the TLB shootdown. `/proc/<pid>/maps`
    /// uses the first live description's recorded name for that inode.
    /// `MAP_FIXED` releases what it replaces as `munmap` does.
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_file_with_limits(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        file: MappedFile,
        offset: u64,
        sharing: Sharing,
        limits: VmLimits,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        self.mmap_file_with_limits_inner(place, len, prot, file, offset, sharing, limits, lock, || {})
    }

    #[allow(clippy::too_many_arguments)]
    fn mmap_file_with_limits_inner(
        self: &Arc<Self>,
        place: MapPlace,
        len: u64,
        prot: Prot,
        file: MappedFile,
        offset: u64,
        sharing: Sharing,
        limits: VmLimits,
        lock: MapLock,
        after_seal_check: impl FnOnce(),
    ) -> Result<u64, UserVmError> {
        use crate::vfs::tmpfs::{self, MmapSeal};

        let MappedFile { mut guard, mut kept, may_write } = file;
        let (shared, mut may_write) = match sharing {
            Sharing::Private => (false, true),
            Sharing::Shared => (true, may_write),
        };
        let inode = Arc::clone(kept.inode());
        if !page_cache::mappable(&*inode) {
            return Err(UserVmError::NoDev);
        }
        // Linux v6.12 mm/mmap.c:do_mmap checks path_noexec and clears
        // VM_MAYEXEC. NOEXEC below preserves that denial across mprotect.
        let noexec = lumen_vfs::mount::restricted(
            crate::vfs::tables(),
            &*inode,
            guard.path().as_ref(),
            lumen_vfs::mount::MountPolicy::NOEXEC,
        )
        .map_err(|_| UserVmError::InvalidArg)?;
        if noexec && prot.exec() {
            return Err(UserVmError::Permission);
        }
        if shared && may_write {
            // Linux keeps the writable file description for the mapping's life.
            // OpenGuard uses its actual Path, including a detached/foreign bind.
            guard.hold_mount_writer(crate::vfs::tables()).map_err(|_| UserVmError::Vm(VmError::Access))?;
        }
        let (location, writer) = guard.take_mount_refs();
        kept.mount = match writer {
            Some(writer) => KeptMount::Write(writer),
            None => KeptMount::Read(location),
        };
        let open_id = kept.open_id();
        let file_id = file_id_of(&*inode);
        // Declared before `inner`, so dropped after it is released.
        let mut spare = Some(kept);
        let mut spare_guard = Some(guard);
        let mut gone_files = GoneFiles::new();
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Err(UserVmError::OutOfMemory);
        }
        // For shared may-write mappings of tmpfs/memfd inodes, check seals and
        // raise `writable_vmas` together under Lock 4 (Lock 1 -> Lock 4 is in
        // order) so a concurrent `F_SEAL_WRITE` and a new writable mapping
        // cannot both succeed. `MmapSeal::Writable` carries the RAII
        // `WritableReservation` guard, which stays live until
        // `sync_writable_vmas` commits the permanent count (and releases the
        // tentative +1 either way on return).
        let mut _reservation = None;
        if shared
            && may_write
            && let Some(tmpfs) = tmpfs::as_tmpfs(&*inode)
        {
            match tmpfs.try_add_writable_mapping(prot.write()) {
                MmapSeal::Writable(res) => {
                    _reservation = Some(res);
                    after_seal_check();
                }
                MmapSeal::StripMayWrite => {
                    may_write = false;
                    after_seal_check();
                }
                MmapSeal::Refuse => return Err(UserVmError::Permission),
            }
        }
        let mapping = FileMapping { open_id, file_id, offset, shared, may_write };
        let stack = inner.stack_bounds();
        let mapped = inner
            .map_locked(lock, |vmas| vmas.map_with_limits(place, len, prot, Backing::File(mapping), limits, stack))?;
        if noexec {
            inner.vmas.set_flag(mapped.start, len, VmaFlags::NOEXEC, true)?;
        }
        if let alloc::collections::btree_map::Entry::Vacant(slot) = inner.mapped_files.entry(file_id) {
            slot.insert(Mapped::register(
                spare.take().expect("taken once"),
                spare_guard.take().expect("taken once"),
                self,
            ));
        }
        let entry = inner.mapped_files.get_mut(&file_id).expect("registered file");
        if !entry.kept.iter().any(|k| k.open_id() == open_id) {
            entry.kept.push(spare.take().expect("new open reference"));
        }
        if shared && may_write {
            entry.tracks_writable = true;
        }
        self.unmap_vmas_locked(&mut inner, &mapped.unmapped, &mut gone_files);
        sync_writable_vmas(&mut inner);
        Ok(mapped.start)
    }

    /// Whether this address space currently holds any `Backing::Device` VMA.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
    pub fn has_device_mappings(&self) -> bool {
        !self.inner.lock().device_refs.is_empty()
    }

    /// Unlimited convenience wrapper around [`Self::mmap_device_with_limits`].
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
    pub fn mmap_device(
        &self,
        place: MapPlace,
        len: u64,
        prot: Prot,
        handle: &DeviceHandle,
        offset: u64,
    ) -> Result<u64, UserVmError> {
        self.mmap_device_with_limits(place, len, prot, handle, offset, VmLimits::UNLIMITED, MapLock::UNLIMITED)
    }

    /// Eagerly map `[offset, offset + aligned_len)` of the registered device
    /// object `handle` as uncounted `PTE_DEVICE` leaves, enforcing `limits`
    /// (`RLIMIT_AS`).
    ///
    /// Each page receives the physical frame and explicit cache attribute
    /// (`Cache::Uncached` or `Cache::WriteBack`) supplied by
    /// [`DeviceObject::page_at`]. Takes a VMA use reference on `handle`'s
    /// registry entry. Page lookup and table allocation precede displacement,
    /// so failure preserves a fixed target. MCL_FUTURE leaves these VMAs unlocked.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first non-ktest caller: X3b (#735)
    #[allow(clippy::too_many_arguments)]
    pub fn mmap_device_with_limits(
        &self,
        place: MapPlace,
        len: u64,
        prot: Prot,
        handle: &DeviceHandle,
        offset: u64,
        limits: VmLimits,
        lock: MapLock,
    ) -> Result<u64, UserVmError> {
        if len == 0 {
            return Err(UserVmError::InvalidArg);
        }
        if !lumen_vm::is_page_aligned(offset) {
            return Err(UserVmError::Vm(VmError::Misaligned));
        }
        let aligned_len = lumen_vm::align_up_page(len).ok_or(UserVmError::Vm(VmError::InvalidRange))?;
        // Declared before `inner`, so dropped after Lock 1 on any error.
        let reference = acquire_device_use(handle.id()).ok_or(UserVmError::NoDev)?;
        let obj = reference.object();
        let obj_end = offset.checked_add(aligned_len).ok_or(UserVmError::InvalidArg)?;
        if obj_end > obj.len() {
            return Err(UserVmError::InvalidArg);
        }
        if !reference.max_prot.contains(prot) {
            return Err(UserVmError::Vm(VmError::Access));
        }
        let kind = obj.kind();
        let pages = device_pages(kind, offset..obj_end, |off| obj.page_at(off))?;
        let backing = Backing::Device { object: handle.id(), kind, offset };
        // The old reference must outlive shootdown and Lock 1.
        let _replaced_at_start;
        let mut gone_files = GoneFiles::new();
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Err(UserVmError::OutOfMemory);
        }
        let stack = inner.stack_bounds();
        // Check the rounded request against existing locks before any
        // fixed replacement. Device VMAs themselves never add to VmLck.
        if kind == DeviceKind::Bar {
            if lock.requested && lock.limit == 0 {
                return Err(UserVmError::LockPermission);
            }
            if (lock.requested || inner.lock_future)
                && inner.vmas.locked_bytes().saturating_add(aligned_len) > lock.limit
            {
                return Err(UserVmError::LockedLimit);
            }
        }
        let mapped =
            inner.vmas.map_with_limits_prepared(place, aligned_len, prot, backing, limits, stack, |start, end| {
                // SAFETY: Lock 1 excludes lower-half writers. Placement validated
                // this range. Prepare before any displacement or deferred drops.
                unsafe { paging::prepare_user_tables(self.root, start..end, &self.charges) }.map_err(|err| match err {
                    PagingMapError::OutOfMemory => VmError::NoMem,
                    _ => VmError::InvalidRange,
                })
            })?;
        _replaced_at_start = inner.device_refs.insert(mapped.start, reference);
        self.unmap_vmas_locked(&mut inner, &mapped.unmapped, &mut gone_files);
        let base_attrs = prot_to_attrs(prot).with_device(true);
        for (addr, page) in (mapped.start..mapped.end).step_by(PAGE_SIZE as usize).zip(pages) {
            let attrs = base_attrs.with_user_cache(page.cache);
            let va = VirtAddr::new(addr).expect("validated user range");
            // SAFETY: Lock 1 spans preparation, displacement and installation.
            // Unmap clears leaves without reclaiming intermediate tables. The
            // new VMA holds this frame through the eventual shootdown.
            unsafe { self.map_device_leaf(va, page.phys, attrs) }.expect("prepared, vacant user leaf");
        }
        assert_device_refs_consistent(&inner);
        Ok(mapped.start)
    }

    /// Unmap `[addr, align_up_page(addr + len))`, releasing any populated Present
    /// or `PTE_PROTNONE` counted references and cache pins, flushing the local
    /// TLB when this root is loaded here.
    pub fn munmap(&self, addr: u64, len: u64) -> Result<(), UserVmError> {
        // Declared before `inner`, so dropped after it is released.
        let mut gone_files = GoneFiles::new();
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Ok(());
        }
        let removed = inner.vmas.unmap(addr, len)?;
        self.unmap_vmas_locked(&mut inner, &removed, &mut gone_files);
        Ok(())
    }

    /// Unmap every page of file `file_id` ([`file_id_of`]) at or past
    /// `align_up_page(new_size)`, in every VMA mapping it: the cache's pages
    /// released and private-copy references dropped, in the unmap order. The
    /// VMAs stay, so a later access past the new end faults into
    /// [`FaultResult::BusError`]. Reached through [`invalidate_file_mappings`],
    /// once per registered address space, after `truncate`/`ftruncate`
    /// (`syscall::meta`) or `openat(O_TRUNC)` (`syscall::fd`) has returned
    /// from the inode's truncate with no VFS lock held (ARCHITECTURE section
    /// 5): a page the cache has dropped stays alive, pinned by the mapping,
    /// until this unmaps it. Returns how many leaves (present or `PROT_NONE`)
    /// were unmapped; pages never faulted in count for nothing.
    ///
    /// Retires translations across every CPU that currently has this space
    /// loaded (`tlb::shoot_down`) before dropping the removed pages' cache
    /// guards, pins, or private-copy references.
    pub fn invalidate_file_from(&self, file_id: u64, new_size: u64) -> usize {
        let Some(cut) = lumen_vm::align_up_page(new_size) else {
            return 0; // no page starts past such a size
        };
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return 0;
        }
        let ranges: Vec<(u64, u64)> = inner
            .vmas
            .iter()
            .filter_map(|vma| match vma.backing {
                Backing::File(fm) if fm.file_id == file_id => {
                    let file_end = fm.offset.saturating_add(vma.len());
                    (file_end > cut).then(|| (vma.start + cut.saturating_sub(fm.offset), vma.end))
                }
                _ => None,
            })
            .collect();
        ranges.into_iter().map(|(start, end)| self.unmap_range_locked(&mut inner, start, end)).sum()
    }

    /// Unmap only page-cache-backed (`PTE_SHARED`, tracked in `pinned_pages`)
    /// leaves of `file_id` in this address space, shooting down the TLB across
    /// active CPUs before releasing their `WritableMap` guards and cache pins
    /// (M11 N2, #658).
    ///
    /// Private CoW'd copies inside `MAP_PRIVATE` VMAs of `file_id` are not in
    /// `pinned_pages` and stay mapped untouched.
    pub fn invalidate_file_cache_leaves(&self, file_id: u64) -> Result<usize, VfsError> {
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Ok(0);
        }
        let count: usize = inner
            .vmas
            .iter()
            .filter_map(|vma| match vma.backing {
                Backing::File(fm) if fm.file_id == file_id => Some((vma.start, vma.end)),
                _ => None,
            })
            .map(|(start, end)| inner.pinned_pages.range(start..end).count())
            .sum();
        if count == 0 {
            return Ok(0);
        }
        let mut vas: Vec<u64> = Vec::new();
        vas.try_reserve_exact(count).map_err(|_| VfsError::NoMem)?;
        for (start, end) in inner.vmas.iter().filter_map(|vma| match vma.backing {
            Backing::File(fm) if fm.file_id == file_id => Some((vma.start, vma.end)),
            _ => None,
        }) {
            for (&va, _) in inner.pinned_pages.range(start..end) {
                vas.push(va);
            }
        }
        let mut leaves = 0usize;
        let mut pending = PendingShoot::new();
        let mut i = 0usize;
        while i < vas.len() {
            let run_start = vas[i];
            let mut run_end = run_start + PAGE_SIZE;
            i += 1;
            while i < vas.len() && vas[i] == run_end {
                run_end += PAGE_SIZE;
                i += 1;
            }
            // SAFETY: `self.root` is owned by `self`, Lock 1 (`inner`) is held,
            // and every page in `[run_start, run_end)` is in `inner.pinned_pages`
            // (a `PTE_SHARED` page-cache leaf). All removed translations are
            // retired by `pending.flush(self)` before dropping `writable_maps`
            // and `pinned_pages` below.
            unsafe {
                self.unmap_leaves(run_start, run_end, |leaf| {
                    debug_assert!(leaf.was_shared, "pinned_pages leaf at {} was not PTE_SHARED", leaf.va);
                    leaves += 1;
                    release_order::step(&leaf, release_order::Step::Cleared);
                    note_shared_leaf(&inner.writable_maps, &leaf);
                    pending.add(&leaf);
                });
            }
        }
        pending.flush(self);
        for va in vas {
            inner.writable_maps.remove(&va);
            inner.pinned_pages.remove(&va);
        }
        Ok(leaves)
    }

    /// Write-protect every shared writable leaf of `file_id` in this address
    /// space, shoot down the TLB across active CPUs, and release each leaf's
    /// [`WritableMap`] guard (M11 N1, #655).
    pub fn write_protect_shared_file(&self, file_id: u64) -> usize {
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return 0;
        }
        let ranges: Vec<(u64, u64, Prot)> = inner
            .vmas
            .iter()
            .filter_map(|vma| match vma.backing {
                Backing::File(fm) if fm.file_id == file_id && fm.shared => Some((vma.start, vma.end, vma.prot)),
                _ => None,
            })
            .collect();
        if ranges.is_empty() {
            return 0;
        }
        let mut pending = PendingShoot::new();
        let mut to_drop: Vec<u64> = Vec::new();
        for (start, end, prot) in ranges {
            let ro_attrs = prot_to_attrs(prot).with_shared(true).without_writable();
            let vas: Vec<u64> = inner.writable_maps.range(start..end).map(|(&va, _)| va).collect();
            for va in vas {
                let page_va = VirtAddr::new(va).expect("mapped shared user va");
                let Some(phys) = inner.pinned_pages.get(&va).map(|p| p.phys_frame()) else {
                    log::error!(
                        target: "mm",
                        "write_protect_shared_file: writable shared leaf {page_va} missing from pinned_pages"
                    );
                    debug_assert!(false, "writable shared leaf {page_va} missing from pinned_pages");
                    continue;
                };
                // SAFETY: Lock 1 excludes mutations; `va` is a present shared
                // writable leaf of this VMA. We clear its write bit and shoot
                // down the TLB before dropping its `WritableMap` guard below.
                match unsafe { paging::protect_user_page(self.root, page_va, ro_attrs) } {
                    Ok(_) => {
                        let leaf = paging::UserLeaf {
                            va: page_va,
                            phys,
                            was_present: true,
                            was_writable: true,
                            was_dirty: true,
                            was_shared: true,
                            was_device: false,
                        };
                        release_order::step(&leaf, release_order::Step::Cleared);
                        pending.add(&leaf);
                        to_drop.push(va);
                    }
                    Err(err) => {
                        log::error!(
                            target: "mm",
                            "write_protect_shared_file: failed to clear write bit on shared leaf {page_va}: {err:?}"
                        );
                        debug_assert!(false, "failed to write-protect shared leaf {page_va}: {err:?}");
                    }
                }
            }
        }
        pending.flush(self);
        let count = to_drop.len();
        for va in to_drop {
            inner.writable_maps.remove(&va);
        }
        count
    }

    /// Unlimited convenience wrapper around [`Self::mprotect_with_limits`] for ktests.
    #[cfg(feature = "ktest")]
    pub fn mprotect(&self, addr: u64, len: u64, prot: Prot) -> Result<(), UserVmError> {
        self.mprotect_with_limits(addr, len, prot, VmLimits::UNLIMITED)
    }

    /// Atomically update protections on `[addr, align_up_page(addr + len))`,
    /// splitting/coalescing VMAs, enforcing `RLIMIT_DATA` (Linux `mprotect_fixup`)
    /// when non-data pages become private writable non-stack pages, and updating
    /// any already-mapped (Present or `PTE_PROTNONE`) PTEs via
    /// `lumen_mm::paging::protect` while preserving physical frames across
    /// `Present <-> PTE_PROTNONE`.
    ///
    /// `PTE_SHARED` leaves always become read-only (the next store faults:
    /// copy-on-write, or `MAP_SHARED` dirty promotion), so each writable one
    /// loses its [`WritableMap`], dropped after the walk retires its entry on
    /// every CPU holding this space (`tlb::shoot_down`). Their pins stay,
    /// `PROT_NONE` included.
    /// Counted private leaves with multiple references also stay read-only
    /// when write access is granted; shared anonymous leaves follow `prot`.
    pub fn mprotect_with_limits(&self, addr: u64, len: u64, prot: Prot, limits: VmLimits) -> Result<(), UserVmError> {
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return Err(UserVmError::Vm(VmError::NoMem));
        }
        let stack = inner.stack_bounds();
        let AddressSpaceInner { vmas, mapped_files, device_refs, .. } = &mut *inner;
        vmas.protect_with_limits_if(addr, len, prot, limits, stack, |vma| {
            if prot.exec() && vma.flags.contains(VmaFlags::NOEXEC) {
                return false;
            }
            match vma.backing {
                // A shared file's volume may have gone read-only since mmap (#349).
                Backing::File(fm) if prot.write() && fm.shared && fm.may_write => {
                    !mapped_files.get(&fm.file_id).is_some_and(|kept| page_cache::mapped_read_only(&**kept.inode()))
                }
                Backing::Device { .. } => device_refs[&vma.start].max_prot.contains(prot),
                _ => true,
            }
        })?;
        if len == 0 {
            return Ok(());
        }
        let aligned_len = lumen_vm::align_up_page(len).expect("validated by VmaMap::protect");
        let end = addr + aligned_len;
        if !inner.device_refs.is_empty() {
            acquire_split_device_ref(&mut inner, addr);
            acquire_split_device_ref(&mut inner, end);
            assert_device_refs_consistent(&inner);
        }
        let attrs = prot_to_attrs(prot);
        let active = arch::paging::active_root() == self.root;
        let writable = &inner.writable_maps;
        let mut pending = PendingShoot::new();
        // SAFETY: Lock 1 excludes mutations over this validated lower-half
        // range. Narrowing changes (losing WRITABLE, gaining NX, or becoming
        // PROT_NONE) are shot down across all active CPUs before any
        // `WritableMap` guard is released; pure upgrades need only a local
        // refresh if loaded here.
        unsafe {
            paging::protect_user_range_with(
                self.root,
                addr,
                end,
                |va, mapping| {
                    if mapping.device {
                        return attrs;
                    }
                    let private = !inner.vmas.find(va.as_u64()).expect("protected VMA").backing.is_shared();
                    if !mapping.shared && private && frame::user_count(mapping.phys) > 1 {
                        attrs.without_writable()
                    } else {
                        attrs
                    }
                },
                |leaf, narrowed| {
                    release_order::step(&leaf, release_order::Step::Cleared);
                    if narrowed {
                        pending.add(&leaf);
                    } else if active {
                        arch::paging::invalidate(leaf.va);
                        release_order::step(&leaf, release_order::Step::Flushed);
                    }
                    note_shared_leaf(writable, &leaf);
                },
            );
        }
        pending.flush(self);
        // Every cache leaf in the range is now read-only and retired across
        // all active CPUs; release its writable-map guard while retaining its pin.
        drop_range(&mut inner.writable_maps, addr, end);
        sync_writable_vmas(&mut inner);
        Ok(())
    }

    /// Unlimited convenience wrapper around [`Self::brk_with_limits`] for ktests.
    #[cfg(feature = "ktest")]
    pub fn brk(&self, addr: u64, limit: u64) -> u64 {
        self.brk_with_limits(addr, VmLimits::UNLIMITED, limit)
    }

    /// Adjust the byte-granular program break (`brk(2)`), enforcing `RLIMIT_AS`
    /// and `RLIMIT_DATA` (Linux `check_data_rlimit` and `may_expand_vm`).
    ///
    /// Returns the exact requested `addr` on success, or the unchanged current
    /// break on query (`addr == 0`) or failure. On shrink across page
    /// boundaries, unmaps/releases tail pages and flushes the TLB.
    pub fn brk_with_limits(&self, addr: u64, limits: VmLimits, limit: u64) -> u64 {
        // Declared before `inner`, so dropped after it is released.
        let mut gone_files = GoneFiles::new();
        let mut inner = self.inner.lock();
        if inner.torn_down || addr == 0 {
            return inner.brk.current();
        }
        let stack = inner.stack_bounds();
        let mut next_brk = inner.brk;
        let change = if inner.lock_future {
            let mut next = inner.vmas.clone();
            let old_end = lumen_vm::align_up_page(inner.brk.current()).expect("valid break");
            let change = next_brk.set_with_limits(&mut next, addr, limits, stack);
            let new_end = lumen_vm::align_up_page(change.current).expect("valid break");
            if new_end > old_end && lock_mapping(&mut next, old_end, new_end - old_end, limit).is_err() {
                return inner.brk.current();
            }
            inner.vmas = next;
            change
        } else {
            next_brk.set_with_limits(&mut inner.vmas, addr, limits, stack)
        };
        inner.brk = next_brk;
        self.unmap_vmas_locked(&mut inner, &change.unmapped, &mut gone_files);
        change.current
    }

    /// Snapshot `/proc/<pid>/statm` page counts under Lock 1, without
    /// allocating or holding any process or VFS lock.
    pub fn statm(&self) -> Statm {
        let inner = self.inner.lock();
        if inner.torn_down {
            return Statm::default();
        }
        let stack = inner.stack_bounds();
        let mut size = 0u64;
        let mut resident = 0u64;
        let mut shared = 0u64;
        let mut data_stack = 0u64;
        for vma in inner.vmas.iter() {
            let pages = vma_charged_len(vma, stack) / PAGE_SIZE;
            size = size.saturating_add(pages);
            if vma.stack.is_stack() || is_data_vma(vma) {
                data_stack = data_stack.saturating_add(pages);
            }
            let anon_shared = matches!(vma.backing, Backing::SharedAnon { .. });
            let mut addr = vma.start;
            while let Some((_va, leaf)) = next_user_leaf(self.root, &mut addr, vma.end) {
                if leaf.device {
                    continue;
                }
                resident = resident.saturating_add(1);
                if leaf.shared || anon_shared {
                    shared = shared.saturating_add(1);
                }
            }
        }
        Statm { size, resident, shared, text: inner.text_pages, data_stack }
    }

    /// Whether a VMA covers an address, even when no PTE is present.
    /// Signal faults use this to distinguish MAPERR from ACCERR.
    pub fn contains_vma(&self, addr: u64) -> bool {
        self.inner.lock().vmas.find(addr).is_some()
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn pin_shared_anon_for_test(&self, addr: u64) -> Result<frame::UserFrame, &'static str> {
        let inner = self.inner.lock();
        let vma = inner.vmas.find(addr).ok_or("VMA")?;
        let (object, offset) = shared_anon_page(&inner, vma, addr).ok_or("shared object")?;
        object.page(lumen_vm::align_down_page(offset)).map_err(|_| "pin shared page")
    }

    /// Resolve backing for every non-private futex operation under Lock 1.
    /// Unmapped, nonresident, non-user and PROT_NONE pages return EFAULT.
    /// A writable private file cache leaf requests a write fault before retry.
    pub(crate) fn futex_key(&self, addr: u64) -> Result<crate::linux::futex::KeyResolution, u32> {
        use crate::linux::futex::{FutexKey, KeyResolution};
        let inner = self.inner.lock();
        let vma = inner.vmas.find(addr).ok_or(errno::EFAULT)?;
        let WalkEnd::Mapped(leaf) = paging::walk_user(self.root, VirtAddr::new(addr).ok_or(errno::EFAULT)?).end()
        else {
            return Err(errno::EFAULT);
        };
        if !leaf.user || vma.prot.is_none() {
            return Err(errno::EFAULT);
        }
        let anon = FutexKey::Anon { space: self.root.as_u64(), uaddr: addr };
        let key = match vma.backing {
            Backing::File(file) => {
                debug_assert!(!file.shared || leaf.shared, "MAP_SHARED file must retain a page-cache leaf");
                if !file.shared && vma.prot.write() && leaf.shared {
                    return Ok(KeyResolution::NeedsWriteFault);
                }
                if leaf.shared {
                    FutexKey::File { file_id: file.file_id, offset: file.offset + addr - vma.start }
                } else {
                    anon
                }
            }
            Backing::SharedAnon { object_id, offset } => {
                FutexKey::SharedAnon { object_id, offset: offset + addr - vma.start }
            }
            Backing::Device { object, offset, .. } => {
                let delta = addr.checked_sub(vma.start).ok_or(errno::EFAULT)?;
                FutexKey::Device { object_id: object, offset: offset.checked_add(delta).ok_or(errno::EFAULT)? }
            }
            Backing::Anonymous | Backing::Special { .. } => anon,
        };
        Ok(KeyResolution::Key(key))
    }

    /// Install a `pages`-page stack reservation at the top of user space with
    /// `committed_pages` initially committed, returning `(bottom, committed)`.
    #[cfg(feature = "ktest")]
    pub(crate) fn install_test_stack(&self, pages: u64, committed_pages: u64) -> Result<(u64, u64), &'static str> {
        let bottom = USER_STACK_TOP - pages * PAGE_SIZE;
        let committed = USER_STACK_TOP - committed_pages * PAGE_SIZE;
        let mut inner = self.inner.lock();
        inner.vmas.map_stack(bottom, pages * PAGE_SIZE, Prot::READ | Prot::WRITE).map_err(|_| "map_stack")?;
        inner.stack_bottom = bottom;
        inner.stack_committed = committed;
        Ok((bottom, committed))
    }

    /// Inspect the stack low-water mark from sibling-module ktests.
    #[cfg(feature = "ktest")]
    pub(crate) fn stack_committed_for_test(&self) -> u64 {
        self.inner.lock().stack_committed
    }

    /// Resolve a demand-paging `#PF` at `fault_addr` with CPU `error_code`,
    /// reading the current thread's stack-growth `RLIMIT_AS` policy via
    /// [`crate::linux::process::current_stack_growth`].
    #[cfg(feature = "ktest")]
    pub fn handle_page_fault(&self, fault_addr: u64, error_code: u64) -> FaultResult {
        self.handle_page_fault_with(fault_addr, error_code, crate::linux::process::current_stack_growth())
    }

    /// Repeat [`Self::handle_page_fault_with`] past [`FaultResult::Retry`],
    /// returning `Err(Killed)` if a fatal signal becomes pending while waiting
    /// for a closed snap gate (#655).
    pub fn handle_page_fault_retrying(
        &self,
        fault_addr: u64,
        error_code: u64,
        growth: StackGrowth,
    ) -> Result<RetriedFault, Killed> {
        loop {
            match self.handle_page_fault_with(fault_addr, error_code, growth) {
                FaultResult::Retry => {
                    if crate::sched::current_fatal_pending() {
                        return Err(Killed);
                    }
                }
                FaultResult::Resolved(r) => return Ok(RetriedFault::Resolved(r)),
                FaultResult::Invalid => return Ok(RetriedFault::Invalid),
                FaultResult::OutOfMemory => return Ok(RetriedFault::OutOfMemory),
                FaultResult::BudgetExceeded => return Ok(RetriedFault::BudgetExceeded),
                FaultResult::BusError => return Ok(RetriedFault::BusError),
            }
        }
    }

    /// Resolve a demand-paging `#PF` at `fault_addr` with CPU `error_code` and
    /// explicit stack-growth policy `growth`. Only `StackRole::Reservation`
    /// grows: below `stack_committed`, `Deny` or growth exceeding
    /// `Allow { rlimit_as }` returns `Invalid`. `Moved` never grows.
    ///
    /// Must be called with interrupts enabled and `irq::depth() == 0` (step 3
    /// of the `#PF` interrupt protocol). Rejects unmapped addresses, `PROT_NONE`,
    /// write fault (`bit 1`) on non-writable VMA, and exec fault (`bit 4`) on
    /// non-executable VMA. What happens next depends on the leaf found under
    /// the lock, not on the error code's present bit (another fault may have
    /// mapped the page since):
    ///
    /// - **None:** an anonymous page is zero-filled with count one. A file page comes from
    ///   the inode's page cache ([`mmap_page`]): `MAP_SHARED` maps the
    ///   cache's own frame (`PTE_SHARED`), writable only for a write fault
    ///   (counted by a [`WritableMap`]); `MAP_PRIVATE` maps it read-only for
    ///   a read or exec fault, and copies it into a private writable frame
    ///   for a write fault. A page the cache can't hand out (wholly past the
    ///   file's end, unreadable, or refused: see [`FaultResult::BusError`])
    ///   is a bus error; a missing frame is `OutOfMemory`.
    /// - **Present and allowing the access:** a stale TLB entry, flushed.
    /// - **A store to a read-only `PTE_SHARED` leaf:** copy-on-write for
    ///   `MAP_PRIVATE` (a private copy replaces it), dirty promotion for
    ///   `MAP_SHARED` (made writable, counted by a [`WritableMap`]).
    /// - **A store to a read-only counted private leaf:** reuse at count
    ///   one (local `invlpg` only), otherwise copy the whole frame into a new
    ///   counted reference. The old reference is released only after
    ///   `tlb::shoot_down` retires the translation across all active CPUs.
    /// - Anything else is `Invalid`.
    ///
    /// File faults hold Lock 1 (`inner`) while [`mmap_page`] takes the
    /// inode's Locks 4 and 5 (and reads the disk), and while a
    /// copy-on-write copy takes Lock 5 (ARCHITECTURE section 9). If a file
    /// fault finds the volume's snap gate closed, Lock 1 is dropped, the
    /// caller waits killably for the gate to reopen, and `FaultResult::Retry`
    /// is returned.
    /// On OOM, wake kreclaimd and reclaim once under Lock 1, possibly doing
    /// synchronous ext4 writeback, then retry. This applies to every caller,
    /// including kernel user-copy fixups, MADV_POPULATE and stack growth.
    pub fn handle_page_fault_with(&self, fault_addr: u64, error_code: u64, growth: StackGrowth) -> FaultResult {
        // Defensive RSVD guard (bit 3): `idt.rs` panics on RSVD before reaching
        // here, and direct callers must never map a frame for an RSVD fault.
        if (error_code & FAULT_RESERVED) != 0 {
            return FaultResult::Invalid;
        }
        if !(USER_MIN..USER_MAX).contains(&fault_addr) {
            return FaultResult::Invalid;
        }
        // Only present (0), write (1), user (2), reserved (3) and fetch (4)
        // are modelled: a protection-key, shadow-stack or SGX fault (bits
        // 5, 6, 15) can't be resolved here, and retrying it would loop.
        if (error_code & !(FAULT_PRESENT | FAULT_WRITE | FAULT_USER | FAULT_RESERVED | FAULT_FETCH)) != 0 {
            return FaultResult::Invalid;
        }
        let is_write = (error_code & FAULT_WRITE) != 0;
        let from_user = (error_code & FAULT_USER) != 0;
        let is_exec = (error_code & FAULT_FETCH) != 0;

        let mut inner = self.inner.lock();
        let mut wait_gate = None;
        let mut result =
            self.resolve_page_fault(&mut inner, fault_addr, is_write, from_user, is_exec, growth, &mut wait_gate);
        if result == FaultResult::OutOfMemory && wait_gate.is_none() {
            crate::vfs::page_cache::FAULT_RETRIES.fetch_add(1, Ordering::Relaxed);
            crate::vfs::page_cache::wake_reclaimd();
            crate::vfs::page_cache::reclaim_for_memory();
            result =
                self.resolve_page_fault(&mut inner, fault_addr, is_write, from_user, is_exec, growth, &mut wait_gate);
        }
        if let Some(gate) = wait_gate {
            drop(inner);
            // Every `Retry` caller checks `sched::current_fatal_pending()`.
            let _ = gate.wait_open();
            return FaultResult::Retry;
        }
        result
    }

    fn injected_fault_failure(&self) -> bool {
        #[cfg(feature = "ktest")]
        {
            let mut failures = FAULT_FAILURES.lock();
            if failures.0 == self.root.as_u64() && failures.1 > 0 {
                failures.1 -= 1;
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_page_fault(
        &self,
        inner: &mut AddressSpaceInner,
        fault_addr: u64,
        is_write: bool,
        from_user: bool,
        is_exec: bool,
        growth: StackGrowth,
        wait_gate: &mut Option<Arc<crate::vfs::snap_gate::SnapGate>>,
    ) -> FaultResult {
        if inner.torn_down {
            return FaultResult::Invalid;
        }
        let Some(&vma) = inner.vmas.find(fault_addr) else {
            return FaultResult::Invalid;
        };
        if vma.prot.is_none() {
            return FaultResult::Invalid;
        }
        if is_write && !vma.prot.write() {
            return FaultResult::Invalid;
        }
        if is_exec && !vma.prot.exec() {
            return FaultResult::Invalid;
        }

        let page_va = VirtAddr::new(lumen_vm::align_down_page(fault_addr)).expect("in USER_MIN..USER_MAX");
        match paging::walk_user(self.root, page_va).end() {
            WalkEnd::Mapped(m) => {
                if m.user && (!is_write || m.writable) && (!is_exec || m.executable) {
                    // A stale TLB entry: the PTE already allows the access.
                    if arch::paging::active_root() == self.root {
                        arch::paging::invalidate(page_va);
                    }
                    return FaultResult::Resolved(Resolution::Spurious);
                }
                if m.user && is_write && !m.writable && !m.shared && !m.device && !vma.backing.is_shared() {
                    return self.split_private_leaf(inner, page_va, m.phys, prot_to_attrs(vma.prot));
                }
                return match vma.backing {
                    Backing::File(fm) if is_write && m.shared => {
                        let Some(_gate) = try_enter_file_gate(inner, fm.file_id, wait_gate) else {
                            return FaultResult::Retry;
                        };
                        self.store_to_shared_leaf(inner, &vma, fm, page_va, from_user)
                    }
                    _ => FaultResult::Invalid,
                };
            }
            WalkEnd::ProtNone(_) => return FaultResult::Invalid,
            WalkEnd::NotPresent(_) => {}
            WalkEnd::Unreadable(level, frame) => {
                panic!("unreadable user page table {frame} at {level:?} for {page_va}");
            }
        }

        if matches!(vma.backing, Backing::Device { .. }) {
            return FaultResult::Invalid;
        }
        if matches!(vma.backing, Backing::Special { .. }) {
            return match self.map_special(&vma, page_va) {
                // Anon is the trace category for non-file refaults, including special frames.
                Ok(()) => FaultResult::Resolved(Resolution::Anon),
                Err(UserVmError::OutOfMemory) => FaultResult::OutOfMemory,
                Err(UserVmError::Vm(VmError::NoMem)) => FaultResult::BudgetExceeded,
                Err(_) => FaultResult::Invalid,
            };
        }
        if let Backing::File(fm) = vma.backing {
            let Some(_gate) = try_enter_file_gate(inner, fm.file_id, wait_gate) else {
                return FaultResult::Retry;
            };
            let mapped = match file_page(inner, &vma, fm, page_va, from_user) {
                Ok(mapped) => mapped,
                Err(fail) => return fail,
            };
            let mut reservation = match self.check_and_reserve_file_page(inner, fm, is_write, &mapped) {
                Ok(r) => r,
                Err(fail) => return fail,
            };
            return self.map_file_page(inner, &vma, fm, page_va, is_write, &mapped, &mut reservation);
        }

        // Enforce `StackGrowth` and `RLIMIT_AS` before extending the committed
        // stack low-water mark (Linux v6.12 `mm/mmap.c::acct_stack_growth` ->
        // `may_expand_vm` -> SIGSEGV; GUP paths pass `StackGrowth::Deny`).
        // `grow` counts only Reservation extents in the span; `Moved` and other
        // VMAs there are already in `total_bytes` and holes map nothing (#648).
        let stack = inner.stack_bounds();
        if stack.uncommitted(&vma, page_va.as_u64()) {
            let StackGrowth::Allow { rlimit_as } = growth else {
                return FaultResult::Invalid;
            };
            let grow = inner.vmas.stack_growth_bytes(stack, page_va.as_u64());
            let limits = VmLimits { rlimit_as, ..VmLimits::UNLIMITED };
            if inner.vmas.check_expand(limits, stack, grow, false, None).is_err() {
                return FaultResult::Invalid;
            }
        }
        if self.injected_fault_failure() {
            return FaultResult::OutOfMemory;
        }

        if let Backing::SharedAnon { .. } = vma.backing {
            let Some((object, offset)) = shared_anon_page(inner, &vma, page_va.as_u64()) else {
                return FaultResult::BusError;
            };
            let Ok(mut reservation) = self.reserve(1) else { return FaultResult::BudgetExceeded };
            // SAFETY: Lock 1 is held, this shared anonymous leaf is missing.
            return match unsafe {
                self.map_shared_anon(object, offset, page_va, prot_to_attrs(vma.prot), &mut reservation)
            } {
                Ok(()) => FaultResult::Resolved(Resolution::Anon),
                Err(err) => map_error_fault(err),
            };
        }

        let Ok(mut reservation) = self.reserve(1) else { return FaultResult::BudgetExceeded };
        // SAFETY: Lock 1 is held and this valid anonymous leaf is missing.
        if let Err(err) = unsafe { map_zeroed_reserved(self, page_va, prot_to_attrs(vma.prot), &mut reservation) } {
            return map_error_fault(err);
        }
        if stack.uncommitted(&vma, page_va.as_u64()) {
            inner.stack_committed = page_va.as_u64();
            return FaultResult::Resolved(Resolution::Stack);
        }
        FaultResult::Resolved(Resolution::Anon)
    }

    /// Map an object reference into a missing shared anonymous leaf.
    ///
    /// # Safety
    /// The caller holds Lock 1 and supplies a missing leaf in a shared VMA.
    unsafe fn map_shared_anon(
        &self,
        object: &Arc<SharedAnon>,
        object_offset: u64,
        va: VirtAddr,
        attrs: Attrs,
        reservation: &mut Reservation<'_>,
    ) -> Result<(), MapError> {
        let page = object.page(object_offset)?;
        // SAFETY: caller holds Lock 1; the reference belongs to shared storage.
        unsafe { map_user_frame(self, va, page, attrs, reservation) }
    }

    /// Resolve a write to a counted private leaf while Lock 1 is held.
    /// The old reference is released only after its translation is retired.
    fn split_private_leaf(
        &self,
        _inner: &mut AddressSpaceInner,
        va: VirtAddr,
        old: PhysFrame,
        attrs: Attrs,
    ) -> FaultResult {
        if frame::user_count(old) == 1 {
            // SAFETY: under Lock 1 this is the sole reference, so no other
            // space can raise its count or observe private writes.
            unsafe { paging::protect_user_page(self.root, va, attrs) }.expect("existing private leaf");
            // Upgrading RO -> RW needs no cross-CPU shootdown: another CPU's
            // stale RO entry simply faults and finds the leaf writable.
            if arch::paging::active_root() == self.root {
                arch::paging::invalidate(va);
            }
            return FaultResult::Resolved(Resolution::Cow);
        }
        let mut reservation = self.charges.moving(1);
        #[cfg(feature = "ktest")]
        cow_split_seam::hit(old);
        let Some(copy) = frame::alloc_owned() else {
            return FaultResult::OutOfMemory;
        };
        // SAFETY: the old leaf pins the frame under Lock 1; while its count
        // exceeds one every holder maps it read-only, so the bytes are stable.
        // The new frame is exclusively ours, disjoint and HHDM-mapped.
        unsafe {
            core::ptr::copy_nonoverlapping(
                super::phys_to_virt(old.start()).as_ptr::<u8>(),
                super::phys_to_virt(copy.frame().start()).as_mut_ptr::<u8>(),
                PAGE_SIZE as usize,
            );
        }
        let copy = frame::UserFrame::from_owned(copy);
        let mut removed = None;
        // SAFETY: Lock 1 excludes mutations. Retain the old reference until
        // its translation is retired below; unmap retains the table frames.
        unsafe {
            self.unmap_leaves_accounted(va.as_u64(), va.as_u64() + PAGE_SIZE, /* refund */ false, |leaf| {
                assert!(leaf.phys == old && !leaf.was_shared, "split must remove the counted old leaf");
                removed = Some(leaf);
            });
        }
        let removed = removed.expect("split must remove one leaf");
        // Break-before-make: retire the cleared read-only leaf across every
        // active CPU BEFORE mapping the writable copy, so no sibling CPU can
        // keep reading stale data through a cached old entry after stores land
        // in the copy (Linux's `wp_page_copy`).
        tlb::shoot_down(self, Shoot::Pages(va.as_u64()..va.as_u64() + PAGE_SIZE));
        // SAFETY: Lock 1 is held and the leaf is now missing. Its tables
        // remain, so replacing it cannot allocate or run out of frames.
        unsafe { map_user_frame(self, va, copy, attrs, &mut reservation) }.expect("retained private leaf tables");
        // SAFETY: this is the counted leaf just removed, and `tlb::shoot_down`
        // retired it from every CPU that had this space loaded before we drop
        // its reference.
        drop(unsafe { frame::UserFrame::from_leaf(removed.phys) });
        FaultResult::Resolved(Resolution::Cow)
    }

    fn check_and_reserve_file_page(
        &self,
        inner: &AddressSpaceInner,
        fm: FileMapping,
        is_write: bool,
        mapped: &MappedPage,
    ) -> Result<Reservation<'_>, FaultResult> {
        if is_write
            && fm.shared
            && fm.may_write
            && (mapped.volume_read_only() || prepare_shared_write(inner, fm.file_id).is_err())
        {
            // A store on a read-only volume would never reach the disk (#349).
            return Err(FaultResult::BusError);
        }
        self.reserve(1).map_err(map_error_fault)
    }

    /// Map file page `mapped` at the not-present `page_va` of file VMA
    /// `vma` for a fault (`is_write` for a store): a private copy for a
    /// `MAP_PRIVATE` store, else the cache's frame itself (`PTE_SHARED`,
    /// pinned in `pinned_pages`), writable only for a `MAP_SHARED` store,
    /// whose [`WritableMap`] is taken before the PTE becomes writable.
    #[allow(clippy::too_many_arguments)] // The reservation accompanies the existing fault context.
    fn map_file_page(
        &self,
        inner: &mut AddressSpaceInner,
        vma: &Vma,
        fm: FileMapping,
        page_va: VirtAddr,
        is_write: bool,
        mapped: &MappedPage,
        reservation: &mut impl LeafReservation,
    ) -> FaultResult {
        if is_write && !fm.shared {
            return self.map_private_copy(page_va, mapped, prot_to_attrs(vma.prot), reservation);
        }
        let writable = is_write && fm.may_write;
        let mut attrs = prot_to_attrs(vma.prot).with_shared(true);
        if !writable {
            attrs = attrs.without_writable();
        }
        mapped.with_store_fault(writable, || {
            let guard = writable.then(|| mapped.map_writable());
            let page = mapped.page();
            debug_assert!(!writable || page.writable_maps() > 0, "a shared PTE made writable uncounted");
            // SAFETY: `self.root` is owned by `self`, `inner` lock is held, and
            // `page_va` is in `USER_MIN..USER_MAX` and not present. The frame
            // stays the page cache's: `PTE_SHARED` keeps every unmap and
            // teardown path from freeing it, and the pin stored in
            // `pinned_pages` below (before `mapped` lets go of its own) keeps it
            // allocated for as long as the PTE maps it.
            let result = if self.injected_fault_failure() {
                Err(MapError::OutOfMemory)
            } else {
                // SAFETY: Lock 1 and the cache pin protect this missing leaf.
                unsafe { self.map_leaf(page_va, page.phys_frame(), attrs, reservation) }
            };
            if let Err(err) = result {
                if let Some(guard) = guard {
                    guard.release_without_dirty();
                }
                return map_error_fault(err);
            }
            let pinned_before = inner.pinned_pages.insert(page_va.as_u64(), Arc::clone(page));
            debug_assert!(pinned_before.is_none(), "pinned_pages out of step at {page_va}");
            if let Some(guard) = guard {
                let counted_before = inner.writable_maps.insert(page_va.as_u64(), guard);
                debug_assert!(counted_before.is_none(), "writable_maps out of step at {page_va}");
            }
            FaultResult::Resolved(Resolution::File)
        })
    }

    /// Map a private copy of `mapped` (its bytes below the file's size,
    /// zeros after) at the not-present `page_va` with `attrs`.
    fn map_private_copy(
        &self,
        page_va: VirtAddr,
        mapped: &MappedPage,
        attrs: Attrs,
        reservation: &mut impl LeafReservation,
    ) -> FaultResult {
        let Some(mut copy) = frame::alloc_owned() else {
            return FaultResult::OutOfMemory;
        };
        mapped.copy_to_frame(&mut copy);
        self.map_copy(page_va, copy, attrs, Resolution::File, reservation)
    }

    /// Map the private frame `copy` at the not-present `page_va`.
    fn map_copy(
        &self,
        page_va: VirtAddr,
        copy: frame::OwnedFrame,
        attrs: Attrs,
        outcome: Resolution,
        reservation: &mut impl LeafReservation,
    ) -> FaultResult {
        let copy = frame::UserFrame::from_owned(copy);
        debug_assert_eq!(frame::user_count(copy.frame()), 1, "private copy has one counted reference");
        // SAFETY: `self.root` is owned by `self`, the caller holds `inner`,
        // `page_va` is in `USER_MIN..USER_MAX` and not present, and `copy`
        // holds the only counted reference, transferred to the leaf only
        // if mapping succeeds (otherwise the token releases it).
        match unsafe { map_user_frame(self, page_va, copy, attrs, reservation) } {
            Ok(()) => FaultResult::Resolved(outcome),
            Err(err) => map_error_fault(err), // the unmapped reference was released
        }
    }

    /// A store to the present, read-only `PTE_SHARED` leaf at `page_va` of
    /// file VMA `vma` (which allows stores): `MAP_PRIVATE` copy-on-write,
    /// or `MAP_SHARED` dirty promotion. The page is looked up again, for
    /// the file's size now (a copy takes the bytes below it) and to find a
    /// page the cache has let go: a shrink not yet invalidating mappings
    /// leaves the PTE on a page the file no longer has, so that mapping is
    /// dropped and the page the file has now (or `BusError`) used instead.
    fn store_to_shared_leaf(
        &self,
        inner: &mut AddressSpaceInner,
        vma: &Vma,
        fm: FileMapping,
        page_va: VirtAddr,
        from_user: bool,
    ) -> FaultResult {
        let va = page_va.as_u64();
        let mapped = match file_page(inner, vma, fm, page_va, from_user) {
            Ok(mapped) => mapped,
            Err(FaultResult::BusError) => {
                // Past the new end, or unreadable: don't keep mapping a page
                // the file may no longer have.
                self.unmap_page_locked(inner, page_va);
                return FaultResult::BusError;
            }
            Err(fail) => return fail, // out of memory: the leaf stays as it was
        };
        let current = inner.pinned_pages.get(&va).is_some_and(|pin| Arc::ptr_eq(pin, mapped.page()));
        if !fm.shared {
            let mut reservation = self.charges.moving(1);
            // Copy-on-write: the copy is taken first (the bytes below the
            // file's size now), then the shared leaf is cleared, flushed and
            // its pin dropped, and the copy mapped private and writable.
            // The copy's source is the file's current page, which is not the
            // one the leaf maps when the cache has let that go (`!current`:
            // a truncate that didn't invalidate mappings), so the copy holds
            // what the file holds now, as a fresh fault would.
            let Some(mut copy) = frame::alloc_owned() else {
                return FaultResult::OutOfMemory;
            };
            mapped.copy_to_frame(&mut copy);
            self.unmap_range_accounted(inner, va, va + PAGE_SIZE, /* refund */ false);
            return self.map_copy(page_va, copy, prot_to_attrs(vma.prot), Resolution::Cow, &mut reservation);
        }
        if !current {
            if mapped.volume_read_only() || prepare_shared_write(inner, fm.file_id).is_err() {
                return FaultResult::BusError;
            }
            let mut reservation = self.charges.moving(1);
            // A page the cache has let go: map the one the file has now.
            self.unmap_range_accounted(inner, va, va + PAGE_SIZE, /* refund */ false);
            return self.map_file_page(inner, vma, fm, page_va, true, &mapped, &mut reservation);
        }
        // Dirty promotion: counted before the PTE becomes writable.
        if !fm.may_write {
            log::error!(target: "mm", "a store promoted a shared page at {page_va} of a mapping without VM_MAYWRITE");
            debug_assert!(false, "VmaMap refuses PROT_WRITE without may_write");
            return FaultResult::Invalid;
        }
        if mapped.volume_read_only() {
            // The volume went read-only after the mapping was made (#349):
            // the leaf stays read-only, the store a bus error.
            return FaultResult::BusError;
        }
        if prepare_shared_write(inner, fm.file_id).is_err() {
            return FaultResult::BusError;
        }
        mapped.with_store_fault(true, || {
            let guard = mapped.map_writable();
            debug_assert!(mapped.page().writable_maps() > 0, "a shared PTE made writable uncounted");
            let attrs = prot_to_attrs(vma.prot).with_shared(true);
            // SAFETY: `self.root` is owned by `self`, `inner` lock is held, and
            // the leaf at `page_va` maps the page pinned in `pinned_pages`.
            if let Err(err) = unsafe { paging::protect_user_page(self.root, page_va, attrs) } {
                log::error!(target: "mm", "promoting the shared page at {page_va}: {err}");
                debug_assert!(false, "the walk just found the leaf at {page_va}");
                return FaultResult::Invalid; // `guard` dropped: never writable
            }
            if arch::paging::active_root() == self.root {
                arch::paging::invalidate(page_va);
            }
            let counted_before = inner.writable_maps.insert(va, guard);
            debug_assert!(counted_before.is_none(), "writable_maps out of step at {page_va}");
            FaultResult::Resolved(Resolution::File)
        })
    }

    /// Release all user leaf references (present and `PTE_PROTNONE`) and
    /// VMAs, and free user L1/L2/L3 tables while interrupts are enabled.
    /// `drop_user` calls this at zero (a Linux process's takedown gives up
    /// its user there, #372); a space no process adopted is torn down
    /// directly. Direct teardown retires users to zero and asserts there was
    /// at most one user. Repeated calls are harmless. Finally, after releasing
    /// every user leaf, lower-half table and Lock 1, the first call publishes
    /// Reaped; an OOM victim bumps OOM_GEN, decrements OOM_PENDING, bumps
    /// OOM_GEN again and wakes OOM_WAIT.
    ///
    /// Must be called only after switching `CR3` back to `kernel_root()`, with
    /// interrupts enabled and no `SpinLock` held: it may block while waiting
    /// for other CPUs to clear [`Self::active`] and while acquiring Lock 1
    /// (`inner`). Subsequent [`Drop`] frees only the bare L4 root frame without
    /// locking.
    ///
    /// Cache frames remain owned by the cache (`PTE_SHARED` leaves): their
    /// [`WritableMap`]s and pins are dropped after the sweep (the switch
    /// away from this `CR3` was the unmap order's flush), and the
    /// `mapped_files` references after `inner` is released.
    pub(crate) fn teardown(&self) {
        assert_ne!(
            arch::paging::active_root(),
            self.root,
            "AddressSpace::teardown called while CR3 still holds {}",
            self.root
        );
        let here_bit = 1u64 << arch::cpu_index();
        assert_eq!(
            self.active.load(Ordering::Acquire) & here_bit,
            0,
            "AddressSpace::teardown called while this CPU is still active on {}",
            self.root
        );
        let previous = self.users.swap(0, Ordering::AcqRel);
        assert!(previous <= 1, "teardown requires at most one process user");
        // Wait until every other CPU that still has this root loaded (a thread
        // running on the space that is not a counted process user, such as a
        // sibling or ktest thread not yet detached) has switched away before
        // freeing any leaf frames, pins, or page tables.
        let mut mask = self.active.load(Ordering::Acquire);
        if mask != 0 {
            crate::crash::halt_if_stopping_elsewhere();
            debug_assert!(
                arch::irq::enabled() && arch::irq::depth() == 0,
                "AddressSpace::teardown waiting for active CPUs with interrupts off or a SpinLock held"
            );
            let mut timer = tlb::WaitTimer::new();
            while mask != 0 {
                if let Some((true, _)) = timer.poll() {
                    let root = self.root;
                    log::warn!(target: "mm", "cpus {mask:#x} still have {root} loaded: teardown waits for them");
                }
                core::hint::spin_loop();
                crate::sched::yield_now();
                mask = self.active.load(Ordering::Acquire);
            }
        }
        let gone_files;
        let mut inner = self.inner.lock();
        if inner.torn_down {
            return;
        }
        debug_assert_eq!(self.active.load(Ordering::Acquire), 0, "teardown entered while CPUs still active");
        inner.vmas = VmaMap::new();
        self.unmap_range_locked(&mut inner, USER_MIN, USER_MAX);
        // SAFETY: the root is inactive and every leaf has been removed and
        // released. Only this space's exclusively owned tables remain.
        unsafe { paging::clear_user_lower_half(self.root, |_| unreachable!("all user leaves removed")) };
        self.uncharge_tables();
        inner.writable_maps.clear();
        inner.pinned_pages.clear();
        inner.images.clear();
        inner.shmem.clear();
        gone_files = core::mem::take(&mut inner.mapped_files);
        let gone_devices = core::mem::take(&mut inner.device_refs);
        let exe_files = core::mem::take(&mut inner.exe_files);
        inner.torn_down = true;
        drop(inner);
        finish_gone_files(gone_files.into_values());
        drop(gone_devices);
        drop(exe_files);
        debug_assert_eq!(self.rss_pages(), 0);
        self.oom.reaped(self.budget().map(Arc::as_ref));
    }

    /// [`format_maps`](Self::format_maps) as text, for the ktests that
    /// match its lines (their paths are UTF-8).
    #[cfg(feature = "ktest")]
    pub fn format_maps_text(&self) -> alloc::string::String {
        alloc::string::String::from_utf8_lossy(&self.format_maps()).into_owned()
    }

    /// Format `/proc/<pid>/maps` strictly under Lock 1 (`AddressSpace::inner`),
    /// with no `PROCS`, process or `VfsInode` locks held. The lines themselves
    /// are `lumen_vm::maps::try_write_maps`'s; the files they name are resolved
    /// here: a file mapping's from `mapped_files` (its inode's device and
    /// number now, which read no lock, deleted once detached by an unlink,
    /// and the path it was opened by), an ELF image's from the ranges
    /// `commit_loaded_elf` recorded. Bytes: a path is its bytes, UTF-8 or
    /// not (#268).
    #[cfg(feature = "ktest")]
    pub fn format_maps(&self) -> Vec<u8> {
        self.try_format_maps().expect("test maps formatting")
    }

    /// Format maps; NoMem means allocation failure (partial output is discarded).
    pub fn try_format_maps(&self) -> Result<Vec<u8>, lumen_vfs::VfsError> {
        use lumen_vm::maps::{FileInfo, MapsLayout};
        let mut out = Vec::new();
        let inner = self.inner.lock();
        if inner.torn_down {
            return Ok(out);
        }
        let layout = MapsLayout {
            brk_initial: inner.brk.initial(),
            brk_mapped_end: inner.brk.mapped_end(),
            stack_bottom: inner.stack_bottom,
            stack_top: USER_STACK_TOP,
        };
        fn image_file(f: &Arc<ImageFile>) -> FileInfo<'_> {
            FileInfo { major: f.dev.major(), minor: f.dev.minor(), ino: f.ino, path: &f.path, deleted: false }
        }
        let files = |id: u64| {
            let Some(m) = inner.mapped_files.get(&id) else {
                // Every VMA's file is in `mapped_files` (`file_page` relies
                // on it too): a miss is a bug, shown as `00:00 0`.
                if !MAPS_MISS_WARNED.swap(true, Ordering::Relaxed) {
                    log::error!(target: "mm", "maps: file {id} of a VMA isn't in mapped_files (a bug)");
                }
                debug_assert!(false, "a mapped file missing from mapped_files: {id}");
                return None;
            };
            let inode = m.inode();
            let dev = inode.dev_id();
            Some(FileInfo {
                major: dev.major(),
                minor: dev.minor(),
                ino: inode.ino(),
                path: m.path(),
                deleted: inode.is_detached(),
            })
        };
        lumen_vm::maps::try_write_maps(&mut out, inner.vmas.iter(), &layout, &inner.images, image_file, files)
            .map_err(|_| lumen_vfs::VfsError::NoMem)?;
        Ok(out)
    }

    /// What `msync(2)` over page-aligned `[start, end)` (`start < end`)
    /// must write back: an open reference on each file a `MAP_SHARED` VMA
    /// with `may_write` overlapping it maps, once each (one made through a
    /// read-only descriptor stores nothing to write), and whether part of
    /// the range is
    /// mapped by no VMA. Private file mappings and anonymous memory have
    /// nothing to write.
    ///
    /// The references are cloned under Lock 1 and the caller writes back
    /// after it is released: writeback takes the inode's Locks 4 and 5 and
    /// the filesystem's and block cache's below them, which Lock 1 may be
    /// held across (ARCHITECTURE section 9's order), but holding it through
    /// disk writes would stall every fault and `mmap` of the process
    /// meanwhile, as Linux's `msync` avoids by dropping `mmap_lock` around
    /// `vfs_fsync_range`. A file unmapped meanwhile stays valid through its
    /// reference.
    pub fn msync_files(&self, start: u64, end: u64) -> MsyncFiles {
        let mut found = MsyncFiles { shared: Vec::new(), hole: false };
        let inner = self.inner.lock();
        if inner.torn_down {
            found.hole = true;
            return found;
        }
        let mut seen: Vec<u64> = Vec::new();
        let mut covered = start;
        for vma in inner.vmas.overlapping(start, end) {
            if vma.start > covered {
                found.hole = true;
            }
            covered = vma.end;
            // Shared through a descriptor open for writing: Linux's
            // `VM_SHARED`, which `do_mmap` clears without `FMODE_WRITE`, and
            // the only mappings its `msync` writes back.
            if let Backing::File(fm) = vma.backing
                && fm.shared
                && fm.may_write
                && !seen.contains(&fm.file_id)
            {
                // As `file_page`'s: every VMA's file is in `mapped_files`.
                let mapped = inner
                    .mapped_files
                    .get(&fm.file_id)
                    .expect("a mapped file stays in mapped_files while a VMA maps it");
                seen.push(fm.file_id);
                found.shared.push(mapped.guard().clone());
            }
        }
        if covered < end {
            found.hole = true;
        }
        found
    }

    /// Validate `[start, end)` for `madvise(MADV_FREE)` under Lock 1, matching
    /// Linux v6.12 `mm/madvise.c` `madvise_walk_vmas` and
    /// `madvise_free_single_vma`: any overlapping non-private-anonymous VMA
    /// (file-backed or shared anonymous), or any LOCKED VMA, returns `EINVAL` immediately (even
    /// after an earlier gap); otherwise any unmapped gap returns `ENOMEM`.
    pub fn check_madvise_free(&self, start: u64, end: u64) -> Result<(), u32> {
        let inner = self.inner.lock();
        if inner.torn_down {
            return Err(crate::linux::errno::ENOMEM);
        }
        let mut hole = false;
        let mut covered = start;
        for vma in inner.vmas.overlapping(start, end) {
            if vma.start > covered {
                hole = true;
            }
            covered = vma.end;
            if vma.flags.contains(VmaFlags::LOCKED) || !matches!(vma.backing, Backing::Anonymous) {
                return Err(crate::linux::errno::EINVAL);
            }
        }
        if hole || covered < end {
            return Err(crate::linux::errno::ENOMEM);
        }
        Ok(())
    }

    /// Fill credential auxv values on a fresh, unpublished initial stack.
    /// Each of `AT_UID`, `AT_EUID`, `AT_GID`, `AT_EGID` and `AT_SECURE` is
    /// found by its key, never by position (the vector's layout changes:
    /// `AT_SYSINFO_EHDR` and `AT_BASE` are optional), and must be present
    /// exactly once before `AT_NULL`, or the call fails without writing.
    pub(crate) fn set_exec_ids(&self, aux_start: u64, result: &lumen_cred::ExecResult) -> Result<(), UserVmError> {
        use lumen_elf::stack::{AT_EGID, AT_EUID, AT_GID, AT_NULL, AT_SECURE, AT_UID};
        /// More pairs than lumen-elf ever emits: a missing `AT_NULL` is an error.
        const MAX_PAIRS: u64 = 64;
        let _inner = self.inner.lock();
        let c = &result.creds;
        let ids = [
            (AT_UID, c.visible_id(c.uids().real) as u64),
            (AT_EUID, c.visible_id(c.uids().effective) as u64),
            (AT_GID, c.visible_id(c.gids().real) as u64),
            (AT_EGID, c.visible_id(c.gids().effective) as u64),
            (AT_SECURE, u64::from(result.secure)),
        ];
        let mut slots = [None::<u64>; 5];
        let mut terminated = false;
        for pair in 0..MAX_PAIRS {
            let at = aux_start + pair * 16;
            let mut key = [0u8; 8];
            self.read_mapped_bytes_locked(at, &mut key)?;
            let key = u64::from_ne_bytes(key);
            if key == AT_NULL {
                terminated = true;
                break;
            }
            if let Some(i) = ids.iter().position(|&(k, _)| k == key)
                && slots[i].replace(at + 8).is_some()
            {
                return Err(UserVmError::InvalidArg);
            }
        }
        if !terminated || slots.iter().any(Option::is_none) {
            return Err(UserVmError::InvalidArg);
        }
        for (slot, &(_, id)) in slots.iter().zip(ids.iter()) {
            self.write_mapped_bytes_locked(slot.expect("checked above"), &id.to_ne_bytes())?;
        }
        Ok(())
    }

    /// Copy already-mapped user bytes at `va` out of `self.root` via the HHDM.
    fn read_mapped_bytes_locked(&self, mut va: u64, mut out: &mut [u8]) -> Result<(), UserVmError> {
        while !out.is_empty() {
            let page_start = lumen_vm::align_down_page(va);
            let off = (va - page_start) as usize;
            let chunk = (PAGE_SIZE as usize - off).min(out.len());
            let page_va = VirtAddr::new(page_start).ok_or(UserVmError::InvalidArg)?;
            let phys = match paging::walk_user(self.root, page_va).end() {
                WalkEnd::Mapped(m) | WalkEnd::ProtNone(m) => m.phys,
                _ => return Err(UserVmError::InvalidArg),
            };
            let src = super::phys_to_virt(phys.start()).as_ptr::<u8>();
            let (head, tail) = out.split_at_mut(chunk);
            // SAFETY: callers hold Lock 1; `phys` is a mapped user frame the
            // HHDM maps readable, and off + chunk <= PAGE_SIZE.
            unsafe { core::ptr::copy_nonoverlapping(src.add(off), head.as_mut_ptr(), chunk) };
            out = tail;
            va += chunk as u64;
        }
        Ok(())
    }

    /// Copy `bytes` into already-mapped pages of `self.root` via the HHDM.
    fn write_mapped_bytes_locked(&self, mut va: u64, mut bytes: &[u8]) -> Result<(), UserVmError> {
        while !bytes.is_empty() {
            let page_start = lumen_vm::align_down_page(va);
            let off = (va - page_start) as usize;
            let chunk = (PAGE_SIZE as usize - off).min(bytes.len());
            let page_va = VirtAddr::new(page_start).ok_or(UserVmError::InvalidArg)?;
            let phys = match paging::walk_user(self.root, page_va).end() {
                WalkEnd::Mapped(m) | WalkEnd::ProtNone(m) => m.phys,
                _ => return Err(UserVmError::InvalidArg),
            };
            let dst = super::phys_to_virt(phys.start()).as_mut_ptr::<u8>();
            debug_assert_eq!(frame::user_count(phys), 1, "loader writes only fresh private pages");
            // SAFETY: callers hold Lock 1 and write only newly mapped count-1
            // private pages, never a shared frame. The HHDM maps this usable
            // RAM writable, and off + chunk <= PAGE_SIZE.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(off), chunk) };
            va += chunk as u64;
            bytes = &bytes[chunk..];
        }
        Ok(())
    }

    /// Unmap the PTEs of `removed` (VMAs `VmaMap` just took out) and move
    /// the open references and mappers registrations of files no VMA maps any
    /// more into `gone`.
    fn unmap_vmas_locked(&self, inner: &mut AddressSpaceInner, removed: &[Vma], gone: &mut GoneFiles) {
        for vma in removed {
            if vma.backing.is_device() {
                acquire_split_device_ref(inner, vma.end);
            }
            self.unmap_range_locked(inner, vma.start, vma.end);
            ImageRange::trim(&mut inner.images, vma.start, vma.end);
        }
        if !inner.device_refs.is_empty()
            && let (Some(first), Some(last)) = (removed.first(), removed.last())
        {
            release_unmapped_device_refs(inner, first.start..last.end, gone);
        }
        if removed.iter().any(|v| matches!(v.backing, Backing::File(_))) {
            release_unmapped_files(inner, gone);
        } else {
            for vma in removed {
                if let Backing::SharedAnon { object_id, .. } = vma.backing
                    && !vmas_reference_object(&inner.vmas, object_id)
                {
                    inner.shmem.remove(&object_id);
                }
            }
        }
    }

    /// [`Self::unmap_range_locked`] for the one page at `page_va`.
    fn unmap_page_locked(&self, inner: &mut AddressSpaceInner, page_va: VirtAddr) {
        self.unmap_range_locked(inner, page_va.as_u64(), page_va.as_u64() + PAGE_SIZE);
    }

    /// Unmap populated leaves in page-aligned `[start, end)`: clear each
    /// leaf, shoot down stale translations across every active CPU
    /// (`tlb::shoot_down`), then release counted references, cache writable
    /// guards, and cache pins in that order. Batches counted frames on the
    /// stack so OOM rollbacks never allocate. Returns the number of removed
    /// leaves. Every removal except the counted CoW split and Drop uses this
    /// path, including cache-leaf replacement and teardown before freeing empty
    /// page tables.
    fn unmap_range_locked(&self, inner: &mut AddressSpaceInner, start: u64, end: u64) -> usize {
        self.unmap_range_accounted(inner, start, end, /* refund */ true)
    }
    fn unmap_range_accounted(&self, inner: &mut AddressSpaceInner, start: u64, end: u64, refund: bool) -> usize {
        const FRAME_BATCH: usize = 64;
        let writable = &inner.writable_maps;
        let mut leaves = 0usize;
        let mut batch = [PhysFrame::from_u64(0).expect("zero is aligned"); FRAME_BATCH];
        let mut batch_len = 0usize;
        let mut pending = PendingShoot::new();
        // SAFETY: `self.root` is owned by `self`, `inner` lock is held, and
        // `[start, end)` is page-aligned and strictly in the lower half.
        // Removed counted frames are held until `tlb::shoot_down` retires their
        // translations on every active CPU; cache writable guards and pins are
        // dropped only after the final shootdown.
        unsafe {
            self.unmap_leaves_accounted(start, end, refund, |leaf| {
                leaves += 1;
                release_order::step(&leaf, release_order::Step::Cleared);
                note_shared_leaf(writable, &leaf);
                if leaf.was_shared || leaf.was_device {
                    pending.add(&leaf);
                    return;
                }
                if batch_len == FRAME_BATCH {
                    pending.flush(self);
                    for &phys in &batch[..batch_len] {
                        // SAFETY: removed and retired across all active CPUs above.
                        drop(frame::UserFrame::from_leaf(phys));
                    }
                    batch_len = 0;
                }
                batch[batch_len] = leaf.phys;
                batch_len += 1;
                pending.add(&leaf);
            });
        }
        pending.flush(self);
        for &phys in &batch[..batch_len] {
            // SAFETY: every leaf in `batch` was removed and shot down above.
            drop(unsafe { frame::UserFrame::from_leaf(phys) });
        }
        drop_range(&mut inner.writable_maps, start, end);
        drop_range(&mut inner.pinned_pages, start, end);
        leaves
    }

    /// How many `PTE_SHARED` pages are pinned and how many of them are
    /// counted writable, for the ktests.
    #[cfg(feature = "ktest")]
    pub(crate) fn file_page_counts(&self) -> (usize, usize) {
        let inner = self.inner.lock();
        (inner.pinned_pages.len(), inner.writable_maps.len())
    }

    /// The number of files the address space holds open for its mappings,
    /// for the ktests.
    #[cfg(feature = "ktest")]
    pub(crate) fn mapped_file_count(&self) -> usize {
        self.inner.lock().mapped_files.len()
    }
}

/// Accumulates cleared or narrowed leaves across a page-table walk so they are
/// retired with a single [`tlb::shoot_down`] call (and, under `ktest`, recorded
/// as [`release_order::Step::Flushed`] after the shootdown completes).
struct PendingShoot {
    start: u64,
    end: u64,
    #[cfg(feature = "ktest")]
    shared: [u64; 64],
    #[cfg(feature = "ktest")]
    shared_len: usize,
}

impl PendingShoot {
    fn new() -> Self {
        Self {
            start: u64::MAX,
            end: 0,
            #[cfg(feature = "ktest")]
            shared: [0; 64],
            #[cfg(feature = "ktest")]
            shared_len: 0,
        }
    }

    fn add(&mut self, leaf: &paging::UserLeaf) {
        let va = leaf.va.as_u64();
        self.start = self.start.min(va);
        self.end = self.end.max(va + PAGE_SIZE);
        #[cfg(feature = "ktest")]
        if (leaf.was_shared || leaf.was_device) && self.shared_len < self.shared.len() {
            self.shared[self.shared_len] = leaf.phys.as_u64();
            self.shared_len += 1;
        }
    }

    fn flush(&mut self, space: &AddressSpace) {
        if self.start < self.end {
            tlb::shoot_down(space, Shoot::Pages(self.start..self.end));
            #[cfg(feature = "ktest")]
            for &phys in &self.shared[..self.shared_len] {
                release_order::record(phys, release_order::Step::Flushed);
            }
            // Mark flushed before replacing so `Drop` on the old value passes.
            self.start = u64::MAX;
            *self = Self::new();
        }
    }
}

impl Drop for PendingShoot {
    fn drop(&mut self) {
        debug_assert!(self.start >= self.end, "PendingShoot dropped unflushed");
    }
}

/// Release a removed counted leaf's reference. Cache pins and device VMA
/// use references are released separately after retirement.
///
/// # Safety
/// The leaf was removed exactly once and its translation retired from all
/// CPUs. The caller owns its reference; cache pins are released separately.
unsafe fn release_removed_leaf(leaf: &paging::UserLeaf) {
    if !leaf.was_shared && !leaf.was_device {
        // SAFETY: caller owns this removed, retired counted leaf's reference.
        drop(unsafe { frame::UserFrame::from_leaf(leaf.phys) });
    }
}

/// A leaf a walk just cleared, downgraded or swept: a `PTE_SHARED` one
/// whose hardware `DIRTY` bit is set marks its page dirty through its
/// [`WritableMap`], and its guard must exist exactly when it was writable
/// (the `writable_maps` invariant).
fn note_shared_leaf(writable: &BTreeMap<u64, WritableMap>, leaf: &paging::UserLeaf) {
    if !leaf.was_shared {
        return;
    }
    let guard = writable.get(&leaf.va.as_u64());
    debug_assert_eq!(guard.is_some(), leaf.was_writable, "writable_maps out of step at {}", leaf.va);
    if leaf.was_dirty
        && let Some(guard) = guard
    {
        guard.note_pte_dirty();
    }
}

/// The page of file VMA `vma` (mapping `fm`) at `page_va`, from the page
/// cache, or the fault's outcome when there is none: `BusError` for a page
/// wholly past the file's end, a failed disk read (`ext4` logged it), or a
/// page the file's quota or the cache's hard limit refuses, or an unlinked
/// inode; `OutOfMemory` when no frame is free.
///
/// The last kind is logged here: a `WARN` for a ring-3 fault (`from_user`),
/// once per streak of the same file and error, and only a `debug` line for
/// a kernel user copy, which hands its caller `-EFAULT` (a loop of `read`s
/// into a mapped hole on a full `tmpfs` would flood the log otherwise).
///
/// The `expect` relies on `mapped_files` holding every file a VMA maps
/// (`mmap_file` adds it; `release_unmapped_files` removes it only once no
/// VMA maps it).
fn file_page(
    inner: &mut AddressSpaceInner,
    vma: &Vma,
    fm: FileMapping,
    page_va: VirtAddr,
    from_user: bool,
) -> Result<MappedPage, FaultResult> {
    let file = inner.mapped_files.get(&fm.file_id).expect("a mapped file stays in mapped_files while a VMA maps it");
    let offset = fm.offset + (page_va.as_u64() - vma.start); // `VmaMap` checked it can't overflow
    let index = offset / PAGE_SIZE;
    let result = mmap_page(file.inode(), index);
    let err = match result {
        Err(e) if !matches!(e, VfsError::NoMem | VfsError::Range | VfsError::Io | VfsError::Stale) => e,
        other => {
            // Any other outcome ends this file's streak of warned failures.
            inner.fault_warned.take_if(|(id, _)| *id == fm.file_id);
            return other.map_err(|e| match e {
                VfsError::NoMem => FaultResult::OutOfMemory,
                _ => FaultResult::BusError, // `Range`, `Stale`, or `Io` (`ext4` logged it)
            });
        }
    };
    let inode = file.inode();
    let (dev, ino) = (inode.dev_id(), inode.ino());
    let warn = from_user && inner.fault_warned != Some((fm.file_id, err));
    if warn {
        inner.fault_warned = Some((fm.file_id, err));
    }
    let level = if warn { log::Level::Warn } else { log::Level::Debug };
    log::log!(target: "mm", level, "file page {index} of inode {dev:?}:{ino} can't be mapped ({err:?}): bus error");
    Err(FaultResult::BusError)
}

/// A ktest-only record of the steps of an unmap or downgrade, per page (by
/// its frame): its leaf cleared or made read-only, its TLB entry flushed,
/// and its [`WritableMap`] released, so a ktest can check they happen in
/// that order (ARCHITECTURE section 5's unmap order). Without the ktests
/// these are no-ops.
pub(crate) mod release_order {
    #[cfg(feature = "ktest")]
    use core::sync::atomic::Ordering;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Step {
        Cleared,
        Flushed,
        Released,
        VmasLowered,
    }

    #[cfg(feature = "ktest")]
    mod log {
        use core::sync::atomic::AtomicBool;

        use super::Step;
        use crate::sync::SpinLock;

        /// Whether a test is recording: checked before taking `LOG`, so a
        /// `WritableMap` dropped while nothing records takes no lock.
        pub(super) static ON: AtomicBool = AtomicBool::new(false);

        const CAP: usize = 64;

        /// The steps so far (a fixed array: recording never allocates),
        /// how many, and whether recording is on.
        pub(super) struct Log {
            pub(super) steps: [(u64, Step); CAP],
            pub(super) len: usize,
            pub(super) on: bool,
        }

        pub(super) static LOG: SpinLock<Log> =
            SpinLock::new(Log { steps: [(0, Step::Cleared); CAP], len: 0, on: false });
    }

    /// Record `step` of the `PTE_SHARED` or `PTE_DEVICE` page under `leaf`.
    #[inline]
    pub(crate) fn step(leaf: &super::paging::UserLeaf, step: Step) {
        if leaf.was_shared || leaf.was_device {
            record(leaf.phys.as_u64(), step);
        }
    }

    /// Record `step` of the page in frame `frame`.
    #[inline]
    pub(crate) fn record(frame: u64, step: Step) {
        #[cfg(feature = "ktest")]
        if log::ON.load(Ordering::Acquire) {
            let mut log = log::LOG.lock();
            if log.on && log.len < log.steps.len() {
                let at = log.len;
                log.steps[at] = (frame, step);
                log.len += 1;
            }
        }
        #[cfg(not(feature = "ktest"))]
        let _ = (frame, step);
    }

    /// Start recording, from nothing.
    #[cfg(feature = "ktest")]
    pub(crate) fn start() {
        let mut log = log::LOG.lock();
        log.len = 0;
        log.on = true;
        log::ON.store(true, Ordering::Release);
    }

    /// Stop recording and return the steps.
    #[cfg(feature = "ktest")]
    pub(crate) fn stop() -> alloc::vec::Vec<(u64, Step)> {
        log::ON.store(false, Ordering::Release);
        let mut log = log::LOG.lock();
        log.on = false;
        let (steps, len) = (log.steps, log.len);
        drop(log); // copied out: no allocation with the lock held
        steps[..len].to_vec()
    }
}

/// A failed `map_user_page` as a fault's outcome.
fn map_error_fault(err: MapError) -> FaultResult {
    match err {
        MapError::OutOfMemory => FaultResult::OutOfMemory,
        MapError::Budget => FaultResult::BudgetExceeded,
        _ => FaultResult::Invalid,
    }
}

/// Recount shared may-write VMAs after splits/merges; private-only files are skipped.
fn sync_writable_vmas(inner: &mut AddressSpaceInner) {
    if !inner.mapped_files.values().any(|m| m.tracks_writable) {
        return;
    }
    for mapped in inner.mapped_files.values_mut() {
        mapped.next_writable_vmas = 0;
    }
    for vma in inner.vmas.iter() {
        if let Backing::File(f) = vma.backing
            && f.shared
            && f.may_write
        {
            inner.mapped_files.get_mut(&f.file_id).expect("mapped file").next_writable_vmas += 1;
        }
    }
    for (&id, mapped) in &mut inner.mapped_files {
        if !mapped.tracks_writable {
            continue;
        }
        let count = mapped.next_writable_vmas;
        let counter = &page_cache::page_cache_mappers(&**mapped.inode()).expect("mappers");
        if count > mapped.writable_vmas {
            counter.add_writable_vmas(count - mapped.writable_vmas);
        } else if count < mapped.writable_vmas {
            release_order::record(id, release_order::Step::VmasLowered);
            counter.sub_writable_vmas(mapped.writable_vmas - count);
        }
        mapped.writable_vmas = count;
        mapped.tracks_writable = count != 0;
    }
}

fn vmas_reference_open(vmas: &VmaMap, open_id: u64) -> bool {
    vmas.iter().any(|v| matches!(v.backing, Backing::File(f) if f.open_id == open_id))
}

fn vmas_reference_object(vmas: &VmaMap, id: u64) -> bool {
    vmas.iter().any(|v| matches!(v.backing, Backing::SharedAnon { object_id, .. } if object_id == id))
}

/// Move the [`Mapped`] entries of files no VMA maps any more out of
/// `mapped_files` into `gone`, which the caller drops once `inner` is
/// released (unregistering each from its inode's [`Mappers`] list and
/// dropping its open reference). Liveness is read from the VMAs as they are
/// now, so a `MAP_FIXED` replace by the same file keeps its entry.
fn release_unmapped_files(inner: &mut AddressSpaceInner, gone: &mut GoneFiles) {
    inner.shmem.retain(|id, _| vmas_reference_object(&inner.vmas, *id));
    sync_writable_vmas(inner);
    if inner.mapped_files.is_empty() {
        return;
    }
    let unused: Vec<u64> = inner
        .mapped_files
        .keys()
        .copied()
        .filter(|&id| !inner.vmas.iter().any(|v| matches!(v.backing, Backing::File(fm) if fm.file_id == id)))
        .collect();
    for id in unused {
        if let Some(mapped) = inner.mapped_files.remove(&id) {
            gone.0.push(mapped);
        }
    }
    for mapped in inner.mapped_files.values_mut() {
        gone.1.extend(mapped.kept.extract_if(.., |kept| !vmas_reference_open(&inner.vmas, kept.open_id())));
        debug_assert!(!mapped.kept.is_empty());
    }
}

impl Drop for AddressSpace {
    fn drop(&mut self) {
        assert_ne!(arch::paging::active_root(), self.root, "AddressSpace dropped while CR3 still holds {}", self.root);
        let active = self.active.load(Ordering::Acquire);
        assert_eq!(active, 0, "AddressSpace dropped while active on CPUs {active:#x}");
        // A torn-down space owns only its page-table root and is safe in
        // finish_switch. Untorn-down file mappings/exec images can release the
        // last mount and sleep: their destruction requires thread context.
        if !crate::sched::can_block_now() {
            let inner = self.inner.get_mut();
            debug_assert!(
                inner.torn_down || (inner.mapped_files.is_empty() && inner.exe_files.is_empty()),
                "file references require teardown before dropping outside thread context"
            );
        }
        debug_assert!(!self.oom.is_victim(), "a victim must finish teardown before Drop");
        if self.inner.get_mut().torn_down {
            // SAFETY: lower half was already cleared by `teardown()`; only the
            // bare L4 root frame remains to be freed.
            unsafe { frame::free(self.root) }.expect("freeing user L4 root frame");
        } else {
            let writable = core::mem::take(&mut self.inner.get_mut().writable_maps);
            // SAFETY: no CPU holds this root, and &mut self excludes any
            // concurrent page-table mutation. Release leaves first so the
            // paging teardown sees only exclusively owned empty tables.
            unsafe {
                self.unmap_leaves(USER_MIN, USER_MAX, |leaf| {
                    note_shared_leaf(&writable, &leaf);
                    // SAFETY: the leaf is removed, no CPU holds this root,
                    // and PCIDE=0 retired translations on switching away.
                    release_removed_leaf(&leaf);
                });
            }
            // SAFETY: all leaves were removed above; only exclusively owned
            // empty tables remain, and no CPU holds this root.
            unsafe { paging::destroy_user_root(self.root, |_| unreachable!("all user leaves removed")) };
            self.uncharge_tables();
            // No CPU holds this `CR3`: that was the flush. Dropping each
            // `Mapped` unregisters from its inode's leaf `Mappers` spinlock
            // and drops its open reference. A final mount release can take
            // filesystem locks; this path requires sleeping thread context.
            drop(writable);
            let inner = self.inner.get_mut();
            inner.pinned_pages.clear();
            inner.mapped_files.clear();
            inner.device_refs.clear();
            inner.exe_files.clear();
        }
        debug_assert_eq!(self.rss_pages(), 0);
    }
}

/// The initial stack's top pages (`argv`, `envp`, `execfn`, `AT_RANDOM`'s
/// bytes and `auxv`), built before any page table or frame is allocated.
struct StackPages {
    bottom: u64,
    vdso: bool,
    buf: alloc::vec::Vec<u8>,
    initial: InitialStack,
}

impl StackPages {
    /// The stack for `main` and its interpreter: `AT_BASE` is the
    /// interpreter's load bias when there is one; `InvalidArg` unless an
    /// interpreter is given exactly when `main` names one.
    #[allow(clippy::too_many_arguments)]
    fn build(
        main: ElfImage<'_>,
        interp: Option<ElfImage<'_>>,
        argv: &[&[u8]],
        envp: &[&[u8]],
        execfn: &[u8],
        random: [u8; 16],
        stack_size: lumen_vm::StackSize,
        vdso: bool,
    ) -> Result<Self, UserVmError> {
        let mut auxv = match (main.plan.has_interp(), interp) {
            (false, None) => AuxvInfo::from_loaded(main.plan),
            (true, Some(interp)) => AuxvInfo::from_loaded_with_interp(main.plan, interp.plan.load_bias),
            _ => return Err(UserVmError::InvalidArg),
        };
        auxv.sysinfo_ehdr = vdso.then_some(VDSO_BASE);
        // Probe required initial stack bytes (and validate no interior NULs) without allocating.
        let required = match build_initial_stack(&mut [], USER_STACK_TOP, argv, envp, execfn, random, &auxv) {
            Err(StackBuildError::BufferTooSmall { required, .. }) => required,
            Err(e) => return Err(UserVmError::Stack(e)),
            Ok(info) => info.bytes_written,
        };
        if (required as u64) > stack_size.bytes() {
            return Err(UserVmError::Stack(StackBuildError::BufferTooSmall {
                required,
                available: stack_size.bytes() as usize,
            }));
        }
        let buf_len = lumen_vm::align_up_page((required as u64).max(1)).ok_or(UserVmError::InvalidArg)? as usize;
        let mut buf = Vec::new();
        buf.try_reserve_exact(buf_len).map_err(|_| UserVmError::OutOfMemory)?;
        buf.resize(buf_len, 0);
        let initial = build_initial_stack(&mut buf, USER_STACK_TOP, argv, envp, execfn, random, &auxv)
            .map_err(UserVmError::Stack)?;
        Ok(Self { buf, initial, bottom: stack_size.bottom(), vdso })
    }
}

/// Refuse a layout where the main image reaches the user stack or its guard
/// page, the interpreter is not wholly below the guard page (ARCHITECTURE
/// section 8), or the two overlap (each is already disjoint within itself),
/// before anything is mapped.
fn check_layout(
    main: &[MappedRange],
    interp: &[MappedRange],
    stack_bottom: u64,
    vdso: bool,
) -> Result<(), UserVmError> {
    if vdso && main.iter().chain(interp).any(|r| r.start < MMAP_TOP && VVAR_BASE < r.end) {
        return Err(UserVmError::Layout(LayoutClash::VdsoOverlap));
    }
    let stack_guard_bottom = stack_bottom - PAGE_SIZE;
    if main.iter().any(|a| a.end > stack_guard_bottom && a.start < USER_STACK_TOP) {
        return Err(UserVmError::Layout(LayoutClash::MainOnStack));
    }
    if interp.iter().any(|b| b.end > stack_guard_bottom) {
        return Err(UserVmError::Layout(LayoutClash::InterpNotBelowStack));
    }
    if main.iter().any(|a| interp.iter().any(|b| a.start < b.end && b.start < a.end)) {
        return Err(UserVmError::Layout(LayoutClash::ImagesOverlap));
    }
    Ok(())
}

#[cfg(feature = "ktest")]
pub(crate) fn build_relro_test_elf() -> alloc::vec::Vec<u8> {
    use lumen_elf::loader::{ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD};

    // 3 PT_LOAD segments:
    //  0: R-X code at 0x401000..0x401020 (file offset 0x1000, 32 bytes)
    //  1: R-- rodata at 0x402000..0x402800 (file offset 0x2000, 0x800 bytes)
    //  2: RW- data+bss at 0x402800..0x403200 (file offset 0x2800, filesz 0x100, memsz 0xa00)
    // Segments 1 and 2 share boundary page 0x402000 (RELRO union: RW-, neither clobbered).
    crate::user::build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[
            (PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, 0x20, 0x20),
            (PT_LOAD, PF_R, 0x2000, 0x40_2000, 0x800, 0x800),
            (PT_LOAD, PF_R | PF_W, 0x2800, 0x40_2800, 0x100, 0xa00),
        ],
        0x3000,
        &[(0x1000, &[0x90, 0x90, 0x90, 0xc3]), (0x2000, b"RO_PART!"), (0x2800, b"RW_PART!")],
    )
}

crate::ktest!(
    fn lazy_zero_fill_and_unmap() {
        use crate::user::{CopyError, copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;

        // Pre-warm heap slightly so BTreeMap/Vec allocations below reuse
        // existing heap pages and frame accounting stays exact.
        let _warm: alloc::vec::Vec<u8> = alloc::vec![0u8; 16 * 1024];
        drop(_warm);

        let elf_img = build_relro_test_elf();
        let free_before = frame::free_frames();

        // 1. Demand paging, zero-fill, PROT_NONE frame preservation, munmap, brk.
        {
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new failed")?);
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(arch::paging::active_root(), space.root());

            // Lazy anonymous mmap (3 pages RW) allocates NO leaf frames yet.
            let frames_before_mmap = frame::free_frames();
            let base = space
                .mmap_anon(
                    0,
                    3 * PAGE_SIZE,
                    Prot::READ | Prot::WRITE,
                    u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "mmap_anon failed")?;
            kassert_eq!(frame::free_frames(), frames_before_mmap);
            kassert!(matches!(
                paging::walk_user(space.root(), VirtAddr::new(base).unwrap()).end(),
                WalkEnd::NotPresent(_)
            ));

            // First read triggers real #PF demand paging -> zero-filled frame.
            let mut buf = [0xAAu8; 32];
            kassert_eq!(copy_from_user(&mut buf, base), Ok(()));
            kassert_eq!(buf, [0u8; 32]);
            kassert!(paging::walk_user(space.root(), VirtAddr::new(base).unwrap()).mapping().is_some());
            // Page 1 is still unmapped (lazy).
            kassert!(matches!(
                paging::walk_user(space.root(), VirtAddr::new(base + PAGE_SIZE).unwrap()).end(),
                WalkEnd::NotPresent(_)
            ));

            // Write sentinel data to page 0 and page 1 (page 1 demand-pages on write).
            let sentinel0 = b"lumen-protnone-preserve-01234567";
            let sentinel1 = b"second-page-sentinel-89abcdef012";
            kassert_eq!(copy_to_user(base, sentinel0), Ok(()));
            kassert_eq!(copy_to_user(base + PAGE_SIZE, sentinel1), Ok(()));
            let phys0 =
                paging::walk_user(space.root(), VirtAddr::new(base).unwrap()).mapping().ok_or("page 0 missing")?.phys;

            // mprotect(PROT_NONE) on page 0 preserves physical frame while faulting on access.
            space.mprotect(base, PAGE_SIZE, Prot::NONE).map_err(|_| "mprotect PROT_NONE")?;
            let pn = paging::walk_user(space.root(), VirtAddr::new(base).unwrap())
                .prot_none_mapping()
                .ok_or("expected ProtNone PTE")?;
            kassert_eq!(pn.phys, phys0);
            let frames_before_pn_fault = frame::free_frames();
            kassert_eq!(copy_from_user(&mut buf, base), Err(CopyError::Fault));
            kassert_eq!(copy_to_user(base, sentinel0), Err(CopyError::Fault));
            kassert_eq!(frame::free_frames(), frames_before_pn_fault);

            // mprotect back to RW restores the SAME physical frame and preserves data.
            space.mprotect(base, PAGE_SIZE, Prot::READ | Prot::WRITE).map_err(|_| "mprotect RW")?;
            let m0 =
                paging::walk_user(space.root(), VirtAddr::new(base).unwrap()).mapping().ok_or("page 0 not restored")?;
            kassert_eq!(m0.phys, phys0);
            kassert_eq!(copy_from_user(&mut buf, base), Ok(()));
            kassert_eq!(&buf, sentinel0);

            // mprotect to PROT_READ allows read, rejects write (P == 1 protection fault).
            space.mprotect(base + PAGE_SIZE, PAGE_SIZE, Prot::READ).map_err(|_| "mprotect RO")?;
            kassert_eq!(copy_from_user(&mut buf, base + PAGE_SIZE), Ok(()));
            kassert_eq!(&buf, sentinel1);
            kassert_eq!(copy_to_user(base + PAGE_SIZE, sentinel0), Err(CopyError::Fault));

            // mprotect error mapping: misaligned -> EINVAL, out-of-range/hole -> ENOMEM, len==0 -> Ok.
            kassert_eq!(
                space.mprotect(base + 1, PAGE_SIZE, Prot::READ).map_err(UserVmError::to_mprotect_errno),
                Err(errno::EINVAL)
            );
            kassert_eq!(
                space.mprotect(0, PAGE_SIZE, Prot::READ).map_err(UserVmError::to_mprotect_errno),
                Err(errno::ENOMEM)
            );
            kassert_eq!(space.mprotect(base, 0, Prot::READ), Ok(()));
            kassert_eq!(UserVmError::Vm(VmError::Access).to_errno(), errno::EACCES);
            kassert_eq!(UserVmError::Vm(VmError::Access).to_mprotect_errno(), errno::EACCES);
            // Defensive RSVD bit check never maps a frame.
            kassert_eq!(space.handle_page_fault(base + 2 * PAGE_SIZE, FAULT_RESERVED), FaultResult::Invalid);

            // Turn page 0 back to PROT_NONE and verify munmap frees BOTH Present and PTE_PROTNONE frames.
            space.mprotect(base, PAGE_SIZE, Prot::NONE).map_err(|_| "mprotect PROT_NONE 2")?;
            let frames_before_unmap = frame::free_frames();
            space.munmap(base, 3 * PAGE_SIZE).map_err(|_| "munmap failed")?;
            // 2 populated leaf frames freed (page 0 PROT_NONE + page 1 Present; page 2 never faulted).
            kassert_eq!(frame::free_frames(), frames_before_unmap + 2);
            kassert_eq!(copy_from_user(&mut buf, base), Err(CopyError::Fault));

            // brk: byte-granular growth, lazy zero-fill, shrink across page frees tail frame.
            let b0 = space.brk(0, u64::MAX);
            kassert_eq!(space.brk(b0 + 100, u64::MAX), b0 + 100);
            kassert_eq!(copy_from_user(&mut buf, b0), Ok(()));
            kassert_eq!(buf, [0u8; 32]);
            kassert_eq!(copy_to_user(b0, sentinel0), Ok(()));
            kassert_eq!(space.brk(b0 + PAGE_SIZE + 50, u64::MAX), b0 + PAGE_SIZE + 50);
            kassert_eq!(copy_to_user(b0 + PAGE_SIZE, sentinel1), Ok(()));
            let frames_before_shrink = frame::free_frames();
            kassert_eq!(space.brk(b0 + 100, u64::MAX), b0 + 100);
            kassert_eq!(frame::free_frames(), frames_before_shrink + 1);
            kassert_eq!(copy_from_user(&mut buf, b0), Ok(()));
            kassert_eq!(&buf, sentinel0);
            kassert_eq!(copy_from_user(&mut buf, b0 + PAGE_SIZE), Err(CopyError::Fault));
            // Invalid brk below initial returns unchanged current break.
            kassert_eq!(space.brk(b0 - 16, u64::MAX), b0 + 100);

            drop(_active);
            space.teardown();
        }
        kassert_eq!(arch::paging::active_root(), paging::kernel_root());
        kassert_eq!(frame::free_frames(), free_before);

        // 2. Static ELF64 load with RELRO shared boundary page, .bss zero-fill,
        //    lazy 8 MiB stack, and malformed ELF rejection with zero frame leaks.
        {
            let bad_res = AddressSpace::from_elf(b"not an elf", &[], &[], b"bad", [0; 16]);
            kassert!(matches!(bad_res, Err(UserVmError::Elf(ElfLoadError::Truncated))));
            kassert_eq!(frame::free_frames(), free_before);

            let (space, prog) = AddressSpace::from_elf(&elf_img, &[b"/test"], &[b"K=V"], b"/test", [0x5a; 16])
                .map_err(|_| "from_elf failed")?;
            kassert_eq!(prog.entry, 0x40_1000);
            kassert_eq!(prog.rsp % 16, 0);
            kassert_eq!(prog.initial_brk, 0x40_4000);

            // Top stack page is eagerly mapped; lower stack pages are lazy (NotPresent).
            kassert!(
                paging::walk_user(space.root(), VirtAddr::new(USER_STACK_TOP - PAGE_SIZE).unwrap()).mapping().is_some()
            );
            kassert!(matches!(
                paging::walk_user(space.root(), VirtAddr::new(USER_STACK_TOP - 2 * PAGE_SIZE).unwrap()).end(),
                WalkEnd::NotPresent(_)
            ));

            let space = Arc::new(space);
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());

            // Verify RELRO shared page preserved both RO and RW segment bytes and is writable.
            let mut ro_bytes = [0u8; 8];
            let mut rw_bytes = [0u8; 8];
            let mut bss_bytes = [0xFFu8; 16];
            kassert_eq!(copy_from_user(&mut ro_bytes, 0x40_2000), Ok(()));
            kassert_eq!(&ro_bytes, b"RO_PART!");
            kassert_eq!(copy_from_user(&mut rw_bytes, 0x40_2800), Ok(()));
            kassert_eq!(&rw_bytes, b"RW_PART!");
            kassert_eq!(copy_from_user(&mut bss_bytes, 0x40_3000), Ok(()));
            kassert_eq!(bss_bytes, [0u8; 16]);
            // Code page is read-only/executable (not writable).
            kassert_eq!(copy_to_user(0x40_1000, b"nope"), Err(CopyError::Fault));
            // Demand-page a lower stack page.
            kassert_eq!(copy_from_user(&mut bss_bytes, USER_STACK_TOP - 4 * PAGE_SIZE), Ok(()));
            kassert_eq!(bss_bytes, [0u8; 16]);

            drop(_active);
            space.teardown();
        }
        kassert_eq!(arch::paging::active_root(), paging::kernel_root());
        kassert_eq!(frame::free_frames(), free_before);
        Ok(())
    }
);

// File-backed mappings (#255): every test below runs on real PTEs, faulting
// through `copy_to_user`/`copy_from_user` (real `#PF`s from a kernel user
// copy) or calling `handle_page_fault` directly, over files on a fresh
// `tmpfs` and a fresh `ext4` volume (`vfs::page_cache::ktest_files`).

#[cfg(feature = "ktest")]
use crate::vfs::page_cache::ktest_files;

/// A populated present or PROT_NONE leaf, for counted-frame ktests.
#[cfg(feature = "ktest")]
pub(crate) fn ktest_any_leaf(space: &AddressSpace, addr: u64) -> Result<lumen_mm::paging::Mapping, &'static str> {
    let walk = paging::walk_user(space.root(), VirtAddr::new(addr).ok_or("invalid address")?);
    walk.mapping().or_else(|| walk.prot_none_mapping()).ok_or("missing leaf")
}

/// The present leaf at `va`, if any.
#[cfg(feature = "ktest")]
pub(crate) fn file_vm_leaf(space: &AddressSpace, va: u64) -> Option<lumen_mm::paging::Mapping> {
    paging::walk_user(space.root(), VirtAddr::new(va)?).mapping()
}

/// Number of entries currently on `inode`'s [`Mappers`] list, for ktests.
#[cfg(feature = "ktest")]
pub(crate) fn file_vm_mappers(inode: &dyn VfsInode) -> usize {
    page_cache::page_cache_mappers(inode).map_or(0, Mappers::len)
}

/// Run `check` in a fresh `tmpfs`'s root, then in a fresh `ext4` volume's
/// (devices `0:minor` and `0:minor+1`), naming the filesystem on failure.
#[cfg(feature = "ktest")]
fn file_vm_on_both(
    minor: u32,
    mut check: impl FnMut(&Arc<dyn VfsInode>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    use crate::vfs::page_cache::ktest_files::{Ext4Volume, TmpfsVolume};
    let tmpfs = TmpfsVolume::new(minor, 64 * PAGE_SIZE as usize);
    check(&tmpfs.root).inspect_err(|_| crate::ktest::diag(format_args!("on tmpfs")))?;
    let ext4 = Ext4Volume::new(minor + 1)?;
    check(&ext4.root).inspect_err(|_| crate::ktest::diag(format_args!("on ext4")))
}

/// Whether the recorded `steps` hold page `frame`'s clear, flush and
/// release, in that order.
#[cfg(feature = "ktest")]
fn file_vm_ordered(steps: &[(u64, release_order::Step)], frame: u64) -> bool {
    use release_order::Step;
    let at = |step| steps.iter().position(|&s| s == (frame, step));
    let (c, f, r) = (at(Step::Cleared), at(Step::Flushed), at(Step::Released));
    c.is_some() && c < f && f < r
}

/// Whether every release in `steps` comes after every flush: the guards
/// are dropped once the walk is done, not leaf by leaf.
#[cfg(feature = "ktest")]
fn file_vm_released_after_the_walk(steps: &[(u64, release_order::Step)]) -> bool {
    use release_order::Step;
    let last_flush = steps.iter().rposition(|&(_, s)| s == Step::Flushed);
    let first_release = steps.iter().position(|&(_, s)| s == Step::Released);
    first_release.is_some() && last_flush < first_release
}

/// How many lines of the kernel log's ring hold `text`.
#[cfg(feature = "ktest")]
fn file_vm_logged(text: &str) -> usize {
    let mut buf = vec![0u8; 64 * 1024];
    let (n, _) = crate::klog::copy_recent(&mut buf);
    core::str::from_utf8(&buf[..n]).map_or(0, |s| s.lines().filter(|l| l.contains(text)).count())
}

/// `f` as `mmap` of a descriptor open `O_RDWR` maps it: through an open
/// file description of its own, standing in for a descriptor's, dropped on
/// return (the `MappedFile` keeps a clone of its open reference). Opening
/// it takes `OpenGuard::try_new`: it may sleep (no spinlock held), and
/// refuses (`"open the file"`) an inode an unlink has freed.
#[cfg(feature = "ktest")]
pub(crate) fn file_vm_open(f: &Arc<dyn VfsInode>) -> Result<MappedFile, &'static str> {
    file_vm_open_as(f, lumen_vfs::OpenFlags::O_RDWR)
}

/// [`file_vm_open`] through a description open `O_RDONLY`.
#[cfg(feature = "ktest")]
fn file_vm_open_ro(f: &Arc<dyn VfsInode>) -> Result<MappedFile, &'static str> {
    file_vm_open_as(f, lumen_vfs::OpenFlags::O_RDONLY)
}

#[cfg(feature = "ktest")]
fn file_vm_open_as(f: &Arc<dyn VfsInode>, flags: u32) -> Result<MappedFile, &'static str> {
    file_vm_open_path(f, b"/ktest/file", flags)
}

/// `f` opened with `flags` by `path` (its bytes, as `/proc/<pid>/maps`
/// shows them), as a mapping keeps it.
#[cfg(feature = "ktest")]
fn file_vm_open_path(f: &Arc<dyn VfsInode>, path: &[u8], flags: u32) -> Result<MappedFile, &'static str> {
    let flags = lumen_vfs::OpenFlags::from_bits(flags);
    let file = crate::linux::process::KernelFile::new_unchecked_flags(Arc::clone(f), Arc::from(path), flags)
        .map_err(|_| "open the file")?;
    let mut mapped = MappedFile::of(&file, true);
    // Inode-only fixtures use the boot namespace's unique view. Production
    // mmap always receives the description's explicitly resolved Path.
    let location = lumen_vfs::VfsCacheOps::inode_path(crate::vfs::tables(), f).map_err(|_| "fixture mount")?;
    if let Some(location) = location {
        mapped.guard = OpenGuard::try_from_path(&location).map_err(|_| "fixture path guard")?;
    }
    Ok(mapped)
}

#[cfg(feature = "ktest")]
const RW: Prot = Prot::READ.union(Prot::WRITE);

crate::ktest!(
    fn file_vm_maps_names_a_mapped_file_by_its_path_bytes() {
        // #268: a file mapped through a descriptor opened by a path that
        // isn't UTF-8 and holds two newlines is named in `format_maps` by
        // the path's bytes, each newline as `\012`: the listing stays one
        // line, which a name can't split.
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use crate::{kassert, kassert_eq};
        let vol = TmpfsVolume::new(272, 16 * PAGE_SIZE as usize);
        let f = ktest_files::file(&vol.root, "maps.bin", &ktest_files::pattern(PAGE_SIZE as usize, 1))?;
        let file = file_vm_open_path(&f, b"/k/\xff\nf\n", lumen_vfs::OpenFlags::O_RDONLY)?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let mapped =
            space.mmap_file(MapPlace::Hint(None), PAGE_SIZE, Prot::READ, file, 0, Sharing::Private, MapLock::UNLIMITED);
        let maps = space.format_maps();
        space.teardown();
        mapped.map_err(|_| "mmap_file")?;
        let named = maps.ends_with(b" /k/\xff\\012f\\012\n");
        if !named {
            crate::ktest::diag(format_args!("maps: {:?}", lumen_vfs::Escaped(&maps)));
        }
        kassert!(named);
        kassert_eq!(maps.iter().filter(|&&b| b == b'\n').count(), 1);
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_shared_mapping_is_coherent_both_ways() {
        // `MAP_SHARED` maps the cache's own frame: a store through the PTE
        // is what `read_at` reads, and `write_at` shows through the mapping.
        // A read maps it read-only and uncounted; a store (to a mapped or a
        // not-yet-mapped page) makes it writable and counts it.
        use crate::user::{CopyError, copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(150, |dir| {
            let data = ktest_files::pattern(2 * P as usize + 100, 3);
            let f = ktest_files::file(dir, "shared.bin", &data)?;
            let opens = f.open_count();
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let base = space
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "mmap_file")?;
            kassert_eq!(space.file_page_counts(), (0, 0)); // lazy
            kassert_eq!(space.mapped_file_count(), 1);
            kassert_eq!(f.open_count(), opens + 1);
            let pages = [mmap_page(&f, 0), mmap_page(&f, 1), mmap_page(&f, 2)];
            let [Ok(p0), Ok(p1), Ok(p2)] = pages else {
                return Err("mmap_page");
            };
            {
                let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                let mut buf = [0u8; 16];
                kassert_eq!(copy_from_user(&mut buf, base + 8), Ok(()));
                kassert!(buf[..] == data[8..24]);
                let m = file_vm_leaf(&space, base).ok_or("page 0 not mapped")?;
                kassert!(m.shared && !m.writable);
                kassert_eq!(m.phys, p0.page().phys_frame());
                kassert_eq!(space.file_page_counts(), (1, 0));
                kassert_eq!(p0.page().writable_maps(), 0);

                // `write_at` across pages 0 and 1, read through the mapping.
                kassert_eq!(f.write_at(P - 4, b"ABCDEFGH").map_err(|_| "write_at")?, 8);
                kassert_eq!(copy_from_user(&mut buf[..8], base + P - 4), Ok(()));
                kassert_eq!(&buf[..8], b"ABCDEFGH");
                kassert_eq!(space.file_page_counts(), (2, 0));

                // Stores: page 0 promoted, page 2 filled writable at once.
                kassert_eq!(copy_to_user(base + 100, b"through-the-pte"), Ok(()));
                let m = file_vm_leaf(&space, base).ok_or("page 0 gone")?;
                kassert!(m.shared && m.writable);
                kassert_eq!(m.phys, p0.page().phys_frame());
                kassert_eq!(copy_to_user(base + 2 * P + 10, b"last-page"), Ok(()));
                let m = file_vm_leaf(&space, base + 2 * P).ok_or("page 2 not mapped")?;
                kassert!(m.shared && m.writable);
                kassert_eq!(m.phys, p2.page().phys_frame());
                kassert_eq!(space.file_page_counts(), (3, 2));
                kassert_eq!((p0.page().writable_maps(), p1.page().writable_maps()), (1, 0));
                kassert_eq!(p2.page().writable_maps(), 1);
                kassert!(ktest_files::read(&f, 100, 15)? == b"through-the-pte");
                kassert!(ktest_files::read(&f, 2 * P + 10, 9)? == b"last-page");
                kassert_eq!(f.stat().map_err(|_| "stat")?.size, data.len() as u64); // never extended
                // The last page's bytes past EOF read as zeros.
                kassert_eq!(copy_from_user(&mut buf, base + 2 * P + 200), Ok(()));
                kassert_eq!(buf, [0u8; 16]);
                space.munmap(base, 3 * P).map_err(|_| "munmap")?;
                // A stale TLB entry would still let this read through.
                kassert_eq!(copy_from_user(&mut buf, base), Err(CopyError::Fault));
            }
            kassert!(frame::is_allocated(p0.page().phys_frame())); // the cache's, never freed
            kassert_eq!(space.file_page_counts(), (0, 0));
            kassert_eq!((p0.page().writable_maps(), p2.page().writable_maps()), (0, 0));
            kassert_eq!(space.mapped_file_count(), 0);
            kassert_eq!(f.open_count(), opens);
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_private_mapping_copies_on_write() {
        // `MAP_PRIVATE`: a read maps the cache's frame read-only; a store
        // copies it into a private frame (after a read, or at once), which
        // neither the file nor another mapping sees, and which doesn't see
        // the file's later writes. Teardown frees the copies, never the
        // cache's frames.
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(152, |dir| {
            let data = ktest_files::pattern(2 * P as usize, 5);
            let f = ktest_files::file(dir, "private.bin", &data)?;
            let opens = f.open_count();
            let cache0 = mmap_page(&f, 0).map_err(|_| "mmap_page 0")?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let a = space
                .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "map a")?;
            let b = space
                .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "map b")?;
            let (copy_a, copy_b);
            {
                let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                let mut buf = [0u8; 9];
                kassert_eq!(copy_from_user(&mut buf, a + 5), Ok(()));
                let m = file_vm_leaf(&space, a).ok_or("a not mapped")?;
                kassert!(m.shared && !m.writable);
                kassert_eq!(m.phys, cache0.page().phys_frame());
                kassert_eq!(space.file_page_counts(), (1, 0));

                // A store after the read: copy-on-write.
                kassert_eq!(copy_to_user(a + 5, b"private-a"), Ok(()));
                let m = file_vm_leaf(&space, a).ok_or("a gone")?;
                kassert!(!m.shared && m.writable);
                kassert!(m.phys != cache0.page().phys_frame());
                copy_a = m.phys;
                kassert!(frame::is_allocated(copy_a));
                kassert_eq!(space.file_page_counts(), (0, 0)); // the pin went with the leaf
                kassert_eq!(cache0.page().writable_maps(), 0);
                kassert!(ktest_files::read(&f, 0, data.len())? == data);
                kassert_eq!(copy_from_user(&mut buf, b + 5), Ok(()));
                kassert!(buf[..] == data[5..14]);
                kassert_eq!(copy_from_user(&mut buf, a), Ok(()));
                kassert!(buf[..5] == data[..5]); // the copy kept the rest of the page

                // A store to a page never mapped: a private copy at once.
                kassert_eq!(copy_to_user(b + P + 7, b"private-b"), Ok(()));
                let m = file_vm_leaf(&space, b + P).ok_or("b page 1 not mapped")?;
                kassert!(!m.shared && m.writable);
                copy_b = m.phys;
                kassert!(ktest_files::read(&f, 0, data.len())? == data);
                kassert_eq!(copy_from_user(&mut buf, a + P + 7), Ok(()));
                kassert!(buf[..] == data[P as usize + 7..P as usize + 16]);

                // The file's own later writes: seen through b's untouched
                // read-only page 0, not through a's copy.
                kassert_eq!(f.write_at(5, b"file-side").map_err(|_| "write_at")?, 9);
                kassert_eq!(copy_from_user(&mut buf, b + 5), Ok(()));
                kassert_eq!(&buf, b"file-side");
                kassert_eq!(copy_from_user(&mut buf, a + 5), Ok(()));
                kassert_eq!(&buf, b"private-a");
            }
            space.teardown();
            kassert!(!frame::is_allocated(copy_a));
            kassert!(!frame::is_allocated(copy_b));
            kassert!(frame::is_allocated(cache0.page().phys_frame()));
            kassert_eq!(space.file_page_counts(), (0, 0));
            kassert_eq!(space.mapped_file_count(), 0);
            kassert_eq!(f.open_count(), opens);
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_refuses_writes_without_may_write_and_unmappable_files() {
        // `PROT_WRITE` on a mapping without `VM_MAYWRITE` (an `O_RDONLY`
        // descriptor's `MAP_SHARED`) is `EACCES`, at `mmap` and at
        // `mprotect`; a directory has no pages (`ENODEV`); a misaligned
        // offset is `EINVAL`. None keeps a reference to the file.
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(154, |dir| {
            let f = ktest_files::file(dir, "ro.bin", &ktest_files::pattern(P as usize, 7))?;
            let opens = f.open_count();
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let refused = space.mmap_file(
                MapPlace::Hint(None),
                P,
                RW,
                file_vm_open_ro(&f)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            );
            kassert_eq!(refused, Err(UserVmError::Vm(VmError::Access)));
            kassert_eq!(refused.map_err(UserVmError::to_errno), Err(errno::EACCES));
            kassert_eq!((space.mapped_file_count(), f.open_count()), (0, opens));
            let ro = space
                .mmap_file(
                    MapPlace::Hint(None),
                    P,
                    Prot::READ,
                    file_vm_open_ro(&f)?,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "ro")?;
            kassert_eq!(space.mprotect(ro, P, RW), Err(UserVmError::Vm(VmError::Access)));
            kassert_eq!(space.handle_page_fault(ro, 1 << 1), FaultResult::Invalid); // a store
            kassert!(space.handle_page_fault(ro, 0).is_resolved()); // a read
            kassert_eq!(space.file_page_counts(), (1, 0));
            let not_file = space.mmap_file(
                MapPlace::Hint(None),
                P,
                Prot::READ,
                file_vm_open_ro(dir)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            );
            kassert_eq!(not_file.map_err(UserVmError::to_errno), Err(errno::ENODEV));
            let misaligned = space.mmap_file(
                MapPlace::Hint(None),
                P,
                Prot::READ,
                file_vm_open(&f)?,
                100,
                Sharing::Private,
                MapLock::UNLIMITED,
            );
            kassert_eq!(misaligned, Err(UserVmError::Vm(VmError::Misaligned)));
            kassert_eq!(space.mapped_file_count(), 1);
            drop(space);
            kassert_eq!(f.open_count(), opens);
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_shared_write_right_is_each_descriptions_own() {
        // A `MAP_SHARED` mapping's right to store to the file comes from the
        // description it maps, not from the first mapping of the file (the
        // one whose open reference the address space keeps), in either
        // order: only the `O_RDWR` mapping may be made writable, maps a
        // store's page writable, and is one `msync` writes back. A private
        // mapping, which may always be made writable, is never written back.
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(180, |dir| {
            let f = ktest_files::file(dir, "modes.bin", &ktest_files::pattern(P as usize, 9))?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let shared = |file| {
                space.mmap_file(MapPlace::Hint(None), P, Prot::READ, file, 0, Sharing::Shared, MapLock::UNLIMITED)
            };
            let synced = |va: u64| space.msync_files(va, va + P).shared.len();
            for rw_first in [true, false] {
                let (rw, ro) = if rw_first {
                    let rw = shared(file_vm_open(&f)?).map_err(|_| "map rw")?;
                    let ro = shared(file_vm_open_ro(&f)?).map_err(|_| "map ro")?;
                    (rw, ro)
                } else {
                    let ro = shared(file_vm_open_ro(&f)?).map_err(|_| "map ro")?;
                    let rw = shared(file_vm_open(&f)?).map_err(|_| "map rw")?;
                    (rw, ro)
                };
                kassert_eq!(space.mapped_file_count(), 1); // the first one's kept
                kassert_eq!((synced(rw), synced(ro)), (1, 0));
                kassert_eq!(space.mprotect(ro, P, RW), Err(UserVmError::Vm(VmError::Access)));
                kassert_eq!(space.mprotect(rw, P, RW), Ok(()));
                kassert!(space.handle_page_fault(rw, 1 << 1).is_resolved()); // a store
                let leaf = file_vm_leaf(&space, rw).ok_or("rw not mapped")?;
                kassert!(leaf.shared && leaf.writable);
                kassert_eq!((synced(rw), synced(ro)), (1, 0));
                let private = space
                    .mmap_file(MapPlace::Hint(None), P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                    .map_err(|_| "map private")?;
                kassert!(space.handle_page_fault(private, 1 << 1).is_resolved()); // a copy
                kassert_eq!(synced(private), 0);
                space.munmap(private, P).map_err(|_| "munmap private")?;
                space.munmap(rw, P).map_err(|_| "munmap rw")?;
                space.munmap(ro, P).map_err(|_| "munmap ro")?;
                kassert_eq!(space.mapped_file_count(), 0);
            }
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_fault_past_eof_is_a_bus_error() {
        // A page wholly past the file's end has nothing to map: a bus error
        // for a read or a store, shared or private, and `-EFAULT` for a
        // kernel user copy (the fixup path). The page holding the end maps.
        use crate::user::{CopyError, copy_from_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(156, |dir| {
            let f = ktest_files::file(dir, "short.bin", &ktest_files::pattern(100, 9))?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let s = space
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "shared")?;
            let p = space
                .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "private")?;
            kassert_eq!(space.handle_page_fault(s + P, 0), FaultResult::BusError);
            kassert_eq!(space.handle_page_fault(s + 2 * P + 8, 1 << 1), FaultResult::BusError);
            kassert_eq!(space.handle_page_fault(p + P, 1 << 1), FaultResult::BusError);
            kassert_eq!(space.handle_page_fault(p + P, 0), FaultResult::BusError);
            kassert_eq!(space.file_page_counts(), (0, 0));
            kassert!(space.handle_page_fault(s, 0).is_resolved());
            kassert!(file_vm_leaf(&space, s).is_some_and(|m| m.shared));
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut buf = [0u8; 8];
            kassert_eq!(copy_from_user(&mut buf, s + P), Err(CopyError::Fault));
            kassert_eq!(copy_from_user(&mut buf, p + P + 64), Err(CopyError::Fault));
            kassert_eq!(copy_from_user(&mut buf, s + 100), Ok(()));
            kassert_eq!(buf, [0u8; 8]); // past EOF in the last page
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_disk_read_error_is_a_bus_error() {
        // A page whose disk read fails is a bus error (the `ext4` fill logs
        // the device, inode and page once); once the disk reads again, the
        // same fault maps it.
        use crate::vfs::page_cache::ktest_files::{Ext4Volume, reclaim_ext4};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        let vol = Ext4Volume::new(158)?;
        let data = ktest_files::pattern(3 * P as usize, 11);
        let f = ktest_files::file(&vol.root, "unreadable.bin", &data)?;
        f.sync(false).map_err(|_| "sync")?;
        kassert_eq!(reclaim_ext4(&f)?, 0); // nothing cached: a fault reads the disk
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let base = space
            .mmap_file(
                MapPlace::Hint(None),
                3 * P,
                Prot::READ,
                file_vm_open(&f)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "map")?;
        vol.fail_reads(true);
        let failed = space.handle_page_fault(base + 2 * P, 0);
        vol.fail_reads(false);
        kassert_eq!(failed, FaultResult::BusError);
        kassert!(file_vm_leaf(&space, base + 2 * P).is_none());
        kassert!(space.handle_page_fault(base + 2 * P, 0).is_resolved());
        kassert!(file_vm_leaf(&space, base + 2 * P).is_some_and(|m| m.shared));
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_a_volume_gone_read_only_takes_no_store_through_an_older_mapping() {
        // #349: a shared writable mapping made while the ext4 volume was
        // writable, the volume then errored (a failed writeback): a store
        // fault on a page never touched, and one promoting a page mapped
        // read-only by a read, are bus errors (the leaf stays as it was),
        // and `mprotect` can't add write access to the mapping (`EACCES`).
        // A read still maps the page.
        use crate::vfs::page_cache::ktest_files::Ext4Volume;
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        let vol = Ext4Volume::new(359)?;
        let data = ktest_files::pattern(3 * P as usize, 17);
        let f = ktest_files::file(&vol.root, "older.bin", &data)?;
        f.sync(false).map_err(|_| "sync")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let base = space
            .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        kassert!(space.handle_page_fault(base + P, 0).is_resolved()); // read-only leaf
        // The volume errors: a dirty page's writeback fails.
        kassert_eq!(f.write_at(0, b"dirty").map_err(|_| "write")?, 5);
        vol.fail_writes(true);
        kassert!(f.sync(false).is_err());
        vol.fail_writes(false);
        kassert!(crate::vfs::page_cache::mapped_read_only(&*f));
        kassert_eq!(space.handle_page_fault(base + 2 * P, 1 << 1), FaultResult::BusError); // untouched
        kassert!(file_vm_leaf(&space, base + 2 * P).is_none());
        kassert_eq!(space.handle_page_fault(base + P, 1 << 1), FaultResult::BusError); // promotion
        kassert!(file_vm_leaf(&space, base + P).is_some_and(|m| m.shared));
        kassert!(matches!(space.mprotect(base, 3 * P, RW), Err(UserVmError::Vm(VmError::Access))));
        kassert!(space.mprotect(base, 3 * P, Prot::READ).is_ok());
        kassert!(space.handle_page_fault(base + 2 * P, 0).is_resolved());
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_shared_stores_persist_through_unmap_reclaim_and_remount() {
        // #266 end to end through real PTEs: a store faults the page in
        // writable, a writeback while it is mapped clears its dirty bit, a
        // second store (no fault: the PTE is writable already) only the CPU
        // sees. After `munmap`, reclaim must write both back before evicting,
        // and a fresh read-only mount reads them from the disk.
        use crate::user::copy_to_user;
        use crate::vfs::page_cache::ktest_files::{Ext4Volume, reclaim_ext4};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        let vol = Ext4Volume::new(160)?;
        let mut expected = ktest_files::pattern(2 * P as usize, 13);
        let f = ktest_files::file(&vol.root, "persist.bin", &expected)?;
        f.sync(false).map_err(|_| "sync")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let base = space
            .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(copy_to_user(base + 10, b"first-store"), Ok(()));
            f.sync(false).map_err(|_| "sync while mapped")?;
            kassert_eq!(copy_to_user(base + 3000, b"second-store"), Ok(()));
            kassert_eq!(copy_to_user(base + P + 1, b"page-two"), Ok(()));
            space.munmap(base, 2 * P).map_err(|_| "munmap")?;
        }
        expected[10..21].copy_from_slice(b"first-store");
        expected[3000..3012].copy_from_slice(b"second-store");
        expected[P as usize + 1..P as usize + 9].copy_from_slice(b"page-two");
        kassert_eq!(reclaim_ext4(&f)?, 0); // written back and evicted
        let ro = vol.remount_ro(161)?.lookup(b"persist.bin").map_err(|_| "ro lookup")?;
        kassert!(ktest_files::read(&ro, 0, expected.len())? == expected);
        kassert!(ktest_files::read(&f, 0, expected.len())? == expected);
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_invalidate_file_from_unmaps_exactly_the_pages_past_the_new_end() {
        // `invalidate_file_from` (a truncate-shrink's step): every page of
        // that file at or past the new end's page boundary goes, in every
        // mapping of it (counted guards dropped, private copies freed);
        // pages below it, and other files' pages, stay mapped.
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(162, |dir| {
            let f = ktest_files::file(dir, "shrink.bin", &ktest_files::pattern(4 * P as usize, 15))?;
            let g = ktest_files::file(dir, "other.bin", &ktest_files::pattern(P as usize, 17))?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let a = space
                .mmap_file(MapPlace::Hint(None), 4 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map a")?;
            let b = space
                .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, P, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "map b")?;
            let c = space
                .mmap_file(MapPlace::Hint(None), P, RW, file_vm_open(&g)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map c")?;
            let pages: Vec<MappedPage> = (0..4).filter_map(|i| mmap_page(&f, i).ok()).collect();
            kassert_eq!(pages.len(), 4);
            let copy;
            {
                // `invalidate_file_from` runs on the space loaded here.
                let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                for i in 0..4 {
                    kassert_eq!(copy_to_user(a + i * P, b"x"), Ok(()));
                }
                let mut buf = [0u8; 1];
                kassert_eq!(copy_from_user(&mut buf, b), Ok(())); // file page 1, read-only
                kassert_eq!(copy_to_user(b + P, b"y"), Ok(())); // file page 2, a private copy
                copy = file_vm_leaf(&space, b + P).ok_or("b page 1 not mapped")?.phys;
                kassert_eq!(copy_to_user(c, b"z"), Ok(()));
                kassert_eq!(space.file_page_counts(), (6, 5));
                let id = file_id_of(&*f);
                release_order::start();
                let invalidated = space.invalidate_file_from(id, P + 1);
                let steps = release_order::stop();
                kassert_eq!(invalidated, 3); // cut at 2P: file pages 2 and 3
                for page in &pages[2..] {
                    kassert!(file_vm_ordered(&steps, page.page().phys_frame().as_u64()));
                }
                kassert!(file_vm_released_after_the_walk(&steps));
                for (va, mapped) in [(a, true), (a + P, true), (a + 2 * P, false), (a + 3 * P, false)] {
                    kassert_eq!(file_vm_leaf(&space, va).is_some(), mapped);
                }
                kassert!(file_vm_leaf(&space, b).is_some()); // file page 1
                kassert!(file_vm_leaf(&space, b + P).is_none()); // file page 2
                kassert!(!frame::is_allocated(copy));
                kassert!(file_vm_leaf(&space, c).is_some_and(|m| m.writable)); // the other file
                kassert_eq!(space.file_page_counts(), (4, 3));
                let counts: Vec<u32> = pages.iter().map(|p| p.page().writable_maps()).collect();
                kassert_eq!(counts, [1, 1, 0, 0]);
                kassert_eq!(space.invalidate_file_from(id, 4 * P), 0); // nothing past the end
                kassert_eq!(space.invalidate_file_from(id, u64::MAX), 0);
                kassert_eq!(space.invalidate_file_from(id, 0), 3); // a's pages 0 and 1, b's page 0
                kassert_eq!(space.file_page_counts(), (1, 1));
                // The VMAs stay: with the file unchanged, a fault maps again.
                kassert!(space.handle_page_fault(a + 3 * P, 0).is_resolved());
            }
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_writable_maps_balance_through_mprotect_unmap_and_teardown() {
        // Each writable `MAP_SHARED` leaf counts once in its page's
        // `writable_maps`, and every way out uncounts it: `mprotect` (to
        // read-only, or `PROT_NONE`, which keeps the pin), a store after it
        // counting again, a partial `munmap`, `MAP_FIXED` replacing it,
        // `brk` shrinking over it, `teardown`, and `Drop` without a teardown.
        // `mapped_files` keeps the file open and registered on its `Mappers`
        // list until its last VMA goes (a `MAP_FIXED` replace by the same file
        // keeps its registration).
        use crate::user::{CopyError, copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(164, |dir| {
            let f = ktest_files::file(dir, "balance.bin", &ktest_files::pattern(2 * P as usize, 19))?;
            let opens = f.open_count();
            let (Ok(p0), Ok(p1)) = (mmap_page(&f, 0), mmap_page(&f, 1)) else {
                return Err("mmap_page");
            };
            let counts = || (p0.page().writable_maps(), p1.page().writable_maps());
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let base = space
                .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map")?;
            {
                let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                kassert_eq!(copy_to_user(base, b"0"), Ok(()));
                kassert_eq!(copy_to_user(base + P, b"1"), Ok(()));
                kassert_eq!(counts(), (1, 1));
                space.mprotect(base, P, Prot::READ).map_err(|_| "mprotect ro")?;
                kassert_eq!(counts(), (0, 1));
                kassert!(file_vm_leaf(&space, base).is_some_and(|m| m.shared && !m.writable));
                kassert_eq!(copy_to_user(base, b"0"), Err(CopyError::Fault));
                space.mprotect(base, P, RW).map_err(|_| "mprotect rw")?;
                kassert_eq!(counts(), (0, 1)); // read-only until a store
                kassert_eq!(copy_to_user(base, b"0"), Ok(()));
                kassert_eq!(counts(), (1, 1));
                space.mprotect(base, 2 * P, Prot::NONE).map_err(|_| "mprotect none")?;
                kassert_eq!(counts(), (0, 0));
                let kept = paging::walk_user(space.root(), VirtAddr::new(base).ok_or("va")?).prot_none_mapping();
                kassert!(kept.is_some_and(|m| m.shared && m.phys == p0.page().phys_frame()));
                kassert_eq!(space.file_page_counts(), (2, 0));
                space.mprotect(base, 2 * P, RW).map_err(|_| "mprotect rw again")?;
                kassert_eq!(copy_to_user(base, b"0"), Ok(()));
                kassert_eq!(copy_to_user(base + P, b"1"), Ok(()));
                kassert_eq!(counts(), (1, 1));
                space.munmap(base + P, P).map_err(|_| "munmap half")?;
                kassert_eq!(counts(), (1, 0));
                kassert_eq!((space.mapped_file_count(), file_vm_mappers(&*f)), (1, 1)); // the other half still maps it
            }
            space.teardown();
            kassert_eq!(counts(), (0, 0));
            kassert_eq!(space.file_page_counts(), (0, 0));
            kassert_eq!((space.mapped_file_count(), f.open_count(), file_vm_mappers(&*f)), (0, opens, 0));
            drop(space);

            // `MAP_FIXED` over a mapping: released as by `munmap`.
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let base = space
                .mmap_file(MapPlace::Hint(None), P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map 2")?;
            kassert!(space.handle_page_fault(base, 1 << 1).is_resolved());
            kassert_eq!(counts(), (1, 0));
            let fixed = u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS | general::MAP_FIXED);
            kassert_eq!(space.mmap_anon(base, P, RW, fixed, MapLock::UNLIMITED), Ok(base));
            kassert_eq!(counts(), (0, 0));
            kassert_eq!((space.mapped_file_count(), f.open_count(), file_vm_mappers(&*f)), (0, opens, 0));
            space
                .mmap_file(MapPlace::Fixed(base), P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map 3")?;
            kassert_eq!(file_vm_mappers(&*f), 1);
            // ... and a file page faulted in there is released by the next.
            kassert!(space.handle_page_fault(base, 1 << 1).is_resolved());
            kassert_eq!((counts(), space.file_page_counts()), ((1, 0), (1, 1)));
            // A file mapped over itself keeps its reference and registration.
            space
                .mmap_file(MapPlace::Fixed(base), P, RW, file_vm_open(&f)?, P, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map 4")?;
            kassert_eq!((counts(), space.file_page_counts()), ((0, 0), (0, 0)));
            kassert_eq!((space.mapped_file_count(), f.open_count(), file_vm_mappers(&*f)), (1, opens + 1, 1));
            {
                let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                let mut head = [0u8; 8];
                kassert_eq!(copy_from_user(&mut head, base), Ok(()));
                kassert!(head[..] == ktest_files::read(&f, P, 8)?[..]); // file page 1 now
            }

            // A full `munmap` and a `brk` shrink over a file mapped inside the
            // heap both release its reference and mappers registration.
            let heap = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let unmapped = heap
                .mmap_file(
                    MapPlace::Hint(None),
                    P,
                    Prot::READ,
                    file_vm_open(&f)?,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "map munmap")?;
            kassert_eq!(file_vm_mappers(&*f), 2);
            heap.munmap(unmapped, P).map_err(|_| "full munmap")?;
            kassert_eq!((heap.mapped_file_count(), file_vm_mappers(&*f)), (0, 1));
            let b0 = heap.brk(0, u64::MAX);
            kassert_eq!(heap.brk(b0 + 2 * P, u64::MAX), b0 + 2 * P);
            heap.mmap_file(MapPlace::Fixed(b0 + P), P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map 5")?;
            kassert_eq!(file_vm_mappers(&*f), 2);
            kassert!(heap.handle_page_fault(b0 + P, 1 << 1).is_resolved());
            kassert_eq!(counts(), (1, 0));
            kassert_eq!(heap.brk(b0, u64::MAX), b0);
            kassert_eq!((counts(), heap.file_page_counts()), ((0, 0), (0, 0)));
            kassert_eq!((heap.mapped_file_count(), f.open_count(), file_vm_mappers(&*f)), (0, opens + 1, 1)); // `space` still maps it
            drop(heap);

            // `Drop` without a teardown (an error path) releases too: the
            // count, the pin, a private copy (freed), the reference, and the
            // mappers registration.
            kassert!(space.handle_page_fault(base, 1 << 1).is_resolved());
            kassert_eq!(counts(), (0, 1));
            kassert!(Arc::strong_count(p1.page()) > 2); // the pin and the guard too
            let private = space
                .mmap_file(MapPlace::Hint(None), P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "map 6")?;
            kassert!(space.handle_page_fault(private, 1 << 1).is_resolved());
            let copy = file_vm_leaf(&space, private).ok_or("private copy not mapped")?.phys;
            kassert!(frame::is_allocated(copy));
            drop(space);
            kassert_eq!(counts(), (0, 0));
            kassert_eq!(Arc::strong_count(p1.page()), 2); // the cache's and `p1`'s
            kassert!(!frame::is_allocated(copy));
            kassert!(frame::is_allocated(p1.page().phys_frame()));
            kassert_eq!((f.open_count(), file_vm_mappers(&*f)), (opens, 0));
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_ring3_bus_error_ends_the_process() {
        // A ring-3 load from a mapped page past the file's end ends the
        // process with `UserExit::BusError` (its `rip` and address); the
        // same load from the page holding the end runs on to `exit(0)`.
        // The exit's teardown gives the file's reference back.
        use crate::kassert_eq;
        use crate::linux::process::ConsoleIo;
        use crate::user::{UserExit, build_elf_with_phdrs, run_elf_process};
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use lumen_elf::loader::{ET_EXEC, PF_R, PF_X, PT_LOAD};
        const P: u64 = PAGE_SIZE;
        const MAP: u64 = 0x1000_0000;
        let vol = TmpfsVolume::new(166, 4 * P as usize);
        let f = ktest_files::file(&vol.root, "sigbus.bin", &ktest_files::pattern(100, 21))?;
        let run = |addr: u64| -> Result<UserExit, &'static str> {
            // mov rax, addr; mov al, [rax]; exit_group(0); ud2
            let mut code = vec![0x48, 0xb8];
            code.extend_from_slice(&addr.to_le_bytes());
            code.extend_from_slice(&[0x8a, 0x00, 0xb8, 0xe7, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, 0x0f, 0x0b]);
            let len = code.len() as u64;
            let elf = build_elf_with_phdrs(
                ET_EXEC,
                0x40_1000,
                &[(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, len, len)],
                0x2000,
                &[(0x1000, &code)],
            );
            let (space, prog) =
                AddressSpace::from_elf(&elf, &[b"/sigbus"], &[], b"/sigbus", [0; 16]).map_err(|_| "from_elf")?;
            let space = Arc::new(space);
            space
                .mmap_file(
                    MapPlace::FixedNoReplace(MAP),
                    2 * P,
                    Prot::READ,
                    file_vm_open_ro(&f)?,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "mmap_file")?;
            run_elf_process("ktest-sigbus", space, prog.entry, prog.rsp, ConsoleIo::Capture, None).map(|(exit, _)| exit)
        };
        kassert_eq!(run(MAP + 8)?, UserExit::Exited(0));
        kassert_eq!(run(MAP + P + 8)?, UserExit::BusError { rip: 0x40_100a, cr2: MAP + P + 8 });
        kassert_eq!(f.open_count(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_shared_stores_reach_the_disk_through_syncs_while_mapped() {
        // The writable-mapping count alone keeps a mapped page dirty: a
        // store, a sync (which clears `dirty`), a second store through the
        // still-writable PTE (no fault, nothing set in the page), a second
        // sync. That sync must write the second store, so a fresh read-only
        // mount reads both while the mapping still stands.
        use crate::user::copy_to_user;
        use crate::vfs::page_cache::ktest_files::Ext4Volume;
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        let vol = Ext4Volume::new(168)?;
        let mut expected = ktest_files::pattern(P as usize, 23);
        let f = ktest_files::file(&vol.root, "synced.bin", &expected)?;
        f.sync(false).map_err(|_| "sync")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let base = space
            .mmap_file(MapPlace::Hint(None), P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        let _active = crate::sched::UserSpaceGuard::enter(space.clone());
        kassert_eq!(copy_to_user(base + 10, b"first"), Ok(()));
        f.sync(false).map_err(|_| "first sync")?;
        kassert_eq!(copy_to_user(base + 100, b"second"), Ok(()));
        f.sync(false).map_err(|_| "second sync")?;
        expected[10..15].copy_from_slice(b"first");
        expected[100..106].copy_from_slice(b"second");
        let ro = vol.remount_ro(169)?.lookup(b"synced.bin").map_err(|_| "ro lookup")?;
        kassert!(ktest_files::read(&ro, 0, expected.len())? == expected);
        space.munmap(base, P).map_err(|_| "munmap")?;
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_mapping_outlives_close_and_unlink() {
        // The mapping's own open reference: with the descriptor closed and
        // the name unlinked, stores and reads through the mapping still
        // reach the file (an inode detached rather than freed), and
        // `munmap` gives the last reference back. On ext4 the disk inode
        // is free again and the detached pages go once the inode does.
        use crate::user::{copy_from_user, copy_to_user};
        use crate::vfs::page_cache::detached_cached_pages;
        use crate::vfs::page_cache::ktest_files::{Ext4Volume, TmpfsVolume};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        fn check(dir: &Arc<dyn VfsInode>) -> Result<(), &'static str> {
            let f = ktest_files::file(dir, "gone.bin", &ktest_files::pattern(P as usize, 25))?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            // The descriptor's reference goes at the end of this statement.
            let base = space
                .mmap_file(MapPlace::Hint(None), P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map")?;
            kassert_eq!(f.open_count(), 1); // the mapping's
            dir.unlink(b"gone.bin").map_err(|_| "unlink")?;
            kassert!(dir.lookup(b"gone.bin").is_err());
            kassert_eq!(f.stat().map_err(|_| "stat")?.nlink, 0);
            kassert!(f.is_detached()); // kept by the mapping's reference, not freed
            {
                let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                kassert_eq!(copy_to_user(base + 5, b"after-unlink"), Ok(()));
                let mut buf = [0u8; 12];
                kassert_eq!(copy_from_user(&mut buf, base + 5), Ok(()));
                kassert_eq!(&buf, b"after-unlink");
                kassert!(ktest_files::read(&f, 5, 12)? == b"after-unlink");
                space.munmap(base, P).map_err(|_| "munmap")?;
            }
            kassert_eq!((space.mapped_file_count(), f.open_count()), (0, 0));
            Ok(())
        }
        let tmpfs = TmpfsVolume::new(170, 8 * P as usize);
        check(&tmpfs.root).inspect_err(|_| crate::ktest::diag(format_args!("on tmpfs")))?;
        let ext4 = Ext4Volume::new(171)?;
        let (inodes, detached) = (ext4.free_inodes(), detached_cached_pages());
        check(&ext4.root).inspect_err(|_| crate::ktest::diag(format_args!("on ext4")))?;
        kassert_eq!(ext4.free_inodes(), inodes);
        kassert_eq!(detached_cached_pages(), detached);
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_private_copy_of_the_last_page_stops_at_eof() {
        // A private copy of the page holding the file's end has zeros past
        // it, even where a shared mapping stored past EOF in that page:
        // copied at once (a store to an unmapped page) or on write (a store
        // after a read).
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(172, |dir| {
            let data = ktest_files::pattern(P as usize + 100, 27);
            let f = ktest_files::file(dir, "tail.bin", &data)?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let map = |sharing| {
                space
                    .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, sharing, MapLock::UNLIMITED)
                    .map_err(|_| "map")
            };
            let (s, now, later) = (map(Sharing::Shared)?, map(Sharing::Private)?, map(Sharing::Private)?);
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(copy_to_user(s + P + 200, b"past-eof"), Ok(()));
            let mut head = [0u8; 1];
            kassert_eq!(copy_from_user(&mut head, later + P), Ok(())); // read-only first
            for va in [now, later] {
                kassert_eq!(copy_to_user(va + P + 10, b"mine"), Ok(()));
                let m = file_vm_leaf(&space, va + P).ok_or("copy not mapped")?;
                kassert!(!m.shared && m.writable);
                let mut page = vec![0u8; P as usize];
                kassert_eq!(copy_from_user(&mut page, va + P), Ok(()));
                kassert!(page[..10] == data[P as usize..P as usize + 10]);
                kassert_eq!(&page[10..14], b"mine");
                kassert!(page[14..100] == data[P as usize + 14..]);
                kassert!(page[100..].iter().all(|&b| b == 0));
            }
            let mut stored = [0u8; 8];
            kassert_eq!(copy_from_user(&mut stored, s + P + 200), Ok(()));
            kassert_eq!(&stored, b"past-eof"); // the shared mapping keeps it
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_store_after_a_truncate_maps_the_files_current_page() {
        // A truncate that doesn't invalidate mappings (`VfsInode::truncate`
        // called directly, or a kernel-side truncate that skips invalidation)
        // lets the cache drop a page a read-only leaf still maps. A store
        // before it regrows is a bus error that drops the leaf; after it
        // regrows, a store maps the file's current page (`MAP_SHARED`) or
        // copies it (`MAP_PRIVATE`), not the dropped one.
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        file_vm_on_both(174, |dir| {
            let f = ktest_files::file(dir, "regrown.bin", &ktest_files::pattern(2 * P as usize, 29))?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
            let map = |sharing| {
                space
                    .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, sharing, MapLock::UNLIMITED)
                    .map_err(|_| "map")
            };
            let (s, q) = (map(Sharing::Shared)?, map(Sharing::Private)?);
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut byte = [0u8; 1];
            kassert_eq!(copy_from_user(&mut byte, s + P), Ok(()));
            kassert_eq!(copy_from_user(&mut byte, q + P), Ok(()));
            kassert_eq!(space.file_page_counts(), (2, 0));
            // Shrunk and not regrown: a store to either leaf is a bus error,
            // and the leaf (with its pin) goes rather than keep the page the
            // file let go mapped.
            f.truncate(P).map_err(|_| "shrink")?;
            for va in [s + P, q + P] {
                kassert_eq!(space.handle_page_fault(va, 1 << 1), FaultResult::BusError);
                kassert!(file_vm_leaf(&space, va).is_none());
            }
            kassert_eq!(space.file_page_counts(), (0, 0));

            // Regrown, read-only leaves again, then shrunk and regrown once more.
            f.truncate(2 * P).map_err(|_| "regrow")?;
            kassert_eq!(copy_from_user(&mut byte, s + P), Ok(()));
            kassert_eq!(copy_from_user(&mut byte, q + P), Ok(()));
            let old = file_vm_leaf(&space, s + P).ok_or("s page 1 not mapped")?.phys;
            kassert_eq!(file_vm_leaf(&space, q + P).map(|m| m.phys), Some(old));
            f.truncate(P).map_err(|_| "shrink again")?;
            f.truncate(2 * P).map_err(|_| "regrow again")?;

            kassert_eq!(copy_to_user(s + P + 8, b"fresh"), Ok(()));
            let current = mmap_page(&f, 1).map_err(|_| "mmap_page 1")?;
            let m = file_vm_leaf(&space, s + P).ok_or("s page 1 gone")?;
            kassert!(m.shared && m.writable);
            kassert_eq!(m.phys, current.page().phys_frame());
            kassert!(m.phys != old);
            kassert!(ktest_files::read(&f, P + 8, 5)? == b"fresh");

            kassert_eq!(copy_to_user(q + P + 16, b"copy"), Ok(()));
            let mut head = [0u8; 32];
            kassert_eq!(copy_from_user(&mut head, q + P), Ok(()));
            let mut want = [0u8; 32]; // the regrown page: zeros and the shared store
            want[8..13].copy_from_slice(b"fresh");
            want[16..20].copy_from_slice(b"copy");
            kassert_eq!(head, want);
            kassert_eq!(space.file_page_counts(), (1, 1));
            Ok(())
        })
    }
);

crate::ktest!(
    fn file_vm_unmap_releases_after_clearing_and_flushing() {
        // ARCHITECTURE section 5's unmap order, recorded per page: the leaf
        // cleared (or made read-only), its TLB entry flushed, and only then
        // its `WritableMap` released, every release after the whole walk;
        // for `mprotect` and for `munmap` (and `invalidate_file_from`, in its
        // own test). A read-only page has no release.
        use crate::mm::user_vm::release_order::{self, Step};
        use crate::user::copy_to_user;
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        let vol = TmpfsVolume::new(176, 8 * P as usize);
        let f = ktest_files::file(&vol.root, "order.bin", &ktest_files::pattern(2 * P as usize, 31))?;
        let (Ok(p0), Ok(p1)) = (mmap_page(&f, 0), mmap_page(&f, 1)) else {
            return Err("mmap_page");
        };
        let (f0, f1) = (p0.page().phys_frame().as_u64(), p1.page().phys_frame().as_u64());
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let base = space
            .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        let _active = crate::sched::UserSpaceGuard::enter(space.clone());
        kassert_eq!(copy_to_user(base, b"0"), Ok(()));
        kassert_eq!(copy_to_user(base + P, b"1"), Ok(()));

        release_order::start();
        let downgraded = space.mprotect(base, P, Prot::READ);
        let steps = release_order::stop();
        kassert!(downgraded.is_ok());
        kassert!(file_vm_ordered(&steps, f0));
        kassert_eq!(steps.len(), 3);

        // Both pages writable again: the walk clears and flushes both
        // before either guard goes.
        space.mprotect(base, P, RW).map_err(|_| "mprotect rw")?;
        kassert_eq!(copy_to_user(base, b"0"), Ok(()));
        release_order::start();
        let unmapped = space.munmap(base, 2 * P);
        let steps = release_order::stop();
        kassert!(unmapped.is_ok());
        kassert!(file_vm_ordered(&steps, f0) && file_vm_ordered(&steps, f1));
        kassert!(file_vm_released_after_the_walk(&steps));
        kassert_eq!((p0.page().writable_maps(), p1.page().writable_maps()), (0, 0));

        // A read-only page is cleared and flushed, with nothing to release.
        let ro = space.mmap_file(
            MapPlace::Hint(None),
            P,
            Prot::READ,
            file_vm_open(&f)?,
            0,
            Sharing::Shared,
            MapLock::UNLIMITED,
        );
        let ro = ro.map_err(|_| "map ro")?;
        kassert!(space.handle_page_fault(ro, 0).is_resolved());
        release_order::start();
        let unmapped = space.munmap(ro, P);
        let steps = release_order::stop();
        kassert!(unmapped.is_ok());
        kassert_eq!(steps, [(f0, Step::Cleared), (f0, Step::Flushed), (file_id_of(&*f), Step::VmasLowered)]);
        Ok(())
    }
);

crate::ktest!(
    fn file_vm_refused_page_is_a_bus_error_warned_once_per_streak() {
        // A hole the tmpfs quota can't give a page (`NoSpc`) is a bus error.
        // A ring-3 fault warns once per streak of the same file and error; a
        // kernel user copy's fault (no user bit) doesn't warn; a successful
        // fault on the file ends the streak, so the next failure warns again.
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;
        const USER_STORE: u64 = (1 << 2) | (1 << 1);
        const KERNEL_STORE: u64 = 1 << 1;
        const USER_LOAD: u64 = 1 << 2;
        let vol = TmpfsVolume::new(178, 2 * P as usize);
        let f = vol.root.create(b"holes.bin", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create")?;
        f.truncate(4 * P).map_err(|_| "truncate")?; // four holes, room for two pages
        let ino = f.ino();
        let warning = alloc::format!("inode {:?}:{ino} can't be mapped (NoSpc): bus error", f.dev_id());
        let count = || file_vm_logged(&warning);
        let before = count();
        let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);
        let base =
            space.mmap_file(MapPlace::Hint(None), 4 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED);
        let base = base.map_err(|_| "map")?;
        kassert!(space.handle_page_fault(base, USER_STORE).is_resolved());
        kassert!(space.handle_page_fault(base + P, USER_STORE).is_resolved());
        // A kernel copy's fault, with no streak yet: debug only.
        kassert_eq!(space.handle_page_fault(base + 2 * P, KERNEL_STORE), FaultResult::BusError);
        kassert_eq!(count(), before);
        kassert_eq!(space.handle_page_fault(base + 2 * P, USER_STORE), FaultResult::BusError);
        kassert_eq!(space.handle_page_fault(base + 3 * P, USER_STORE), FaultResult::BusError);
        kassert_eq!(count(), before + 1); // one streak, one warning
        kassert!(file_vm_leaf(&space, base + 2 * P).is_none());
        // A second mapping of page 0 faults in fine: the streak is over.
        let again = space.mmap_file(
            MapPlace::Hint(None),
            P,
            Prot::READ,
            file_vm_open(&f)?,
            0,
            Sharing::Shared,
            MapLock::UNLIMITED,
        );
        let again = again.map_err(|_| "map again")?;
        kassert!(space.handle_page_fault(again, USER_LOAD).is_resolved());
        kassert_eq!(space.handle_page_fault(base + 3 * P, USER_STORE), FaultResult::BusError);
        kassert_eq!(count(), before + 2);
        Ok(())
    }
);

crate::ktest!(
    fn mprotect_keeps_a_shared_frame_read_only() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const A: u64 = 0x300_0000;
        const S: u64 = A + 4 * PAGE_SIZE;
        let parent = Arc::new(AddressSpace::new().map_err(|_| "parent")?);
        parent.map_eager_with_bytes(A, 2 * PAGE_SIZE, Prot::READ, b"original").map_err(|_| "eager")?;
        parent.mprotect(A + PAGE_SIZE, PAGE_SIZE, Prot::NONE).map_err(|_| "none")?;
        // Shared NONE is populated at fork, but must stay inaccessible.
        parent
            .map_anon_at(MapPlace::FixedNoReplace(S), PAGE_SIZE, Prot::NONE, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "shared")?;
        let old = file_vm_leaf(&parent, A).ok_or("parent leaf")?.phys;
        let old_none = ktest_any_leaf(&parent, A + PAGE_SIZE)?.phys;
        let child = parent.fork_copy().map_err(|_| "fork")?;
        let shared_none = ktest_any_leaf(&parent, S)?.phys;
        for space in [&parent, &child] {
            let walk = paging::walk_user(space.root(), VirtAddr::new(S).unwrap());
            let leaf = walk.prot_none_mapping().ok_or("shared NONE became present")?;
            kassert_eq!(leaf.phys, shared_none);
            kassert!(!leaf.present && !leaf.writable && !leaf.shared);
            kassert_eq!(frame::user_count(leaf.phys), 3);
            kassert_eq!(space.handle_page_fault(S, 0), FaultResult::Invalid);
        }
        kassert_eq!(frame::user_count(old), 2);
        parent.mprotect(A, 2 * PAGE_SIZE, Prot::WRITE).map_err(|_| "write-only")?;
        // WRITE-only stays present when CoW clears WRITABLE, including a
        // previously PROT_NONE leaf. Both branches must split on a store.
        for addr in [A, A + PAGE_SIZE] {
            let mapping = file_vm_leaf(&parent, addr).ok_or("not present after mprotect")?;
            kassert!(!mapping.writable);
            kassert_eq!(frame::user_count(mapping.phys), 2);
        }
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            kassert_eq!(copy_to_user(A, b"modified"), Ok(()));
            kassert_eq!(copy_to_user(A + PAGE_SIZE, b"split"), Ok(()));
            kassert!(file_vm_leaf(&parent, A).ok_or("copy")?.phys != old);
            kassert!(file_vm_leaf(&parent, A + PAGE_SIZE).ok_or("NONE copy")?.phys != old_none);
        }
        {
            let _active = UserSpaceGuard::enter(child.clone());
            let mut bytes = [0; 8];
            kassert_eq!(copy_from_user(&mut bytes, A), Ok(()));
            kassert_eq!(&bytes, b"original");
        }
        // Shared-anonymous count 3 (object plus both leaves) must allow the upgrade in both spaces.
        for space in [&parent, &child] {
            space.mprotect(S, PAGE_SIZE, RW).map_err(|_| "shared upgrade")?;
            let mapping = file_vm_leaf(space, S).ok_or("shared leaf")?;
            kassert!(mapping.writable && !mapping.shared);
            kassert_eq!(frame::user_count(mapping.phys), 3);
        }
        kassert_eq!(file_vm_leaf(&parent, S).unwrap().phys, file_vm_leaf(&child, S).unwrap().phys);
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            kassert_eq!(copy_to_user(S, b"shared"), Ok(()));
        }
        {
            let _active = UserSpaceGuard::enter(child.clone());
            let mut bytes = [0; 6];
            kassert_eq!(copy_from_user(&mut bytes, S), Ok(()));
            kassert_eq!(&bytes, b"shared");
        }
        parent.teardown();
        child.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn mprotect_decides_each_leaf() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        const A: u64 = 0x380_0000;
        const S: u64 = A + 2 * PAGE_SIZE;
        let parent = Arc::new(AddressSpace::new().map_err(|_| "parent")?);
        parent.map_eager_with_bytes(A, 2 * PAGE_SIZE, Prot::READ, b"original").map_err(|_| "eager")?;
        parent
            .map_anon_at(MapPlace::FixedNoReplace(S), PAGE_SIZE, Prot::READ, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "shared")?;
        let child = parent.fork_copy().map_err(|_| "fork")?;
        child.munmap(A, PAGE_SIZE).map_err(|_| "child munmap")?;
        let sole = file_vm_leaf(&parent, A).ok_or("sole")?.phys;
        let both = file_vm_leaf(&parent, A + PAGE_SIZE).ok_or("both")?.phys;
        kassert_eq!((frame::user_count(sole), frame::user_count(both)), (1, 2));
        // One call over a count-1 private leaf, a count-2 private leaf and a
        // shared anonymous leaf: each gets its own answer.
        parent.mprotect(A, 3 * PAGE_SIZE, RW).map_err(|_| "mprotect")?;
        kassert!(file_vm_leaf(&parent, A).ok_or("A")?.writable);
        kassert!(!file_vm_leaf(&parent, A + PAGE_SIZE).ok_or("A+P")?.writable);
        kassert!(file_vm_leaf(&parent, S).ok_or("S")?.writable);
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            kassert_eq!(copy_to_user(A + PAGE_SIZE, b"parent!!"), Ok(()));
        }
        {
            let _active = UserSpaceGuard::enter(child.clone());
            let mut bytes = [0; 8];
            kassert_eq!(copy_from_user(&mut bytes, A + PAGE_SIZE), Ok(()));
            kassert_eq!(bytes, [0; 8]); // the parent's store never reached the shared frame
        }
        parent.teardown();
        child.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn fork_copy_preserves_files_images_and_private_copies() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::vfs::page_cache::ktest_files::TmpfsVolume;
        use crate::{kassert, kassert_eq};
        let vol = TmpfsVolume::new(375, 8 * PAGE_SIZE as usize);
        let f = ktest_files::file(&vol.root, "fork.bin", &ktest_files::pattern(3 * PAGE_SIZE as usize, 37))?;
        let elf = build_relro_test_elf();
        let plan = LoadedElf::parse(&elf).map_err(|_| "ELF plan")?;
        let image_file = ImageFile::of(&*f, Arc::from(b"/fork-image".as_slice()));
        let image = ElfImage {
            plan: &plan,
            source: &ImageSource::Bytes(alloc::borrow::Cow::Borrowed(&elf)),
            file: Some(&image_file),
        };
        let (space, _) =
            AddressSpace::from_images(image, None, &[b"fork"], &[], b"fork", [0; 16]).map_err(|_| "load")?;
        let parent = Arc::new(space);
        let heap = parent.brk(0, u64::MAX);
        kassert_eq!(parent.brk(heap + 101, u64::MAX), heap + 101);
        let base = parent
            .mmap_file(
                MapPlace::Hint(None),
                3 * PAGE_SIZE,
                RW,
                file_vm_open(&f)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "file map")?;
        let shared = parent
            .mmap_file(MapPlace::Hint(None), PAGE_SIZE, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "shared file")?;
        // Nonzero file offset: the first page survives, the second is at EOF.
        let offset = parent
            .mmap_file(
                MapPlace::Hint(None),
                2 * PAGE_SIZE,
                RW,
                file_vm_open(&f)?,
                PAGE_SIZE,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "offset file map")?;
        let cached = parent
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                Prot::READ,
                file_vm_open(&f)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "cache file map")?;
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            kassert_eq!(copy_to_user(base, b"private"), Ok(()));
            kassert_eq!(copy_to_user(base + 2 * PAGE_SIZE, b"pastEOF"), Ok(()));
            kassert_eq!(copy_to_user(base + PAGE_SIZE, b"beforeEOF"), Ok(()));
            kassert_eq!(copy_to_user(offset, b"offset"), Ok(()));
            kassert_eq!(copy_to_user(offset + PAGE_SIZE, b"offsetEOF"), Ok(()));
            let mut byte = [0];
            kassert_eq!(copy_from_user(&mut byte, cached), Ok(())); // cache leaf
            kassert_eq!(copy_to_user(shared, b"file"), Ok(())); // writable cache leaf
        }
        let private = file_vm_leaf(&parent, base).ok_or("private leaf")?.phys;
        let past_eof = file_vm_leaf(&parent, base + 2 * PAGE_SIZE).ok_or("past EOF leaf")?.phys;
        let before_eof = file_vm_leaf(&parent, base + PAGE_SIZE).ok_or("before EOF leaf")?.phys;
        let offset_live = file_vm_leaf(&parent, offset).ok_or("offset leaf")?.phys;
        let offset_eof = file_vm_leaf(&parent, offset + PAGE_SIZE).ok_or("offset EOF leaf")?.phys;
        // A shrink whose invalidation has not run yet: fork must skip the
        // stale leaf: it is a private copy, not a cache leaf.
        f.truncate(2 * PAGE_SIZE).map_err(|_| "truncate")?;
        let before_maps = parent.format_maps();
        let child = parent.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(child.format_maps(), before_maps); // VMA, image names, paths, break
        kassert_eq!(child.brk(0, u64::MAX), heap + 101);
        kassert_eq!(child.mapped_file_count(), 1);
        kassert_eq!(f.open_count(), 2);
        kassert_eq!(child.file_page_counts(), (0, 0)); // cache leaves never inherited
        kassert!(file_vm_leaf(&child, cached).is_none());
        kassert_eq!(file_vm_leaf(&child, base + PAGE_SIZE).ok_or("child before EOF")?.phys, before_eof);
        kassert_eq!(frame::user_count(before_eof), 2);
        kassert_eq!(file_vm_leaf(&child, offset).ok_or("child offset")?.phys, offset_live);
        kassert_eq!(frame::user_count(offset_live), 2);
        kassert!(file_vm_leaf(&child, offset + PAGE_SIZE).is_none());
        kassert_eq!(frame::user_count(offset_eof), 1);
        kassert!(file_vm_leaf(&child, shared).is_none());
        kassert!(file_vm_leaf(&child, base + 2 * PAGE_SIZE).is_none());
        kassert_eq!(frame::user_count(past_eof), 1);
        kassert_eq!(frame::user_count(private), 2);
        let code = file_vm_leaf(&child, 0x40_1000).ok_or("child text")?;
        kassert!(code.executable && !code.writable);
        kassert_eq!(frame::user_count(code.phys), 2);
        child.mprotect(base, PAGE_SIZE, RW).map_err(|_| "mprotect private file copy")?;
        kassert!(!file_vm_leaf(&child, base).ok_or("child private leaf")?.writable);
        {
            let _active = UserSpaceGuard::enter(child.clone());
            let mut bytes = [0; 7];
            kassert_eq!(copy_from_user(&mut bytes, base), Ok(()));
            kassert_eq!(&bytes, b"private");
            kassert_eq!(copy_to_user(base, b"child!!"), Ok(()));
            kassert!(file_vm_leaf(&child, base).ok_or("child split")?.phys != private);
            kassert_eq!(child.handle_page_fault(base + 2 * PAGE_SIZE, 0), FaultResult::BusError);
            kassert_eq!(copy_from_user(&mut bytes[..4], shared), Ok(()));
            kassert_eq!(&bytes[..4], b"file");
            kassert_eq!(file_vm_leaf(&child, shared).unwrap().phys, file_vm_leaf(&parent, shared).unwrap().phys);
            kassert_eq!(frame::user_count(file_vm_leaf(&child, shared).unwrap().phys), 0);
        }
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            let mut bytes = [0; 7];
            kassert_eq!(copy_from_user(&mut bytes, base), Ok(()));
            kassert_eq!(&bytes, b"private");
        }
        parent.teardown();
        kassert_eq!(f.open_count(), 1);
        kassert!(!frame::is_allocated(private) && !frame::is_allocated(past_eof));
        kassert_eq!(frame::user_count(code.phys), 1);
        child.teardown();
        kassert_eq!(f.open_count(), 0);
        kassert!(!frame::is_allocated(code.phys));
        Ok(())
    }
);

/// Signals `stop` and joins a spawned ktest helper thread on drop, so early
/// errors never leave a background thread behind.
#[cfg(feature = "ktest")]
struct StopOnDrop {
    stop: Arc<core::sync::atomic::AtomicBool>,
    handle: Option<crate::sched::JoinHandle>,
}

#[cfg(feature = "ktest")]
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            h.join();
        }
    }
}

crate::ktest!(
    fn truncate_unmaps_every_address_space() {
        // B7: two spaces mapping one file, the second loaded on another CPU,
        // and a third forked from the first. A shrinking truncate invalidates
        // every mapped space (shooting down the remote CPU's TLB) so none
        // reads past the new end; unregistration on munmap/MAP_FIXED/brk/
        // teardown/Drop is checked in
        // `file_vm_writable_maps_balance_through_mprotect_unmap_and_teardown`.
        use crate::arch::MAX_CPUS;
        use crate::sched::{self, UserSpaceGuard};
        use crate::smp;
        use crate::user::{copy_from_user, copy_to_user, read_u32_nofault};
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicBool;
        const P: u64 = PAGE_SIZE;

        let here = arch::cpu_index();
        let other_cpu = (0..MAX_CPUS)
            .find(|&cpu| cpu != here && smp::online_lapic_id(cpu).is_some())
            .ok_or("truncate_unmaps_every_address_space requires at least 2 online CPUs")?;

        struct ProbeState {
            primed: AtomicBool,
            after: AtomicBool,
            stop: Arc<AtomicBool>,
            bad_before: AtomicBool,
            stale_after: AtomicU64,
            faults_after: AtomicU64,
            p0_ok_after: AtomicBool,
            p1_tail_zero: AtomicBool,
        }

        const P0_VAL: u32 = 0x1122_3344;
        const P1_VAL: u32 = 0x5566_7788;
        const P2_VAL: u32 = 0x99aa_bbcc;

        file_vm_on_both(378, |dir| {
            let mut data = ktest_files::pattern(3 * P as usize, 41);
            data[0..4].copy_from_slice(&P0_VAL.to_ne_bytes());
            data[P as usize..P as usize + 4].copy_from_slice(&P1_VAL.to_ne_bytes());
            data[2 * P as usize..2 * P as usize + 4].copy_from_slice(&P2_VAL.to_ne_bytes());
            let f = ktest_files::file(dir, "multi.bin", &data)?;
            let page2_cache = mmap_page(&f, 2).map_err(|_| "mmap_page 2")?;

            // Space 1: shared + private mappings of `f`, faulted in on all 3 pages.
            let space1 = Arc::new(AddressSpace::new().map_err(|_| "space1")?);
            let s1_shared = space1
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "s1 shared")?;
            let s1_priv = space1
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "s1 priv")?;
            {
                let _active = UserSpaceGuard::enter(space1.clone());
                let mut tmp = [0u8; 4];
                for p in 0..3 {
                    kassert_eq!(copy_from_user(&mut tmp, s1_shared + p * P), Ok(()));
                }
                kassert_eq!(copy_to_user(s1_shared + 2 * P + 16, b"wr"), Ok(()));
                kassert_eq!(copy_to_user(s1_priv, b"keep-p0"), Ok(()));
                kassert_eq!(copy_to_user(s1_priv + 2 * P, b"priv-p2"), Ok(()));
            }
            let priv_p2_phys = file_vm_leaf(&space1, s1_priv + 2 * P).ok_or("s1 priv p2")?.phys;

            // Space 2: shared mapping of `f`, loaded and probed on `other_cpu`.
            let space2 = Arc::new(AddressSpace::new().map_err(|_| "space2")?);
            let s2_shared = space2
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "s2 shared")?;
            for p in 0..3 {
                kassert!(space2.handle_page_fault(s2_shared + p * P, 0).is_resolved());
            }

            // Space 3: forked from space 1 (inherits the private CoW copy of
            // page 2 and registers itself on `f`'s mappers list during fork).
            let space3 = space1.fork_copy().map_err(|_| "fork space3")?;
            kassert_eq!(frame::user_count(priv_p2_phys), 2);
            kassert!(space3.handle_page_fault(s1_shared + 2 * P, 1 << 1).is_resolved());
            kassert_eq!(file_vm_mappers(&*f), 3);

            // Launch the probe thread on `other_cpu` holding `space2` in CR3.
            let stop = Arc::new(AtomicBool::new(false));
            let probe = Arc::new(ProbeState {
                primed: AtomicBool::new(false),
                after: AtomicBool::new(false),
                stop: stop.clone(),
                bad_before: AtomicBool::new(false),
                stale_after: AtomicU64::new(0),
                faults_after: AtomicU64::new(0),
                p0_ok_after: AtomicBool::new(false),
                p1_tail_zero: AtomicBool::new(false),
            });

            let guard = StopOnDrop {
                stop,
                handle: Some({
                    let probe = probe.clone();
                    sched::spawn_user_pinned_on(other_cpu, "b7-trunc-probe", space2.clone(), move || {
                        let ok0 = read_u32_nofault(s2_shared) == Ok(P0_VAL);
                        let ok1 = read_u32_nofault(s2_shared + P) == Ok(P1_VAL);
                        let ok2 = read_u32_nofault(s2_shared + 2 * P) == Ok(P2_VAL);
                        if !(ok0 && ok1 && ok2) {
                            probe.bad_before.store(true, Ordering::Release);
                        }
                        probe.primed.store(true, Ordering::Release);
                        while !probe.stop.load(Ordering::Acquire) {
                            let retired = probe.after.load(Ordering::Acquire);
                            match read_u32_nofault(s2_shared + 2 * P) {
                                Ok(_) if retired => {
                                    probe.stale_after.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(_) if retired => {
                                    probe.faults_after.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => {}
                            }
                            core::hint::spin_loop();
                        }
                        probe.p0_ok_after.store(read_u32_nofault(s2_shared) == Ok(P0_VAL), Ordering::Release);
                        probe.p1_tail_zero.store(read_u32_nofault(s2_shared + P + 200) == Ok(0), Ordering::Release);
                    })
                    .map_err(|_| "spawn remote probe")?
                }),
            };

            let remote_bit = 1u64 << other_cpu;
            kassert!(sched::yield_until(|| probe.primed.load(Ordering::Acquire)));
            kassert!(sched::yield_until(|| (space2.active_mask() & remote_bit) == remote_bit));

            // Shrink `f` to `P + 100` (pages 0 and 1 survive; page 2 is past EOF)
            // and invalidate every space mapping `f`.
            f.truncate(P + 100).map_err(|_| "truncate")?;
            let unmapped = invalidate_file_mappings(&*f, P + 100);
            // space1: shared p2 + priv p2 (2); space2: shared p2 (1); space3: shared p2 + priv p2 (2).
            kassert_eq!(unmapped, 5);

            // Confirm `other_cpu` immediately faults on page 2 with zero stale
            // reads (proving B5's cross-CPU shootdown ran before we returned).
            probe.after.store(true, Ordering::Release);
            kassert!(sched::yield_until(|| {
                probe.faults_after.load(Ordering::Relaxed) >= 32 || probe.stale_after.load(Ordering::Relaxed) > 0
            }));
            drop(guard);
            kassert!(!probe.bad_before.load(Ordering::Acquire));
            kassert_eq!(probe.stale_after.load(Ordering::Relaxed), 0);
            kassert!(probe.faults_after.load(Ordering::Relaxed) >= 32);
            kassert!(probe.p0_ok_after.load(Ordering::Acquire));
            kassert!(probe.p1_tail_zero.load(Ordering::Acquire));

            // Every space's page-2 leaves (shared and private CoW) are gone
            // and refault into `BusError`.
            for (space, va) in [
                (&space1, s1_shared + 2 * P),
                (&space1, s1_priv + 2 * P),
                (&space2, s2_shared + 2 * P),
                (&space3, s1_shared + 2 * P),
                (&space3, s1_priv + 2 * P),
            ] {
                kassert!(file_vm_leaf(space, va).is_none());
                kassert_eq!(space.handle_page_fault(va, 0), FaultResult::BusError);
            }

            // Spaces 1 and 3 released the shared CoW copy of page 2 and the
            // writable page-cache guards of page 2 (space 2 only read).
            kassert!(!frame::is_allocated(priv_p2_phys));
            kassert_eq!(page2_cache.page().writable_maps(), 0);

            space1.teardown();
            space2.teardown();
            space3.teardown();
            kassert_eq!(file_vm_mappers(&*f), 0);
            kassert_eq!(f.open_count(), 0);
            Ok(())
        })
    }
);

crate::ktest!(
    fn fork_racing_a_truncate_copies_nothing_past_eof() {
        // B7: a parent with private (copied) and page-cache leaves of a file
        // past the new end. Both orderings around the `Mappers` lock leave the
        // child with nothing past EOF:
        // 1. Truncate's mapper snapshot runs through `before_register` while
        //    `fork_copy` holds both Lock 1s BEFORE registering the child (the
        //    truncate thread asserts `mappers == 1`, so its snapshot misses
        //    the child); `fork_copy` registers the child (`before_sizes`
        //    asserts `mappers == 2`), then reads the new size and copies
        //    nothing at or past EOF.
        // 2. Truncate's mapper snapshot runs through `after_precount` AFTER
        //    `fork_copy` registered the child (`mappers == 2`) and read the
        //    old size; the snapshot includes the child and invalidates each
        //    space in turn, each once `fork_copy` releases its Lock 1.
        use crate::sched::{self, UserSpaceGuard};
        use crate::user::{CopyError, copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::{AtomicBool, AtomicU8};
        const P: u64 = PAGE_SIZE;

        const TRUNC_PENDING: u8 = 0;
        const TRUNC_OK: u8 = 1;
        const TRUNC_BAD_MAPPERS: u8 = 2;
        const TRUNC_ERR: u8 = 3;

        file_vm_on_both(380, |dir| {
            let f = ktest_files::file(dir, "race.bin", &ktest_files::pattern(3 * P as usize, 43))?;
            let parent = Arc::new(AddressSpace::new().map_err(|_| "parent")?);
            let priv_va = parent
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "map priv")?;
            let shared_va = parent
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map shared")?;
            let priv_ro_va = parent
                .mmap_file(MapPlace::Hint(None), 3 * P, RW, file_vm_open(&f)?, 0, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "map priv ro")?;
            let past_vas = [priv_va + 2 * P, shared_va + 2 * P, priv_ro_va + 2 * P];

            // Populate private (copied) and page-cache (both writable and
            // read-only) leaves past the future EOF (page 2), plus page 0 below.
            let populate = |parent: &Arc<AddressSpace>| -> Result<PhysFrame, &'static str> {
                let _active = UserSpaceGuard::enter(parent.clone());
                let mut byte = [0u8; 1];
                kassert_eq!(copy_to_user(priv_va, b"below-eof"), Ok(()));
                kassert_eq!(copy_to_user(priv_va + 2 * P, b"past-priv"), Ok(()));
                kassert_eq!(copy_to_user(shared_va + 2 * P, b"past-shrd"), Ok(()));
                kassert_eq!(copy_from_user(&mut byte, priv_ro_va + 2 * P), Ok(()));
                let priv_leaf = file_vm_leaf(parent, priv_va + 2 * P).ok_or("priv p2 missing")?;
                kassert!(!priv_leaf.shared);
                kassert!(file_vm_leaf(parent, shared_va + 2 * P).ok_or("shared p2 missing")?.shared);
                kassert!(file_vm_leaf(parent, priv_ro_va + 2 * P).ok_or("priv ro p2 missing")?.shared);
                Ok(priv_leaf.phys)
            };

            let check_past_eof = |child: &Arc<AddressSpace>, priv_p2_phys: PhysFrame| -> Result<(), &'static str> {
                for space in [child, &parent] {
                    for va in past_vas {
                        kassert!(file_vm_leaf(space, va).is_none());
                        kassert_eq!(space.handle_page_fault(va, 0), FaultResult::BusError);
                    }
                    let _active = UserSpaceGuard::enter(space.clone());
                    let mut buf = [0u8; 9];
                    for va in past_vas {
                        kassert_eq!(copy_from_user(&mut buf, va), Err(CopyError::Fault));
                    }
                    kassert_eq!(copy_from_user(&mut buf, priv_va), Ok(()));
                    kassert_eq!(&buf, b"below-eof");
                }
                kassert!(!frame::is_allocated(priv_p2_phys));
                Ok(())
            };

            type ForkFn<'a> = &'a mut dyn FnMut(&dyn Fn()) -> Result<Arc<AddressSpace>, &'static str>;

            // Spawn a truncate thread synchronized with `run_fork`'s seam: the
            // thread checks `file_vm_mappers(&*f) == expected_mappers`, shrinks
            // `f` to `P`, snapshots mappers, wakes the seam, and invalidates
            // each space in turn once `fork_copy` releases its Lock 1.
            let race =
                |name: &'static str, expected_mappers: usize, run_fork: ForkFn<'_>| -> Result<(), &'static str> {
                    let priv_p2_phys = populate(&parent)?;
                    let at_seam = Arc::new(AtomicBool::new(false));
                    let snapshot_done = Arc::new(AtomicBool::new(false));
                    let stop = Arc::new(AtomicBool::new(false));
                    let status = Arc::new(AtomicU8::new(TRUNC_PENDING));

                    let trunc = StopOnDrop {
                        stop: stop.clone(),
                        handle: Some({
                            let f = f.clone();
                            let at_seam = at_seam.clone();
                            let snapshot_done = snapshot_done.clone();
                            let stop = stop.clone();
                            let status = status.clone();
                            sched::spawn(name, move || {
                                while !at_seam.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                                    sched::yield_now();
                                }
                                if stop.load(Ordering::Acquire) {
                                    return;
                                }
                                if file_vm_mappers(&*f) != expected_mappers {
                                    status.store(TRUNC_BAD_MAPPERS, Ordering::Release);
                                    snapshot_done.store(true, Ordering::Release);
                                    return;
                                }
                                if f.truncate(P).is_err() {
                                    status.store(TRUNC_ERR, Ordering::Release);
                                    snapshot_done.store(true, Ordering::Release);
                                    return;
                                }
                                invalidate_file_mappings_with(&*f, P, || {
                                    snapshot_done.store(true, Ordering::Release);
                                });
                                status.store(TRUNC_OK, Ordering::Release);
                            })
                            .map_err(|_| "spawn trunc")?
                        }),
                    };

                    let trigger = || {
                        at_seam.store(true, Ordering::Release);
                        while !snapshot_done.load(Ordering::Acquire) {
                            sched::yield_now();
                        }
                    };
                    let child = run_fork(&trigger)?;
                    drop(trunc);
                    kassert_eq!(status.load(Ordering::Acquire), TRUNC_OK);
                    check_past_eof(&child, priv_p2_phys)?;
                    child.teardown();
                    Ok(())
                };

            // Phase 1: snapshot BEFORE registration (`mappers == 1`), then
            // register (`mappers == 2` before `file_sizes`), then read new EOF.
            let mut mappers_before_sizes = 0;
            race("b7-race-trunc1", 1, &mut |trigger| {
                parent
                    .fork_copy_inner(ForkSeams {
                        before_register: trigger,
                        before_sizes: || mappers_before_sizes = file_vm_mappers(&*f),
                        after_precount: || {},
                    })
                    .map_err(|_| "fork_copy phase 1")
            })?;
            kassert_eq!(mappers_before_sizes, 2);

            // Phase 2: snapshot AFTER registration (`mappers == 2`) and after
            // `file_sizes` saw the old size; invalidates each space in turn,
            // each once `fork_copy` releases its Lock 1.
            f.truncate(3 * P).map_err(|_| "regrow")?;
            kassert_eq!(f.write_at(2 * P, b"regrown-page2").map_err(|_| "rewrite")?, 13);
            race("b7-race-trunc2", 2, &mut |trigger| {
                parent.fork_copy_after_precount(trigger).map_err(|_| "fork_copy phase 2")
            })?;

            parent.teardown();
            kassert_eq!(file_vm_mappers(&*f), 0);
            kassert_eq!(f.open_count(), 0);
            Ok(())
        })
    }
);

crate::ktest!(
    fn mappers_multiset_keeps_registration_across_late_drop() {
        // B7: `Mappers` is a multiset so a `Mapped` dropped after Lock 1 is
        // released (from an earlier `munmap`) never erases a fresh registration
        // from a concurrent `mmap_file` of the same file.
        use crate::{kassert, kassert_eq};
        const P: u64 = PAGE_SIZE;

        file_vm_on_both(382, |dir| {
            let f = ktest_files::file(dir, "multiset.bin", &ktest_files::pattern(2 * P as usize, 47))?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "AddressSpace::new")?);

            // Stands in for an earlier `munmap`'s removed `Mapped` entry that
            // has not yet run `Drop` when a concurrent `mmap_file` registers.
            let MappedFile { kept, guard, .. } = file_vm_open(&f)?;
            let late = Mapped::register(kept, guard, &space);
            let va = space
                .mmap_file(MapPlace::Hint(None), 2 * P, RW, file_vm_open(&f)?, 0, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "mmap_file")?;
            kassert_eq!(file_vm_mappers(&*f), 2);

            drop(late);
            kassert_eq!(file_vm_mappers(&*f), 1);

            kassert!(space.handle_page_fault(va + P, 1 << 1).is_resolved());
            kassert!(file_vm_leaf(&space, va + P).is_some());
            f.truncate(P).map_err(|_| "truncate")?;
            kassert_eq!(invalidate_file_mappings(&*f, P), 1);
            kassert!(file_vm_leaf(&space, va + P).is_none());
            kassert_eq!(space.handle_page_fault(va + P, 0), FaultResult::BusError);

            space.teardown();
            kassert_eq!(file_vm_mappers(&*f), 0);
            Ok(())
        })
    }
);

/// Ktest-only barrier immediately after [`AddressSpace::split_private_leaf`]'s
/// `user_count == 1` check, forcing two concurrent address spaces on two CPUs
/// into the copy path so the second release reaches `Remaining::Free`.
#[cfg(feature = "ktest")]
mod cow_split_seam {
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use lumen_mm::PhysFrame;

    static TARGET_PHYS: AtomicU64 = AtomicU64::new(0);
    static ARRIVED: AtomicU32 = AtomicU32::new(0);
    static RELEASED: AtomicBool = AtomicBool::new(false);

    #[must_use]
    pub(super) struct Arm {
        _private: (),
    }

    impl Arm {
        pub(super) fn new(target: PhysFrame) -> Self {
            let phys = target.start().as_u64();
            assert!(phys != 0, "cow_split_seam requires a nonzero physical frame");
            assert!(
                TARGET_PHYS.compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Acquire).is_ok(),
                "overlapping cow_split_seam::Arm"
            );
            ARRIVED.store(0, Ordering::Relaxed);
            RELEASED.store(false, Ordering::Relaxed);
            TARGET_PHYS.store(phys, Ordering::Release);
            Self { _private: () }
        }

        pub(super) fn arrived(&self) -> u32 {
            ARRIVED.load(Ordering::Acquire)
        }

        pub(super) fn release(&self) {
            RELEASED.store(true, Ordering::Release);
        }
    }

    impl Drop for Arm {
        fn drop(&mut self) {
            RELEASED.store(true, Ordering::Release);
            TARGET_PHYS.store(0, Ordering::Release);
        }
    }

    pub(super) fn hit(old: PhysFrame) {
        let target = TARGET_PHYS.load(Ordering::Acquire);
        if target == 0 || target != old.start().as_u64() {
            return;
        }
        ARRIVED.fetch_add(1, Ordering::AcqRel);
        while ARRIVED.load(Ordering::Acquire) < 2 && !RELEASED.load(Ordering::Acquire) {
            crate::sched::yield_now();
        }
    }
}

crate::ktest!(
    fn concurrent_cow_split_frees_old_frame_once() {
        // C11 (routed from B4 review PR #400, round 2, item 11):
        // 1. Two address spaces (parent and forked child), each entered on its
        //    own CPU, store to the same count-2 private page at once. The seam
        //    after the count check forces both into the copy path so the second
        //    release lowers the count to 0 (`Remaining::Free`). Both leaves end
        //    distinct and writable at count 1, the old frame is freed exactly
        //    once, and each space reads its own bytes.
        // 2. Count-1 reuse executes `invlpg` immediately: a nofault `cmpxchg_u32`
        //    right after `handle_page_fault` succeeds without taking a second
        //    stale-TLB page fault.
        use crate::arch::MAX_CPUS;
        use crate::sched::{self, UserSpaceGuard};
        use crate::smp;
        use crate::user::{Fault, cmpxchg_u32, copy_from_user, copy_to_user, read_u32_nofault};
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize};
        const VA: u64 = 0x3c0_0000;
        const VA2: u64 = VA + PAGE_SIZE;
        const VA3: u64 = VA + 2 * PAGE_SIZE;
        const INIT_WORD: u32 = 0x1122_3344;
        const NEXT_WORD: u32 = 0x5566_7788;

        let here = arch::cpu_index();
        let others: Vec<usize> = (0..MAX_CPUS).filter(|&c| c != here && smp::online_lapic_id(c).is_some()).collect();
        kassert!(others.len() >= 2);
        let (cpu_a, cpu_b) = (others[0], others[1]);

        drop(alloc::vec![0u8; 64 * 1024]);
        let mut pattern = [0u8; PAGE_SIZE as usize];
        for (i, byte) in pattern.iter_mut().enumerate() {
            *byte = (i.wrapping_mul(53) ^ (i >> 7)) as u8;
        }
        pattern[..8].copy_from_slice(b"original");

        let mut three_pages = alloc::vec![0u8; 3 * PAGE_SIZE as usize];
        three_pages[..PAGE_SIZE as usize].copy_from_slice(&pattern);
        three_pages[PAGE_SIZE as usize..PAGE_SIZE as usize + 4].copy_from_slice(&INIT_WORD.to_ne_bytes());
        three_pages[2 * PAGE_SIZE as usize..2 * PAGE_SIZE as usize + 4].copy_from_slice(&INIT_WORD.to_ne_bytes());

        let parent = Arc::new(AddressSpace::new().map_err(|_| "parent")?);
        parent.map_eager_with_bytes(VA, 3 * PAGE_SIZE, RW, &three_pages).map_err(|_| "eager")?;
        let old = file_vm_leaf(&parent, VA).ok_or("old leaf")?.phys;
        let old2 = file_vm_leaf(&parent, VA2).ok_or("old2 leaf")?.phys;
        let old3 = file_vm_leaf(&parent, VA3).ok_or("old3 leaf")?.phys;
        kassert_eq!((frame::user_count(old), frame::user_count(old2), frame::user_count(old3)), (1, 1, 1));

        let child = parent.fork_copy().map_err(|_| "fork_copy")?;
        kassert_eq!((frame::user_count(old), frame::user_count(old2), frame::user_count(old3)), (2, 2, 2));

        let seam = cow_split_seam::Arm::new(old);
        let ready = AtomicU32::new(0);
        let go = AtomicBool::new(false);
        let done = AtomicU32::new(0);
        let finish = AtomicBool::new(false);
        let parent_ok = AtomicBool::new(false);
        let child_ok = AtomicBool::new(false);
        let split_before = AtomicUsize::new(0);
        let split_after = AtomicUsize::new(0);

        let (ready_ref, go_ref, done_ref, finish_ref) = (&ready, &go, &done, &finish);
        let scope_res = sched::scope(|s| -> Result<(), &'static str> {
            let jobs = [
                (cpu_a, "cow-split-a", parent.clone(), b"parent!!", &parent_ok),
                (cpu_b, "cow-split-b", child.clone(), b"child!!!", &child_ok),
            ];
            for (cpu, name, space, payload, out) in jobs {
                if s.spawn_on(cpu, name, move || {
                    let _active = UserSpaceGuard::enter(space);
                    // Prime each CPU's TLB with the shared read-only mapping.
                    let _ = read_u32_nofault(VA);
                    ready_ref.fetch_add(1, Ordering::AcqRel);
                    while !go_ref.load(Ordering::Acquire) && !finish_ref.load(Ordering::Acquire) {
                        sched::yield_now();
                    }
                    if !finish_ref.load(Ordering::Acquire) {
                        out.store(copy_to_user(VA, payload).is_ok(), Ordering::Release);
                    }
                    done_ref.fetch_add(1, Ordering::AcqRel);
                    while !finish_ref.load(Ordering::Acquire) {
                        sched::yield_now();
                    }
                })
                .is_err()
                {
                    seam.release();
                    finish_ref.store(true, Ordering::Release);
                    return Err("spawn cow-split worker");
                }
            }

            while ready_ref.load(Ordering::Acquire) < 2 {
                sched::yield_now();
            }
            split_before.store(frame::free_frames(), Ordering::Release);
            go_ref.store(true, Ordering::Release);
            while done_ref.load(Ordering::Acquire) < 2 {
                sched::yield_now();
            }
            split_after.store(frame::free_frames(), Ordering::Release);
            finish_ref.store(true, Ordering::Release);
            Ok(())
        });

        let arrived = seam.arrived();
        drop(seam);
        scope_res.map_err(|_| "sched::scope")??;

        kassert_eq!(arrived, 2);
        kassert!(parent_ok.load(Ordering::Acquire));
        kassert!(child_ok.load(Ordering::Acquire));

        let p_leaf = file_vm_leaf(&parent, VA).ok_or("parent leaf after split")?;
        let c_leaf = file_vm_leaf(&child, VA).ok_or("child leaf after split")?;
        kassert!(p_leaf.writable && c_leaf.writable);
        kassert!(p_leaf.phys != old && c_leaf.phys != old && p_leaf.phys != c_leaf.phys);
        kassert_eq!((frame::user_count(p_leaf.phys), frame::user_count(c_leaf.phys)), (1, 1));
        kassert_eq!(frame::user_count(old), 0);
        kassert!(!frame::is_allocated(old));
        // Two copy frames allocated and the old shared frame freed exactly once.
        kassert_eq!(split_after.load(Ordering::Acquire), split_before.load(Ordering::Acquire) - 1);

        {
            let _active = UserSpaceGuard::enter(parent.clone());
            let mut page = [0u8; PAGE_SIZE as usize];
            kassert_eq!(copy_from_user(&mut page, VA), Ok(()));
            kassert_eq!(&page[..8], b"parent!!");
            kassert!(page[8..] == pattern[8..]);
        }
        {
            let _active = UserSpaceGuard::enter(child.clone());
            let mut page = [0u8; PAGE_SIZE as usize];
            kassert_eq!(copy_from_user(&mut page, VA), Ok(()));
            kassert_eq!(&page[..8], b"child!!!");
            kassert!(page[8..] == pattern[8..]);
        }

        // Part 2: count-1 reuse must execute `invlpg` on the active space before
        // returning (verified directly via `invalidate_watch` so TCG's split
        // read/write softmmu TLB cannot mask a missing `invlpg`).
        child.munmap(VA2, 2 * PAGE_SIZE).map_err(|_| "child munmap VA2..VA3")?;
        kassert_eq!((frame::user_count(old2), frame::user_count(old3)), (1, 1));
        kassert!(!file_vm_leaf(&parent, VA2).ok_or("parent VA2")?.writable);
        kassert!(!file_vm_leaf(&parent, VA3).ok_or("parent VA3")?.writable);
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            // Prime TLB with the read-only translation and confirm a nofault store faults.
            kassert_eq!(read_u32_nofault(VA2), Ok(INIT_WORD));
            kassert_eq!(cmpxchg_u32(VA2, INIT_WORD, NEXT_WORD), Err(Fault));
            let watch = arch::paging::invalidate_watch::Watch::new(parent.root(), VA2);
            // Resolve write fault directly (present | write | user); count-1 path reuses & invlpgs.
            kassert!(parent.handle_page_fault(VA2, FAULT_PRESENT | FAULT_USER | FAULT_WRITE).is_resolved());
            // Deterministic proof that count-1 reuse flushed `VA2` on the active CR3.
            kassert_eq!(watch.hits(), 1);
            drop(watch);
            kassert_eq!(cmpxchg_u32(VA2, INIT_WORD, NEXT_WORD), Ok(INIT_WORD));
            kassert_eq!(read_u32_nofault(VA2), Ok(NEXT_WORD));
        }
        // Negative control: when `parent` is not loaded in CR3, count-1 reuse does not invlpg.
        // Watch the root actually loaded in CR3 so an unconditional `invlpg` is counted.
        {
            let active_root = arch::paging::active_root();
            kassert!(active_root != parent.root());
            let watch = arch::paging::invalidate_watch::Watch::new(active_root, VA3);
            kassert!(parent.handle_page_fault(VA3, FAULT_PRESENT | FAULT_USER | FAULT_WRITE).is_resolved());
            kassert_eq!(watch.hits(), 0);
        }
        let reused = file_vm_leaf(&parent, VA2).ok_or("parent VA2 after reuse")?;
        kassert_eq!(reused.phys, old2);
        kassert!(reused.writable);
        let reused3 = file_vm_leaf(&parent, VA3).ok_or("parent VA3 after reuse")?;
        kassert_eq!(reused3.phys, old3);
        kassert!(reused3.writable);

        child.teardown();
        parent.teardown();
        Ok(())
    }
);

impl AddressSpace {
    /// MS_INVALIDATE rejects any overlapping VM_LOCKED mapping, even anonymous.
    pub fn has_locked_vma(&self, start: u64, end: u64) -> bool {
        self.inner.lock().vmas.overlapping(start, end).any(|v| v.flags.contains(VmaFlags::LOCKED))
    }

    /// Change lock accounting over rounded pages, rejecting holes and excess
    /// charges before changing flags. Locking does not populate pages.
    pub fn mlock(&self, start: u64, len: u64, locked: bool, limit: u64) -> Result<(), u32> {
        self.mlock_onfault(start, len, locked, false, limit)
    }

    /// ONFAULT skips the population error for inaccessible VMAs.
    pub fn mlock_onfault(&self, start: u64, len: u64, locked: bool, onfault: bool, limit: u64) -> Result<(), u32> {
        if locked && limit == 0 {
            return Err(errno::EPERM);
        }
        let end = lumen_vm::align_up_page(start.checked_add(len).ok_or(errno::EINVAL)?).ok_or(errno::EINVAL)?;
        let start = lumen_vm::align_down_page(start);
        if start == end {
            return Ok(());
        }
        let mut inner = self.inner.lock();
        if !inner.vmas.covers(start, end) {
            return Err(errno::ENOMEM);
        }
        // Linux do_mlock checks the request less existing locks before
        // mlock_fixup skips special VMAs, including device pages.
        let extra: u64 = inner
            .vmas
            .overlapping(start, end)
            .filter(|v| !v.flags.contains(VmaFlags::LOCKED))
            .map(|v| v.end.min(end) - v.start.max(start))
            .sum();
        if locked && inner.vmas.locked_bytes().saturating_add(extra) > limit {
            return Err(errno::ENOMEM);
        }
        let mut cursor = start;
        while let Some(vma) = next_vma(&inner.vmas, cursor, end) {
            cursor = vma.end;
            if !matches!(vma.backing, Backing::Special { .. } | Backing::Device { .. }) {
                let a = start.max(vma.start);
                let b = end.min(vma.end);
                inner.vmas.set_flag(a, b - a, VmaFlags::LOCKED, locked).map_err(|_| errno::ENOMEM)?;
            }
        }
        sync_writable_vmas(&mut inner);
        if locked
            && !onfault
            && inner
                .vmas
                .overlapping(start, end)
                .any(|v| v.prot.is_none() && !matches!(v.backing, Backing::Special { .. } | Backing::Device { .. }))
        {
            return Err(errno::ENOMEM);
        }
        Ok(())
    }

    /// Apply MCL_CURRENT and MCL_FUTURE; flags are validated by the syscall.
    pub fn mlockall(&self, current: bool, future: bool, limit: u64) -> Result<(), u32> {
        if limit == 0 {
            return Err(errno::EPERM);
        }
        let mut inner = self.inner.lock();
        if current && inner.vmas.iter().map(Vma::len).sum::<u64>() > limit {
            return Err(errno::ENOMEM);
        }
        if current {
            set_all_locked(&mut inner, true);
        }
        inner.lock_future = future;
        Ok(())
    }

    /// Clear current locks and MCL_FUTURE.
    pub fn munlockall(&self) {
        let mut inner = self.inner.lock();
        set_all_locked(&mut inner, false);
        inner.lock_future = false;
    }

    /// Locked virtual bytes and owned lower-half page-table bytes. The root
    /// and shared kernel tables are excluded, as Linux's VmPTE excludes PGD.
    pub fn vm_status(&self) -> VmStatus {
        let inner = self.inner.lock();
        VmStatus { locked_bytes: inner.vmas.locked_bytes(), page_table_bytes: self.charges.tables() * PAGE_SIZE }
    }

    /// Punch shared writable storage, releasing Lock 1 before visiting
    /// another mapper. Private anonymous and locked mappings are invalid.
    fn madvise_remove(&self, start: u64, end: u64) -> Result<(), u32> {
        self.madvise_remove_inner(start, end, || {}, || {})
    }

    fn madvise_remove_inner(
        &self,
        start: u64,
        end: u64,
        mut before_punch: impl FnMut(),
        mut after_punch: impl FnMut(),
    ) -> Result<(), u32> {
        enum Hole {
            Anonymous(Arc<SharedAnon>, u64, u64),
            File(Arc<dyn VfsInode>, u64, u64),
        }
        let mut cursor = start;
        let mut hole_found = false;
        while cursor < end {
            let (hole, next) = {
                let inner = self.inner.lock();
                let Some(vma) = inner.vmas.overlapping(cursor, end).next() else {
                    hole_found = true;
                    break;
                };
                if vma.start > cursor {
                    hole_found = true;
                    cursor = vma.start;
                }
                let next = end.min(vma.end);
                if vma.flags.contains(VmaFlags::LOCKED) {
                    return Err(errno::EINVAL);
                }
                match vma.backing {
                    Backing::Anonymous | Backing::Special { .. } | Backing::Device { .. } => {
                        return Err(errno::EINVAL);
                    }
                    _ if !vma.backing.is_shared() || !vma.prot.write() => return Err(errno::EACCES),
                    Backing::SharedAnon { object_id, offset } => {
                        let offset = offset + cursor - vma.start;
                        (Hole::Anonymous(inner.shmem[&object_id].clone(), offset, offset + next - cursor), next)
                    }
                    Backing::File(fm) => {
                        let inode = inner.mapped_files.get(&fm.file_id).expect("mapped file").inode().clone();
                        if crate::vfs::tmpfs::as_tmpfs(&*inode).is_none() {
                            return Err(errno::EOPNOTSUPP);
                        }
                        let offset = fm.offset + cursor - vma.start;
                        (Hole::File(inode, offset, offset + next - cursor), next)
                    }
                }
            };
            match hole {
                Hole::Anonymous(object, a, b) => object.remove(a, b),
                Hole::File(inode, a, b) => {
                    let id = file_id_of(&*inode);
                    for space in page_cache::page_cache_mappers(&*inode).expect("mappers").snapshot() {
                        space.invalidate_file_range(id, a, b);
                    }
                    before_punch();
                    crate::vfs::tmpfs::as_tmpfs(&*inode)
                        .expect("checked tmpfs")
                        .punch_pages(a, b)
                        .map_err(|e| e.to_errno())?;
                    after_punch();
                    for space in page_cache::page_cache_mappers(&*inode).expect("mappers").snapshot() {
                        space.invalidate_file_range(id, a, b);
                    }
                }
            }
            cursor = next;
        }
        if hole_found { Err(errno::ENOMEM) } else { Ok(()) }
    }

    fn invalidate_file_range(&self, id: u64, start: u64, end: u64) {
        let mut inner = self.inner.lock();
        let ranges: Vec<_> = inner
            .vmas
            .iter()
            .filter_map(|v| {
                let Backing::File(f) = v.backing else {
                    return None;
                };
                let a = start.max(f.offset);
                let b = end.min(f.offset.saturating_add(v.len()));
                (f.file_id == id && a < b).then(|| (v.start + a - f.offset, v.start + b - f.offset, f.shared))
            })
            .collect();
        for (a, b, shared) in ranges {
            if shared {
                self.unmap_range_locked(&mut inner, a, b);
            } else {
                // Hole punching retires cache aliases, preserving private CoW
                // copies (Linux's unmap_mapping_range with even_cows = 0).
                let mut cursor = a;
                while let Some((va, leaf)) = next_user_leaf(self.root, &mut cursor, b) {
                    if leaf.shared {
                        self.unmap_page_locked(&mut inner, va);
                    }
                }
            }
        }
    }

    /// Advice processes mapped portions across holes and then reports ENOMEM.
    /// A VMA-specific error stops the walk immediately, taking precedence
    /// over earlier holes; POPULATE stops at its first hole or fault.
    pub fn madvise(&self, start: u64, end: u64, advice: i32) -> Result<(), u32> {
        if !matches!(
            advice as u32,
            general::MADV_NORMAL
                | general::MADV_RANDOM
                | general::MADV_SEQUENTIAL
                | general::MADV_WILLNEED
                | general::MADV_DONTNEED
                | general::MADV_FREE
                | general::MADV_REMOVE
                | general::MADV_DONTFORK
                | general::MADV_DOFORK
                | general::MADV_MERGEABLE
                | general::MADV_UNMERGEABLE
                | general::MADV_HUGEPAGE
                | general::MADV_NOHUGEPAGE
                | general::MADV_DONTDUMP
                | general::MADV_DODUMP
                | general::MADV_COLD
                | general::MADV_PAGEOUT
                | general::MADV_POPULATE_READ
                | general::MADV_POPULATE_WRITE
                | general::MADV_DONTNEED_LOCKED
        ) {
            log_unsupported_madvise(advice);
            return Err(errno::EINVAL);
        }
        if start == end {
            return Ok(());
        }
        let advice = advice as u32;
        match advice {
            general::MADV_FREE => return self.check_madvise_free(start, end),
            general::MADV_REMOVE => return self.madvise_remove(start, end),
            general::MADV_POPULATE_READ | general::MADV_POPULATE_WRITE => {
                for addr in (start..end).step_by(PAGE_SIZE as usize) {
                    {
                        let inner = self.inner.lock();
                        let vma = inner.vmas.find(addr).ok_or(errno::ENOMEM)?;
                        // Linux v6.12's __get_user_pages with FOLL_MADV_POPULATE
                        // uses vma_lookup (mm/gup.c:1441-1446): below the stack
                        // VMA there is no mapping, so -ENOMEM and no growth.
                        if inner.stack_bounds().uncommitted(vma, addr) {
                            return Err(errno::ENOMEM);
                        }
                        // FOLL_MADV_POPULATE reports unsuitable VMAs
                        // (VM_IO | VM_PFNMAP or missing access) as EINVAL.
                        if vma.backing.is_device()
                            || (advice == general::MADV_POPULATE_READ && !vma.prot.read())
                            || (advice == general::MADV_POPULATE_WRITE && !vma.prot.write())
                        {
                            return Err(errno::EINVAL);
                        }
                    }
                    // Deny is a backstop behind the -ENOMEM pre-check above.
                    match self.handle_page_fault_retrying(
                        addr,
                        if advice == general::MADV_POPULATE_WRITE { FAULT_WRITE } else { 0 },
                        StackGrowth::Deny,
                    ) {
                        Ok(RetriedFault::Resolved(_)) => {}
                        Err(Killed) => return Err(errno::EINTR),
                        Ok(RetriedFault::OutOfMemory | RetriedFault::BudgetExceeded) => return Err(errno::ENOMEM),
                        Ok(RetriedFault::Invalid | RetriedFault::BusError) => {
                            return Err(errno::EFAULT);
                        }
                    }
                }
                return Ok(());
            }
            _ => (),
        }
        let mut inner = self.inner.lock();
        let hole = !inner.vmas.covers(start, end);
        let mut cursor = start;
        while let Some(vma) = next_vma(&inner.vmas, cursor, end) {
            cursor = vma.end;
            let a = start.max(vma.start);
            let b = end.min(vma.end);
            if matches!(advice, general::MADV_DONTNEED | general::MADV_COLD | general::MADV_PAGEOUT)
                && vma.flags.contains(VmaFlags::LOCKED)
            {
                return Err(errno::EINVAL);
            }
            if vma.backing.is_device()
                && matches!(
                    advice,
                    general::MADV_DOFORK | general::MADV_DODUMP | general::MADV_COLD | general::MADV_PAGEOUT
                )
            {
                return Err(errno::EINVAL);
            }
            if advice == general::MADV_DOFORK && matches!(vma.backing, Backing::Special { kind: SpecialKind::Vvar, .. })
            {
                return Err(errno::EINVAL);
            }
            match advice {
                general::MADV_DONTFORK | general::MADV_DOFORK => {
                    inner
                        .vmas
                        .set_flag(a, b - a, VmaFlags::DONTFORK, advice == general::MADV_DONTFORK)
                        .expect("mapped portion");
                    if vma.backing.is_device() {
                        if a > vma.start {
                            acquire_split_device_ref(&mut inner, a);
                        }
                        if b < vma.end {
                            acquire_split_device_ref(&mut inner, b);
                        }
                    }
                }
                general::MADV_DONTNEED | general::MADV_DONTNEED_LOCKED => {
                    if !vma.backing.allows_discard() {
                        return Err(errno::EINVAL);
                    }
                    // ELF file bytes were copied into anonymous pages; images
                    // only names them, so a refault would silently zero them.
                    // Keep those pages, including dirty data and partial BSS
                    // tails. Ranges can overlap and need not be sorted.
                    let mut addr = a;
                    while addr < b {
                        if let Some(image) = inner.images.iter().find(|r| r.start <= addr && addr < r.end) {
                            addr = image.end.min(b);
                        } else {
                            let next = inner.images.iter().filter(|r| r.start > addr).map(|r| r.start).min();
                            let end = next.unwrap_or(b).min(b);
                            self.unmap_range_locked(&mut inner, addr, end);
                            addr = end;
                        }
                    }
                }
                _ => (), // Validated advisory values have no reclaim policy yet.
            }
        }
        sync_writable_vmas(&mut inner);
        if hole { Err(errno::ENOMEM) } else { Ok(()) }
    }
}

/// Reserved leaf and image buffers consumed by one mremap move.
struct MoveBuffers {
    leaves: Vec<(VirtAddr, lumen_mm::paging::Mapping)>,
    images: Vec<ImageRange<Arc<ImageFile>>>,
}

impl AddressSpace {
    /// Fallibly reserve moving `[old, copy_end)` before any destructive step;
    /// the ktest failure seam is consumed per call. `extra_image_slots` counts
    /// the caller's trim splits in `inner.images` only: ImageRange::trim's own
    /// `tails` pushes remain infallible.
    fn reserve_move_buffers(
        &self,
        inner: &mut AddressSpaceInner,
        old: u64,
        copy_end: u64,
        extra_image_slots: usize,
    ) -> Result<MoveBuffers, u32> {
        let mut cursor = old;
        let mut count = 0;
        while next_user_leaf(self.root, &mut cursor, copy_end).is_some() {
            count += 1;
        }
        #[cfg(feature = "ktest")]
        if core::mem::take(&mut inner.fail_remap_reserve) {
            count = usize::MAX;
        }
        let mut leaves = Vec::new();
        leaves.try_reserve_exact(count).map_err(|_| errno::ENOMEM)?;
        let copy_images = inner.images.iter().filter(|r| r.start.max(old) < r.end.min(copy_end)).count();
        let mut images = Vec::new();
        images.try_reserve_exact(copy_images).map_err(|_| errno::ENOMEM)?;
        inner.images.try_reserve(copy_images + extra_image_slots).map_err(|_| errno::ENOMEM)?;
        Ok(MoveBuffers { leaves, images })
    }

    /// Unmap without a removed-VMA list, retire leaves, trim image names and
    /// release unused files/shmem: the same effect as munmap's unmap_vmas_locked
    /// path. Declare `gone` before taking Lock 1 so files close after unlocking.
    /// Err comes only from range validation, before any change.
    fn unmap_discard_locked(
        &self,
        inner: &mut AddressSpaceInner,
        start: u64,
        end: u64,
        gone: &mut GoneFiles,
    ) -> Result<(), VmError> {
        let had_device = !inner.device_refs.is_empty();
        inner.vmas.unmap_discard(start, end - start)?;
        if had_device {
            acquire_split_device_ref(inner, end);
        }
        self.unmap_range_locked(inner, start, end);
        if had_device {
            release_unmapped_device_refs(inner, start..end, gone);
        }
        ImageRange::trim(&mut inner.images, start, end);
        release_unmapped_files(inner, gone);
        Ok(())
    }

    /// Discard a shrinking remap's source tail, preserving its EINVAL checks.
    fn unmap_source_tail(
        &self,
        inner: &mut AddressSpaceInner,
        old: u64,
        old_len: u64,
        new_len: u64,
        gone: &mut GoneFiles,
    ) -> Result<(), u32> {
        let tail = old.checked_add(new_len).ok_or(errno::EINVAL)?;
        let end = old.checked_add(old_len).ok_or(errno::EINVAL)?;
        self.unmap_discard_locked(inner, tail, end, gone).map_err(|_| errno::EINVAL)
    }

    /// Resize one mapping, moving populated frames without copying their data.
    /// Old translations are retired before any old reference is released.
    /// A failed FIXED call may already have unmapped the destination and,
    /// when shrinking, the source tail, as in Linux v6.12.
    #[allow(clippy::too_many_arguments)]
    pub fn mremap(
        &self,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        target: u64,
        limit: u64,
        limits: VmLimits,
    ) -> Result<u64, u32> {
        if flags & u64::from(general::MREMAP_DONTUNMAP) != 0 {
            static WARNED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
            warn_once(&WARNED, format_args!("unsupported mremap MREMAP_DONTUNMAP"));
        }
        let mut old_len = lumen_vm::align_up_page(old_len).ok_or(errno::EINVAL)?;
        let new_len = lumen_vm::align_up_page(new_len).ok_or(errno::EINVAL)?;
        let fixed = flags & u64::from(general::MREMAP_FIXED) != 0;
        let maymove = flags & u64::from(general::MREMAP_MAYMOVE) != 0;
        if flags & !u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED) != 0
            || (fixed && !maymove)
            || !old.is_multiple_of(PAGE_SIZE)
            || new_len == 0
        {
            return Err(errno::EINVAL);
        }
        let mut gone = GoneFiles::new();
        let mut inner = self.inner.lock();
        // Linux v6.12 looks up the source first (`mm/mremap.c:1043`).
        // Uncommitted stack reservation pages below `stack_committed` are not
        // mapped in Linux and fail with `-EFAULT`. Moving them would turn a
        // zero charge into a full one and dodge RLIMIT_AS on moves that don't
        // grow (the growth check runs only when `new_len > old_len`).
        let mut source = *inner.vmas.find(old).ok_or(errno::EFAULT)?;
        if matches!(source.backing, Backing::Special { .. } | Backing::Device { .. }) {
            return Err(errno::EINVAL);
        }
        if inner.stack_bounds().uncommitted(&source, old) {
            return Err(errno::EFAULT);
        }
        if fixed {
            let dest_end = target.checked_add(new_len).ok_or(errno::EINVAL)?;
            if !target.is_multiple_of(PAGE_SIZE)
                || target < USER_MIN
                || dest_end > USER_MAX
                || (target < old.saturating_add(old_len) && old < dest_end)
            {
                return Err(errno::EINVAL);
            }
        }
        // Non-FIXED shrink/equality precedes single-VMA extent validation
        // (`mm/mremap.c:1088-1103`).
        if !fixed && old_len >= new_len {
            if old_len > new_len {
                self.unmap_source_tail(&mut inner, old, old_len, new_len, &mut gone)?;
            }
            return Ok(old);
        }

        // A fit probe refunded on return: the grown range is not resident yet.
        let _growth = self.reserve(new_len.saturating_sub(old_len) / PAGE_SIZE).map_err(|_| errno::ENOMEM)?;

        // Pre-reserve move buffers for FIXED before destructive unmaps (like
        // Linux's pre-unmap map-count check at `mm/mremap.c:909`), so
        // a failed reservation preserves both source and destination.
        let copy_len = old_len.min(new_len);
        let copy_end = old.saturating_add(copy_len).min(USER_MAX);
        let mut reserved = if fixed {
            // +2: one destination split, and one from the shrinking tail
            // unmap or the final source trim.
            Some(self.reserve_move_buffers(&mut inner, old, copy_end, 2)?)
        } else {
            None
        };
        if fixed {
            // Linux v6.12 `mremap_to` (`mm/mremap.c:912-928`):
            // 1. Unmap destination `[target, target + new_len)`.
            // 2. If shrinking (`old_len > new_len`), unmap source tail
            //    `[old + new_len, old + old_len)` and clamp `old_len = new_len`.
            // Both run ahead of `vma_to_resize` checks.
            let dest_end = target + new_len;
            self.unmap_discard_locked(&mut inner, target, dest_end, &mut gone).expect("validated destination");

            if old_len > new_len {
                self.unmap_source_tail(&mut inner, old, old_len, new_len, &mut gone)?;
                old_len = new_len;
            }

            // Re-lookup source for `vma_to_resize` (also catches `old_len == 0`
            // when the destination unmap removed the VMA at `old`).
            source = *inner.vmas.find(old).ok_or(errno::EFAULT)?;
        }

        // `vma_to_resize` checks (`mm/mremap.c:839-869`).
        if old_len == 0 && !source.backing.is_shared() {
            return Err(errno::EINVAL);
        }
        let old_end = old.checked_add(old_len).filter(|e| *e <= USER_MAX).ok_or(errno::EFAULT)?;
        if old_end > source.end {
            return Err(errno::EFAULT);
        }
        debug_assert_eq!(copy_end, old_end);

        let stack = inner.stack_bounds();
        // Check offset overflow, mlock limit, and RLIMIT_AS/RLIMIT_DATA for growth
        // (`mm/mremap.c:856-869`). For FIXED, destination is already unmapped so
        // `locked_bytes` and `total_bytes` already reflect the post-unmap state.
        if new_len > old_len {
            if let Some(offset) = source.backing.advance(old - source.start).and_then(|b| b.offset()) {
                offset.checked_add(new_len).ok_or(errno::EINVAL)?;
            }
            if source.flags.contains(VmaFlags::LOCKED)
                && inner.vmas.locked_bytes().saturating_add(new_len - old_len) > limit
            {
                return Err(errno::EAGAIN);
            }
            inner.vmas.check_mremap_growth(limits, stack, &source, new_len - old_len).map_err(|_| errno::ENOMEM)?;
        }

        let dest = if fixed {
            target
        } else if old_len != 0
            && old_end == source.end
            && old.checked_add(new_len).is_some_and(|end| end <= USER_MAX && !inner.vmas.overlaps(old_end, end))
        {
            old
        } else {
            if !maymove {
                return Err(errno::ENOMEM);
            }
            inner.vmas.find_free_top_down(new_len, MMAP_TOP).ok_or(errno::ENOMEM)?
        };
        inner.vmas.validate_remap(old, old_len, dest, new_len, stack).map_err(|_| errno::EINVAL)?;
        if dest == old && old_len != 0 {
            inner.vmas.remap_in_place(old, old_len, dest, new_len, stack).expect("validated remap");
            sync_writable_vmas(&mut inner);
            return Ok(old);
        }

        // For non-FIXED moves, reserve move buffers now (nothing was unmapped yet).
        debug_assert!(old_len <= new_len && old_len == copy_len);
        let MoveBuffers { mut leaves, mut images } = match reserved.take() {
            Some(buffers) => buffers,
            // +1: the final source trim may split one image range.
            None => self.reserve_move_buffers(&mut inner, old, old_end, 1)?,
        };
        // Zero-size duplication copies metadata only: refault by backing offset.
        let mut cursor = old;
        while let Some((va, leaf)) = next_user_leaf(self.root, &mut cursor, old_end) {
            leaves.push((va, leaf));
        }
        images.extend(inner.images.iter().filter_map(|r| {
            let a = r.start.max(old);
            let b = r.end.min(old_end);
            (a < b).then(|| ImageRange {
                start: dest + a - old,
                end: dest + b - old,
                offset: r.offset + a - r.start,
                file: r.file.clone(),
            })
        }));
        let mut reservation = self.charges.moving(leaves.len() as u64);
        // Destination is already clear (unmapped above for FIXED, free for non-FIXED).
        for (va, leaf) in &leaves {
            let new_va = VirtAddr::new(dest + va.as_u64() - old).expect("validated destination");
            let attrs = if leaf.present { Attrs::for_user(true, false, leaf.executable) } else { Attrs::USER_NONE };
            let result = if remap_leaf_failure(self.root) {
                Err(MapError::OutOfMemory)
            } else if leaf.shared {
                let pin = Arc::clone(inner.pinned_pages.get(&va.as_u64()).expect("cache leaf pin"));
                // SAFETY: Lock 1 is held, destination is clear, and the cloned
                // cache pin keeps the read-only alias alive.
                let result = unsafe { self.map_leaf(new_va, leaf.phys, attrs.with_shared(true), &mut reservation) };
                if result.is_ok() {
                    inner.pinned_pages.insert(new_va.as_u64(), pin);
                }
                result
            } else {
                // SAFETY: source leaf retains its counted reference under Lock 1.
                let reference = unsafe { frame::UserFrame::share_leaf(leaf.phys) };
                match reference {
                    Some(reference) => {
                        // SAFETY: destination is missing and takes the new reference;
                        // the temporary alias is read-only until the old leaf retires.
                        unsafe { map_user_frame(self, new_va, reference, attrs, &mut reservation) }
                    }
                    None => Err(MapError::OutOfMemory),
                }
            };
            if result.is_err() {
                self.unmap_range_accounted(&mut inner, dest, dest + new_len, /* refund */ false);
                release_unmapped_files(&mut inner, &mut gone);
                return Err(errno::ENOMEM);
            }
        }
        if old_len != 0 {
            // SAFETY: Lock 1 excludes mutation; the destination aliases hold
            // all moved references until the old range has been shot down.
            unsafe {
                self.unmap_leaves_accounted(old, old_end, /* refund */ false, |leaf| {
                    note_shared_leaf(&inner.writable_maps, &leaf);
                });
            }
            tlb::shoot_down(self, Shoot::Pages(old..old_end));
            for (va, leaf) in &leaves {
                let new_va = dest + va.as_u64() - old;
                if leaf.shared {
                    inner.pinned_pages.remove(&va.as_u64());
                    if let Some(guard) = inner.writable_maps.remove(&va.as_u64()) {
                        inner.writable_maps.insert(new_va, guard);
                    }
                } else {
                    // SAFETY: the source leaf was cleared exactly once and retired.
                    drop(unsafe { frame::UserFrame::from_leaf(leaf.phys) });
                }
            }
        }
        for (va, leaf) in &leaves {
            let new_va = VirtAddr::new(dest + va.as_u64() - old).expect("validated destination");
            let attrs =
                if leaf.present { Attrs::for_user(true, leaf.writable, leaf.executable) } else { Attrs::USER_NONE };
            // SAFETY: Lock 1 held and the source translation has retired.
            // Private writable frames again have count one.
            unsafe { paging::protect_user_page(self.root, new_va, attrs.with_shared(leaf.shared)) }.expect("new leaf");
        }
        if old_len != 0 {
            ImageRange::trim(&mut inner.images, old, old_end);
        }
        inner.images.extend(images);
        inner.vmas.remap_in_place(old, old_len, dest, new_len, stack).expect("validated remap");
        release_unmapped_files(&mut inner, &mut gone);
        Ok(dest)
    }
}

crate::ktest!(
    fn madvise_preserves_elf_image_bytes_and_execution() {
        use crate::linux::process::ConsoleIo;
        use crate::sched::UserSpaceGuard;
        use crate::user::{UserExit, copy_from_user, copy_to_user, run_elf_process};
        use crate::{kassert, kassert_eq};
        const TEXT: u64 = 0x40_1000;
        const DATA: u64 = 0x40_2000;
        const BSS: u64 = 0x40_3000;
        let mut elf = build_relro_test_elf();
        // mov edi, 42; mov eax, 231 (exit_group); syscall; ud2
        let code = [0xbf, 42, 0, 0, 0, 0xb8, 231, 0, 0, 0, 0x0f, 0x05, 0x0f, 0x0b];
        elf[0x1000..0x1000 + code.len()].copy_from_slice(&code);
        let vol = ktest_files::TmpfsVolume::new(610, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "advice-image", &elf)?;
        let image_file = ImageFile::of(&*file, Arc::from(b"/advice-image".as_slice()));
        let plan = LoadedElf::parse(&elf).map_err(|_| "plan")?;
        let source = ImageSource::Bytes(alloc::borrow::Cow::Borrowed(&elf));
        let image = ElfImage { plan: &plan, source: &source, file: Some(&image_file) };
        let (space, prog) =
            AddressSpace::from_images(image, None, &[b"advice"], &[], b"advice", [0; 16]).map_err(|_| "load")?;
        let space = Arc::new(space);
        {
            let _active = UserSpaceGuard::enter(space.clone());
            let mut original = [0; 2 * PAGE_SIZE as usize];
            copy_from_user(&mut original, TEXT).map_err(|_| "original bytes")?;
            copy_to_user(BSS, b"discard").map_err(|_| "populate BSS")?;
            kassert_eq!(space.madvise(TEXT, BSS + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
            kassert!(file_vm_leaf(&space, BSS).is_none());
            let mut after = [0; 2 * PAGE_SIZE as usize];
            copy_from_user(&mut after, TEXT).map_err(|_| "image bytes")?;
            kassert_eq!(after, original);
            let mut zero = [1; 7];
            copy_from_user(&mut zero, BSS).map_err(|_| "refault BSS")?;
            kassert_eq!(zero, [0; 7]);
            // The documented no-op preserves dirty .data and its partial BSS
            // tail too, including with LOCKED advice and after VMA splitting.
            copy_to_user(DATA + 0x800, b"dirty!!!").map_err(|_| "dirty data")?;
            copy_to_user(DATA + 0x900, b"tail").map_err(|_| "dirty tail")?;
            copy_from_user(&mut original, TEXT).map_err(|_| "dirty snapshot")?;
            for advice in [general::MADV_FREE, general::MADV_DONTNEED, general::MADV_DONTNEED_LOCKED] {
                kassert_eq!(space.madvise(TEXT, BSS, advice as i32), Ok(()));
                copy_from_user(&mut after, TEXT).map_err(|_| "preserved bytes")?;
                kassert_eq!(after, original);
            }
            space.mlock(DATA, PAGE_SIZE, true, u64::MAX).map_err(|_| "lock")?;
            kassert_eq!(space.madvise(TEXT, BSS, general::MADV_DONTNEED_LOCKED as i32), Ok(()));
            copy_from_user(&mut after, TEXT).map_err(|_| "locked bytes")?;
            kassert_eq!(after, original);
            space.munlockall();
            kassert_eq!(space.madvise(TEXT, BSS, general::MADV_REMOVE as i32), Err(errno::EINVAL));
            kassert_eq!(
                space.mremap(TEXT, 0, PAGE_SIZE, u64::from(general::MREMAP_MAYMOVE), 0, u64::MAX, VmLimits::UNLIMITED),
                Err(errno::EINVAL)
            );
        }
        {
            let _active = UserSpaceGuard::enter(space.clone());
            // Pure BSS is unnamed; DATA (including its partial BSS tail) has
            // real exec-created image metadata that the destination unmap must trim.
            kassert!(space.inner.lock().images.iter().any(|r| r.start <= DATA && DATA < r.end));
            let anon = space
                .map_anon_at(MapPlace::Hint(None), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "anonymous remap source")?;
            copy_to_user(anon, b"moved").map_err(|_| "source bytes")?;
            kassert_eq!(
                space.mremap(
                    anon,
                    PAGE_SIZE,
                    PAGE_SIZE,
                    u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                    DATA,
                    u64::MAX,
                    VmLimits::UNLIMITED
                ),
                Ok(DATA)
            );
            kassert!(!space.inner.lock().images.iter().any(|r| r.start < DATA + PAGE_SIZE && DATA < r.end));
            let mut bytes = [0; 5];
            copy_from_user(&mut bytes, DATA).map_err(|_| "moved bytes")?;
            kassert_eq!(&bytes, b"moved");
            kassert_eq!(space.madvise(DATA, DATA + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
            kassert!(file_vm_leaf(&space, DATA).is_none());
            copy_from_user(&mut bytes, DATA).map_err(|_| "anonymous refault")?;
            kassert_eq!(bytes, [0; 5]);
        }
        let (exit, _) = run_elf_process("ktest-advice", space, prog.entry, prog.rsp, ConsoleIo::Capture, None)?;
        kassert_eq!(exit, UserExit::Exited(42));
        Ok(())
    }
);

crate::ktest!(
    fn m10_remap_moves_frames_and_fork_omits_flagged_pages() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x1000_0000;
        let b = 0x2000_0000;
        space.map_eager_with_bytes(a, 2 * PAGE_SIZE, RW, b"remap").map_err(|_| "map")?;
        let frame = ktest_any_leaf(&space, a)?.phys;
        kassert_eq!(
            space.mremap(
                a,
                2 * PAGE_SIZE,
                3 * PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                b,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Ok(b)
        );
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert_eq!(ktest_any_leaf(&space, b)?.phys, frame);
        kassert_eq!(frame::user_count(frame), 1);
        kassert_eq!(space.mlock(b + 1, PAGE_SIZE, true, PAGE_SIZE), Err(errno::ENOMEM));
        kassert_eq!(space.mlock(b, PAGE_SIZE, true, 0), Err(errno::EPERM));
        kassert_eq!(space.mlock(b, PAGE_SIZE, true, PAGE_SIZE), Ok(()));
        kassert_eq!(space.vm_status().locked_bytes, PAGE_SIZE);
        kassert_eq!(space.madvise(b, b + PAGE_SIZE, general::MADV_DONTNEED as i32), Err(errno::EINVAL));
        kassert_eq!(space.madvise(b, b + PAGE_SIZE, general::MADV_DONTFORK as i32), Ok(()));
        let child = space.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(child.handle_page_fault(b, 0), FaultResult::Invalid);
        kassert_eq!(child.vm_status().locked_bytes, 0);
        kassert!(file_vm_leaf(&child, b + PAGE_SIZE).is_some());
        kassert_eq!(space.mlock(b, PAGE_SIZE, false, 0), Ok(()));
        kassert_eq!(space.madvise(b, b + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert!(file_vm_leaf(&space, b).is_none());
        kassert!(space.handle_page_fault(b, 0).is_resolved());
        let _active = crate::sched::UserSpaceGuard::enter(space.clone());
        let mut bytes = [1; 5];
        crate::user::copy_from_user(&mut bytes, b).map_err(|_| "copy")?;
        kassert_eq!(bytes, [0; 5]);
        Ok(())
    }
);

crate::ktest!(
    fn m10_remap_rekeys_cache_pins_and_writable_guards() {
        use crate::{kassert, kassert_eq};
        let vol = ktest_files::TmpfsVolume::new(596, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "move", &ktest_files::pattern(3 * PAGE_SIZE as usize, 9))?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = space
            .mmap_file(
                MapPlace::Hint(None),
                2 * PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "map")?;
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        let before = ktest_any_leaf(&space, a)?;
        kassert!(space.handle_page_fault(a + PAGE_SIZE, FAULT_WRITE).is_resolved());
        let tail = ktest_any_leaf(&space, a + PAGE_SIZE)?.phys;
        let b = 0x2100_0000;
        space
            .mmap_file(
                MapPlace::Fixed(b),
                PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                2 * PAGE_SIZE,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "target")?;
        kassert!(space.handle_page_fault(b, FAULT_WRITE).is_resolved());
        let replaced = ktest_any_leaf(&space, b)?.phys;
        release_order::start();
        let result = space.mremap(
            a,
            2 * PAGE_SIZE,
            PAGE_SIZE,
            u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
            b,
            u64::MAX,
            lumen_vm::VmLimits::UNLIMITED,
        );
        let order = release_order::stop();
        kassert_eq!(result, Ok(b));
        kassert!(file_vm_ordered(&order, tail.as_u64()));
        kassert!(file_vm_ordered(&order, replaced.as_u64()));
        kassert_eq!(space.file_page_counts(), (1, 1));
        let after = ktest_any_leaf(&space, b)?;
        kassert_eq!(after.phys, before.phys);
        kassert!(after.writable && after.shared);
        release_order::start();
        let result = space.munmap(b, PAGE_SIZE);
        let order = release_order::stop();
        kassert!(result.is_ok());
        kassert!(file_vm_ordered(&order, before.phys.as_u64()));
        kassert_eq!(space.file_page_counts(), (0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn m10_future_lock_growth_and_populate_permissions() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x3100_0000;
        kassert_eq!(space.mlockall(false, true, PAGE_SIZE), Ok(()));
        space
            .map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, RW, Sharing::Private, MapLock::new(0, PAGE_SIZE))
            .map_err(|_| "map")?;
        kassert_eq!(space.vm_status().locked_bytes, PAGE_SIZE);
        let result = space.map_anon_at(
            MapPlace::Fixed(a + PAGE_SIZE),
            PAGE_SIZE,
            RW,
            Sharing::Private,
            MapLock::new(0, PAGE_SIZE),
        );
        kassert!(matches!(result, Err(UserVmError::LockedLimit)));
        kassert!(!space.contains_vma(a + PAGE_SIZE));
        kassert_eq!(
            space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, PAGE_SIZE, lumen_vm::VmLimits::UNLIMITED),
            Err(errno::EAGAIN)
        );
        space.munlockall();
        kassert_eq!(space.vm_status().locked_bytes, 0);
        space.mprotect(a, PAGE_SIZE, Prot::READ).map_err(|_| "protect")?;
        kassert_eq!(space.madvise(a, a + PAGE_SIZE, general::MADV_POPULATE_WRITE as i32), Err(errno::EINVAL));
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert_eq!(space.madvise(a, a + PAGE_SIZE, general::MADV_POPULATE_READ as i32), Ok(()));
        kassert!(file_vm_leaf(&space, a).is_some());
        kassert_eq!(
            space.madvise(a + PAGE_SIZE, a + 2 * PAGE_SIZE, general::MADV_POPULATE_READ as i32),
            Err(errno::ENOMEM)
        );
        Ok(())
    }
);

crate::ktest!(
    fn m10_shared_anon_dontneed_remove_and_unpopulated_alias() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        let parent = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = parent
            .map_anon_at(MapPlace::Fixed(0x4200_0000), 3 * PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        let b = parent
            .mremap(
                a,
                0,
                3 * PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                0x4400_0000,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED,
            )
            .map_err(|_| "alias")?;
        kassert!(file_vm_leaf(&parent, a + PAGE_SIZE).is_none());
        kassert!(file_vm_leaf(&parent, b + PAGE_SIZE).is_none());
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            copy_to_user(a + PAGE_SIZE, b"shared").map_err(|_| "write")?;
            let mut bytes = [0; 6];
            copy_from_user(&mut bytes, b + PAGE_SIZE).map_err(|_| "alias read")?;
            kassert_eq!(&bytes, b"shared");
        }
        let old = ktest_any_leaf(&parent, a + PAGE_SIZE)?.phys;
        kassert_eq!(parent.madvise(a + PAGE_SIZE, a + 2 * PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert!(file_vm_leaf(&parent, a + PAGE_SIZE).is_none());
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            copy_to_user(b + PAGE_SIZE, b"latest").map_err(|_| "alias write")?;
            let mut bytes = [0; 6];
            copy_from_user(&mut bytes, a + PAGE_SIZE).map_err(|_| "refault")?;
            kassert_eq!(&bytes, b"latest");
            kassert_eq!(ktest_any_leaf(&parent, a + PAGE_SIZE)?.phys, old);
            copy_to_user(a, b"outside").map_err(|_| "neighbor")?;
        }
        let child = parent.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(parent.madvise(b + PAGE_SIZE, b + 2 * PAGE_SIZE, general::MADV_REMOVE as i32), Ok(()));
        kassert_eq!(frame::user_count(old), 0);
        for space in [&parent, &child] {
            for addr in [a + PAGE_SIZE, b + PAGE_SIZE] {
                kassert!(file_vm_leaf(space, addr).is_none());
            }
            let _active = UserSpaceGuard::enter(space.clone());
            let mut bytes = [1; 7];
            copy_from_user(&mut bytes, a + PAGE_SIZE).map_err(|_| "hole refault")?;
            kassert_eq!(bytes, [0; 7]);
            copy_from_user(&mut bytes, a).map_err(|_| "neighbor read")?;
            kassert_eq!(&bytes, b"outside");
        }
        {
            let _active = UserSpaceGuard::enter(child.clone());
            copy_to_user(b + PAGE_SIZE, b"new").map_err(|_| "child write")?;
        }
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            let mut bytes = [0; 3];
            copy_from_user(&mut bytes, a + PAGE_SIZE).map_err(|_| "parent read")?;
            kassert_eq!(&bytes, b"new");
        }
        kassert_eq!(parent.mlock(a, PAGE_SIZE, true, PAGE_SIZE), Ok(()));
        kassert_eq!(parent.madvise(a, a + PAGE_SIZE, general::MADV_REMOVE as i32), Err(errno::EINVAL));
        kassert_eq!(parent.mlock(a, PAGE_SIZE, false, 0), Ok(()));
        parent.mprotect(a, PAGE_SIZE, Prot::READ).map_err(|_| "read only")?;
        kassert_eq!(parent.madvise(a, a + PAGE_SIZE, general::MADV_REMOVE as i32), Err(errno::EACCES));
        parent
            .map_anon_at(MapPlace::Fixed(0x4600_0000), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "private")?;
        kassert_eq!(
            parent.madvise(0x4600_0000, 0x4600_0000 + PAGE_SIZE, general::MADV_REMOVE as i32),
            Err(errno::EINVAL)
        );
        Ok(())
    }
);

crate::ktest!(
    fn m10_tmpfs_remove_punches_all_sharers_and_preserves_neighbors() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        let vol = ktest_files::TmpfsVolume::new(1596, 16 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "punch", &vec![7; 3 * PAGE_SIZE as usize])?;
        let parent = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = parent
            .mmap_file(
                MapPlace::Hint(None),
                3 * PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "map")?;
        let private = parent
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                PAGE_SIZE,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "private map")?;
        {
            let _active = UserSpaceGuard::enter(parent.clone());
            copy_to_user(private, b"copy").map_err(|_| "private write")?;
            kassert_eq!(parent.madvise(private, private + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
            kassert!(file_vm_leaf(&parent, private).is_none());
            let mut byte = [0];
            copy_from_user(&mut byte, private).map_err(|_| "file refault")?;
            kassert_eq!(byte, [7]);
            copy_to_user(private, b"c").map_err(|_| "private copy")?;
        }
        kassert_eq!(parent.madvise(private, private + PAGE_SIZE, general::MADV_REMOVE as i32), Err(errno::EACCES));
        let readonly = parent
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                Prot::READ,
                file_vm_open_ro(&file)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "read-only map")?;
        kassert_eq!(parent.madvise(readonly, readonly + PAGE_SIZE, general::MADV_REMOVE as i32), Err(errno::EACCES));
        let child = parent.fork_copy().map_err(|_| "fork")?;
        for space in [&parent, &child] {
            kassert!(space.handle_page_fault(a + PAGE_SIZE, FAULT_WRITE).is_resolved());
        }
        let retired = Arc::downgrade(parent.inner.lock().pinned_pages.get(&(a + PAGE_SIZE)).ok_or("pin")?);
        kassert_eq!(parent.madvise(a + PAGE_SIZE, a + 2 * PAGE_SIZE, general::MADV_REMOVE as i32), Ok(()));
        kassert!(retired.upgrade().is_none());
        kassert_eq!(file.stat().map_err(|_| "stat")?.size, 3 * PAGE_SIZE);
        let bytes = ktest_files::read(&file, 0, 3 * PAGE_SIZE as usize)?;
        kassert!(bytes[..PAGE_SIZE as usize].iter().all(|b| *b == 7));
        kassert!(bytes[PAGE_SIZE as usize..2 * PAGE_SIZE as usize].iter().all(|b| *b == 0));
        kassert!(bytes[2 * PAGE_SIZE as usize..].iter().all(|b| *b == 7));
        for space in [&parent, &child] {
            kassert!(file_vm_leaf(space, a + PAGE_SIZE).is_none());
            let _active = UserSpaceGuard::enter(space.clone());
            let mut byte = [1];
            copy_from_user(&mut byte, a + PAGE_SIZE).map_err(|_| "hole")?;
            kassert_eq!(byte, [0]);
            copy_from_user(&mut byte, private).map_err(|_| "private copy")?;
            kassert_eq!(&byte, b"c");
        }
        {
            let _active = UserSpaceGuard::enter(child.clone());
            copy_to_user(a + PAGE_SIZE, b"x").map_err(|_| "write hole")?;
        }
        kassert_eq!(ktest_files::read(&file, PAGE_SIZE, 1)?, b"x");
        Ok(())
    }
);

crate::ktest!(
    fn m10_vmpte_counts_allocated_tables_and_teardown() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x4_0000_0000;
        let len = 1 << 32;
        kassert_eq!(space.vm_status().page_table_bytes, 0);
        space
            .map_anon_at(MapPlace::Fixed(a), len, Prot::NONE, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "reserve")?;
        kassert_eq!(space.vm_status().page_table_bytes, 0);
        for addr in [a, a + len - PAGE_SIZE] {
            space.mprotect(addr, PAGE_SIZE, RW).map_err(|_| "protect")?;
        }
        kassert_eq!(space.vm_status().page_table_bytes, 0);
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        kassert_eq!(space.vm_status().page_table_bytes, 3 * PAGE_SIZE);
        kassert!(space.handle_page_fault(a + len - PAGE_SIZE, FAULT_WRITE).is_resolved());
        kassert_eq!(space.vm_status().page_table_bytes, 5 * PAGE_SIZE);
        let child = space.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(child.vm_status().page_table_bytes, 5 * PAGE_SIZE);
        space.munmap(a, len).map_err(|_| "unmap")?;
        kassert!(file_vm_leaf(&space, a).is_none());
        // Unmap retains empty tables for reuse; they still belong to this mm.
        kassert_eq!(space.vm_status().page_table_bytes, 5 * PAGE_SIZE);
        space.teardown();
        kassert_eq!(space.vm_status().page_table_bytes, 0);
        kassert_eq!(child.vm_status().page_table_bytes, 5 * PAGE_SIZE);
        child.teardown();
        kassert_eq!(child.vm_status().page_table_bytes, 0);
        Ok(())
    }
);

crate::ktest!(
    fn m10_writable_vmas_balance_and_retire_before_decrement() {
        use crate::{kassert, kassert_eq};
        let vol = ktest_files::TmpfsVolume::new(2596, 16 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "counts", &vec![7; 3 * PAGE_SIZE as usize])?;
        let counts = page_cache::page_cache_mappers(&*file).ok_or("mappers")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x4800_0000;
        space
            .mmap_file(
                MapPlace::Fixed(a),
                3 * PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "map")?;
        kassert_eq!(counts.writable_vmas(), 1);
        kassert!(space.handle_page_fault(a + PAGE_SIZE, FAULT_WRITE).is_resolved());
        let phys = ktest_any_leaf(&space, a + PAGE_SIZE)?.phys;
        let child = space.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(counts.writable_vmas(), 2);
        space.mprotect(a + PAGE_SIZE, PAGE_SIZE, Prot::READ).map_err(|_| "split")?;
        kassert_eq!(counts.writable_vmas(), 4);
        let b = 0x4a00_0000;
        kassert_eq!(
            space.mremap(
                a + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                b,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Ok(b)
        );
        kassert_eq!(counts.writable_vmas(), 4);
        release_order::start();
        let result = space.munmap(b, PAGE_SIZE);
        let order = release_order::stop();
        kassert!(result.is_ok());
        kassert_eq!(counts.writable_vmas(), 3);
        let flushed = order.iter().position(|e| *e == (phys.as_u64(), release_order::Step::Flushed));
        let lowered = order.iter().position(|e| *e == (file_id_of(&*file), release_order::Step::VmasLowered));
        kassert!(flushed.is_some() && lowered.is_some() && flushed < lowered);
        child.teardown();
        kassert_eq!(counts.writable_vmas(), 2);
        space.munmap(a, 3 * PAGE_SIZE).map_err(|_| "unmap rest")?;
        kassert_eq!(counts.writable_vmas(), 0);
        space
            .mmap_file(
                MapPlace::Fixed(a),
                PAGE_SIZE,
                Prot::READ,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "read-only may-write map")?;
        kassert_eq!(counts.writable_vmas(), 1);
        kassert_eq!(space.madvise(a, a + PAGE_SIZE, general::MADV_DONTFORK as i32), Ok(()));
        let child = space.fork_copy().map_err(|_| "dontfork")?;
        kassert_eq!(counts.writable_vmas(), 1);
        kassert!(!child.contains_vma(a));
        space.teardown();
        kassert_eq!(counts.writable_vmas(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn m10_shared_identity_size_and_offset() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x6100_0000;
        let b = 0x6200_0000;
        let c = 0x6300_0000;
        for addr in [a, a + PAGE_SIZE] {
            space
                .map_anon_at(MapPlace::Fixed(addr), PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
                .map_err(|_| "map")?;
        }
        {
            let _active = UserSpaceGuard::enter(space.clone());
            copy_to_user(a, b"A").map_err(|_| "write A")?;
            copy_to_user(a + PAGE_SIZE, b"B").map_err(|_| "write B")?;
        }
        kassert_eq!(
            space.mremap(
                a,
                0,
                2 * PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                b,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Ok(b)
        );
        kassert_eq!(space.handle_page_fault(b + PAGE_SIZE, 0), FaultResult::BusError);
        kassert_eq!(space.madvise(b, b + 2 * PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        let child = space.fork_copy().map_err(|_| "fork past EOF")?;
        for owner in [&space, &child] {
            let _active = UserSpaceGuard::enter(owner.clone());
            let mut byte = [0];
            copy_from_user(&mut byte, b).map_err(|_| "alias refault")?;
            kassert_eq!(byte, [b'A']);
            copy_from_user(&mut byte, a + PAGE_SIZE).map_err(|_| "second object")?;
            kassert_eq!(byte, [b'B']);
            kassert_eq!(owner.handle_page_fault(b + PAGE_SIZE, 0), FaultResult::BusError);
        }
        space
            .map_anon_at(MapPlace::Fixed(c), 4 * PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "large")?;
        {
            let _active = UserSpaceGuard::enter(space.clone());
            copy_to_user(c + PAGE_SIZE, b"offset").map_err(|_| "offset write")?;
        }
        kassert_eq!(
            space.mremap(c, 4 * PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Ok(c)
        );
        kassert_eq!(
            space.mremap(c, 2 * PAGE_SIZE, 4 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Ok(c)
        );
        let d = c + 16 * PAGE_SIZE;
        kassert_eq!(
            space.mremap(
                c,
                4 * PAGE_SIZE,
                5 * PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                d,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Ok(d)
        );
        kassert_eq!(space.handle_page_fault(d + 4 * PAGE_SIZE, 0), FaultResult::BusError);
        let e = d + 16 * PAGE_SIZE;
        kassert_eq!(
            space.mremap(
                d + PAGE_SIZE,
                PAGE_SIZE,
                PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                e,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Ok(e)
        );
        kassert_eq!(space.madvise(e, e + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        let _active = UserSpaceGuard::enter(space.clone());
        let mut bytes = [0; 6];
        copy_from_user(&mut bytes, e).map_err(|_| "offset refault")?;
        kassert_eq!(&bytes, b"offset");
        kassert!(space.inner.lock().shmem.len() == 3);
        Ok(())
    }
);

crate::ktest!(
    fn m10_limits_protnone_and_locked_advice() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x6400_0000;
        space
            .map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, Prot::NONE, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        kassert_eq!(space.mlock(a, PAGE_SIZE, true, PAGE_SIZE), Err(errno::ENOMEM));
        kassert_eq!(space.vm_status().locked_bytes, PAGE_SIZE);
        for locked in [true, false] {
            kassert_eq!(space.mlock(u64::MAX, 2, locked, u64::MAX), Err(errno::EINVAL));
        }
        for advice in [general::MADV_FREE, general::MADV_COLD, general::MADV_PAGEOUT] {
            kassert_eq!(space.madvise(a, a + PAGE_SIZE, advice as i32), Err(errno::EINVAL));
        }
        kassert_eq!(space.madvise(a, a + PAGE_SIZE, general::MADV_DONTNEED_LOCKED as i32), Ok(()));
        space.mprotect(a, PAGE_SIZE, RW).map_err(|_| "protect")?;
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        kassert_eq!(space.madvise(a, a + PAGE_SIZE, general::MADV_DONTNEED_LOCKED as i32), Ok(()));
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert_eq!(space.vm_status().locked_bytes, PAGE_SIZE);
        // Shrink / same-size move ignores a newly lowered limit.
        kassert_eq!(space.mremap(a, PAGE_SIZE, PAGE_SIZE, 0, 0, 0, lumen_vm::VmLimits::UNLIMITED), Ok(a));
        kassert_eq!(
            space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, PAGE_SIZE, lumen_vm::VmLimits::UNLIMITED),
            Err(errno::EAGAIN)
        );
        kassert_eq!(
            space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, 2 * PAGE_SIZE, lumen_vm::VmLimits::UNLIMITED),
            Ok(a)
        );
        space.mlockall(false, true, u64::MAX).map_err(|_| "future")?;
        kassert!(matches!(
            space.map_anon_at(
                MapPlace::Fixed(a + 8 * PAGE_SIZE),
                PAGE_SIZE,
                RW,
                Sharing::Private,
                MapLock::new(0, 2 * PAGE_SIZE)
            ),
            Err(UserVmError::LockedLimit)
        ));
        kassert!(
            space
                .map_anon_at(
                    MapPlace::Fixed(a + 8 * PAGE_SIZE),
                    PAGE_SIZE,
                    RW,
                    Sharing::Private,
                    MapLock::new(0, 3 * PAGE_SIZE)
                )
                .is_ok()
        );
        Ok(())
    }
);

crate::ktest!(
    fn m10_remap_errors_and_maymove() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x6500_0000;
        let b = 0x6600_0000;
        space.map_eager_with_bytes(a, 4 * PAGE_SIZE, RW, b"keep").map_err(|_| "map")?;
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            crate::user::copy_to_user(a + 2 * PAGE_SIZE, b"tail").map_err(|_| "tail")?;
        }
        kassert_eq!(
            space.mremap(a, 4 * PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Ok(a)
        );
        kassert_eq!(
            space.mremap(a, 2 * PAGE_SIZE, 4 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Ok(a)
        );
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut tail = [1; 4];
            crate::user::copy_from_user(&mut tail, a + 2 * PAGE_SIZE).map_err(|_| "tail refault")?;
            kassert_eq!(tail, [0; 4]);
        }
        space
            .map_anon_at(
                MapPlace::Fixed(a + 4 * PAGE_SIZE),
                PAGE_SIZE,
                Prot::NONE,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "guard")?;
        let fixed = u64::from(general::MREMAP_FIXED);
        let maymove = u64::from(general::MREMAP_MAYMOVE);
        for (old, old_len, new_len, flags, target, error) in [
            (a, PAGE_SIZE, PAGE_SIZE, fixed, b, errno::EINVAL),
            (a, PAGE_SIZE, PAGE_SIZE, fixed | maymove, a, errno::EINVAL),
            (a + 1, PAGE_SIZE, PAGE_SIZE, 0, 0, errno::EINVAL),
            (a, PAGE_SIZE, PAGE_SIZE, fixed | maymove, b + 1, errno::EINVAL),
            (a, PAGE_SIZE, 0, 0, 0, errno::EINVAL),
            (a, 0, PAGE_SIZE, maymove, 0, errno::EINVAL),
            (a, 5 * PAGE_SIZE, 6 * PAGE_SIZE, 0, 0, errno::EFAULT),
            (b, PAGE_SIZE, PAGE_SIZE, 0, 0, errno::EFAULT),
            (b, PAGE_SIZE, PAGE_SIZE, fixed | maymove, 1, errno::EFAULT),
            (a, 5 * PAGE_SIZE, 6 * PAGE_SIZE, fixed | maymove, 1, errno::EINVAL),
        ] {
            kassert_eq!(
                space.mremap(old, old_len, new_len, flags, target, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
                Err(error)
            );
        }
        kassert_eq!(
            space.mremap(a, 4 * PAGE_SIZE, 8 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Err(errno::ENOMEM)
        );
        let moved = space
            .mremap(a, 4 * PAGE_SIZE, 8 * PAGE_SIZE, maymove, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED)
            .map_err(|_| "maymove")?;
        kassert!(moved != a);
        let _active = crate::sched::UserSpaceGuard::enter(space.clone());
        let mut data = [0; 4];
        crate::user::copy_from_user(&mut data, moved).map_err(|_| "moved read")?;
        kassert_eq!(&data, b"keep");
        Ok(())
    }
);

crate::ktest!(
    fn m10_reserve_failure_preserves_both_ranges() {
        use crate::kassert_eq;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x6700_0000;
        let b = 0x6800_0000;
        space.map_eager_with_bytes(a, PAGE_SIZE, RW, b"source").map_err(|_| "source")?;
        space.map_eager_with_bytes(b, PAGE_SIZE, RW, b"target").map_err(|_| "target")?;
        let source = ktest_any_leaf(&space, a)?.phys;
        let target = ktest_any_leaf(&space, b)?.phys;
        let before = space.inner.lock().vmas.clone();
        space.inner.lock().fail_remap_reserve = true;
        kassert_eq!(
            space.mremap(
                a,
                PAGE_SIZE,
                PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                b,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Err(errno::ENOMEM)
        );
        kassert_eq!(space.inner.lock().vmas, before);
        kassert_eq!(ktest_any_leaf(&space, a)?.phys, source);
        kassert_eq!(ktest_any_leaf(&space, b)?.phys, target);
        kassert_eq!(frame::user_count(source), 1);
        kassert_eq!(frame::user_count(target), 1);
        Ok(())
    }
);

crate::ktest!(
    fn m10_shared_partial_resize_remerges() {
        use crate::kassert_eq;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x6900_0000;
        let b = 0x6a00_0000;
        space
            .map_anon_at(MapPlace::Fixed(a), 4 * PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "map")?;
        kassert_eq!(space.mremap(a, 2 * PAGE_SIZE, PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED), Ok(a));
        kassert_eq!(space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED), Ok(a));
        kassert_eq!(space.inner.lock().vmas.find(a).ok_or("merged")?.len(), 4 * PAGE_SIZE);
        kassert_eq!(
            space.mremap(a, 4 * PAGE_SIZE, 5 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Ok(a)
        );
        kassert_eq!(space.handle_page_fault(a + 4 * PAGE_SIZE, 0), FaultResult::BusError);
        kassert_eq!(
            space.mremap(
                a,
                5 * PAGE_SIZE,
                6 * PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                b,
                u64::MAX,
                lumen_vm::VmLimits::UNLIMITED
            ),
            Ok(b)
        );
        kassert_eq!(space.handle_page_fault(b + 4 * PAGE_SIZE, 0), FaultResult::BusError);
        Ok(())
    }
);

crate::ktest!(
    fn m10_current_limit_for_file_and_brk() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x6b00_0000;
        space.inner.lock().brk = Brk::new(a).map_err(|_| "brk")?;
        space.mlockall(false, true, u64::MAX).map_err(|_| "future")?;
        kassert_eq!(space.brk(a + PAGE_SIZE, 0), a);
        kassert_eq!(space.brk(a + PAGE_SIZE, PAGE_SIZE), a + PAGE_SIZE);
        kassert_eq!(space.vm_status().locked_bytes, PAGE_SIZE);
        let vol = ktest_files::TmpfsVolume::new(2596, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "limit", b"data")?;
        kassert!(matches!(
            space.mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::new(0, PAGE_SIZE)
            ),
            Err(UserVmError::LockedLimit)
        ));
        space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::new(0, 2 * PAGE_SIZE),
            )
            .map_err(|_| "new limit")?;
        kassert_eq!(space.vm_status().locked_bytes, 2 * PAGE_SIZE);
        Ok(())
    }
);

crate::ktest!(
    fn m10_mapping_growth_does_not_clone_vmas() {
        use crate::mm::heap;
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x7000_0000;
        {
            let mut inner = space.inner.lock();
            for i in 0..16_384 {
                inner
                    .vmas
                    .map_anon(MapPlace::Fixed(a + i * 2 * PAGE_SIZE), PAGE_SIZE, RW)
                    .map_err(|_| "VMA fixture")?;
            }
            inner.brk = Brk::new(0x3000_0000).map_err(|_| "brk")?;
        }
        // One insertion needs at most a B-tree path; cloning 16k VMAs needs
        // over a megabyte. Allow 64 KiB for unrelated kernel activity.
        let before = heap::stats().used;
        heap::reset_peak();
        space
            .map_anon_at(MapPlace::Fixed(0x3100_0000), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "anon")?;
        kassert!(heap::peak().saturating_sub(before) < 64 * 1024);
        let before = heap::stats().used;
        heap::reset_peak();
        kassert_eq!(space.brk(0x3000_0000 + PAGE_SIZE, u64::MAX), 0x3000_0000 + PAGE_SIZE);
        kassert!(heap::peak().saturating_sub(before) < 64 * 1024);
        let vol = ktest_files::TmpfsVolume::new(3596, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "scale", b"data")?;
        let open = file_vm_open(&file)?;
        let before = heap::stats().used;
        heap::reset_peak();
        space
            .mmap_file(MapPlace::Fixed(0x3200_0000), PAGE_SIZE, RW, open, 0, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "file")?;
        kassert!(heap::peak().saturating_sub(before) < 64 * 1024);
        for (dest, flags) in [(0, 0), (0x3300_0000, u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED))] {
            let before = heap::stats().used;
            heap::reset_peak();
            kassert_eq!(
                space.mremap(
                    0x3100_0000,
                    PAGE_SIZE,
                    2 * PAGE_SIZE,
                    flags,
                    dest,
                    u64::MAX,
                    lumen_vm::VmLimits::UNLIMITED
                ),
                Ok(if flags == 0 { 0x3100_0000 } else { dest })
            );
            kassert!(heap::peak().saturating_sub(before) < 64 * 1024);
        }
        Ok(())
    }
);

crate::ktest!(
    fn m10_zero_size_remap_overlap_refaults() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        let fixed = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED);
        for file_backed in [false, true] {
            for target_delta in [PAGE_SIZE as i64, 0, -(PAGE_SIZE as i64)] {
                let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
                let a = 0x7300_0000;
                let vol = ktest_files::TmpfsVolume::new(4596, 8 * PAGE_SIZE as usize);
                let file = ktest_files::file(&vol.root, "overlap", &vec![0; 3 * PAGE_SIZE as usize])?;
                if file_backed {
                    space
                        .mmap_file(
                            MapPlace::Fixed(a),
                            3 * PAGE_SIZE,
                            RW,
                            file_vm_open(&file)?,
                            0,
                            Sharing::Shared,
                            MapLock::UNLIMITED,
                        )
                        .map_err(|_| "file")?;
                } else {
                    space
                        .map_anon_at(MapPlace::Fixed(a), 3 * PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
                        .map_err(|_| "anon")?;
                }
                {
                    let _active = UserSpaceGuard::enter(space.clone());
                    copy_to_user(a, b"source").map_err(|_| "populate source")?;
                    copy_to_user(a + PAGE_SIZE, b"target").map_err(|_| "populate destination")?;
                }
                space.mprotect(a, 3 * PAGE_SIZE, Prot::READ).map_err(|_| "protect")?;
                let source_frame = ktest_any_leaf(&space, a)?.phys;
                let cache_pin = space.inner.lock().pinned_pages.get(&a).map(Arc::downgrade);
                if target_delta < 0 {
                    kassert_eq!(
                        space.mremap(
                            a,
                            0,
                            2 * PAGE_SIZE,
                            fixed,
                            a - PAGE_SIZE,
                            u64::MAX,
                            lumen_vm::VmLimits::UNLIMITED
                        ),
                        Err(errno::EINVAL)
                    );
                    kassert!(space.contains_vma(a));
                    kassert_eq!(ktest_any_leaf(&space, a)?.phys, source_frame);
                } else if target_delta == 0 {
                    kassert_eq!(
                        space.mremap(a, 0, PAGE_SIZE, fixed, a, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
                        Err(errno::EFAULT)
                    );
                    kassert!(!space.contains_vma(a));
                    kassert!(file_vm_leaf(&space, a).is_none());
                } else {
                    kassert_eq!(
                        space.mremap(
                            a,
                            0,
                            2 * PAGE_SIZE,
                            fixed,
                            a + PAGE_SIZE,
                            u64::MAX,
                            lumen_vm::VmLimits::UNLIMITED
                        ),
                        Ok(a + PAGE_SIZE)
                    );
                    kassert!(file_vm_leaf(&space, a + PAGE_SIZE).is_none());
                    kassert!(file_vm_leaf(&space, a + 2 * PAGE_SIZE).is_none());
                    let _active = UserSpaceGuard::enter(space.clone());
                    let mut bytes = [0; 6];
                    copy_from_user(&mut bytes, a + PAGE_SIZE).map_err(|_| "source refault")?;
                    kassert_eq!(&bytes, b"source");
                    copy_from_user(&mut bytes, a + 2 * PAGE_SIZE).map_err(|_| "offset refault")?;
                    kassert_eq!(&bytes, b"target");
                }
                space.teardown();
                kassert_eq!(space.vm_status().page_table_bytes, 0);
                let inner = space.inner.lock();
                kassert!(inner.pinned_pages.is_empty());
                kassert!(inner.shmem.is_empty());
                if !file_backed {
                    kassert_eq!(frame::user_count(source_frame), 0);
                } else {
                    file.as_any()
                        .and_then(|i| i.downcast_ref::<crate::vfs::tmpfs::TmpfsInode>())
                        .ok_or("tmpfs")?
                        .punch_pages(0, 3 * PAGE_SIZE)
                        .map_err(|_| "punch_pages")?;
                    kassert!(cache_pin.ok_or("cache pin")?.upgrade().is_none());
                }
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn m10_remove_requires_current_write_permission() {
        use crate::kassert_eq;
        use crate::sched::UserSpaceGuard;
        use crate::user::{copy_from_user, copy_to_user};
        let vol = ktest_files::TmpfsVolume::new(5596, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "readonly-remove", b"keep")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x7400_0000;
        space
            .mmap_file(
                MapPlace::Fixed(a),
                PAGE_SIZE,
                Prot::READ,
                file_vm_open(&file)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "file")?;
        space
            .map_anon_at(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "anon")?;
        let _active = UserSpaceGuard::enter(space.clone());
        copy_to_user(a + PAGE_SIZE, b"keep").map_err(|_| "populate")?;
        space.mprotect(a + PAGE_SIZE, PAGE_SIZE, Prot::READ).map_err(|_| "protect")?;
        for addr in [a, a + PAGE_SIZE] {
            kassert_eq!(space.madvise(addr, addr + PAGE_SIZE, general::MADV_REMOVE as i32), Err(errno::EACCES));
            let mut bytes = [0; 4];
            copy_from_user(&mut bytes, addr).map_err(|_| "read intact")?;
            kassert_eq!(&bytes, b"keep");
        }
        kassert_eq!(ktest_files::read(&file, 0, 4)?, b"keep");
        Ok(())
    }
);

crate::ktest!(
    fn m10_remap_shrinks_across_split_vmas() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x7500_0000;
        space.map_eager_with_bytes(a, 3 * PAGE_SIZE, RW, b"keep").map_err(|_| "map")?;
        space.mprotect(a + PAGE_SIZE, PAGE_SIZE, Prot::READ).map_err(|_| "split")?;
        kassert_eq!(
            space.mremap(a, 3 * PAGE_SIZE, 3 * PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED),
            Ok(a)
        );
        let tail = ktest_any_leaf(&space, a + 2 * PAGE_SIZE)?.phys;
        kassert_eq!(space.mremap(a, 3 * PAGE_SIZE, PAGE_SIZE, 0, 0, u64::MAX, lumen_vm::VmLimits::UNLIMITED), Ok(a));
        kassert!(space.contains_vma(a));
        kassert!(!space.contains_vma(a + PAGE_SIZE));
        kassert!(!space.contains_vma(a + 2 * PAGE_SIZE));
        kassert!(file_vm_leaf(&space, a + 2 * PAGE_SIZE).is_none());
        kassert_eq!(frame::user_count(tail), 0);
        Ok(())
    }
);

crate::ktest!(
    fn m10_map_locked_zero_limit_is_eperm() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let lock = MapLock::new(u64::from(general::MAP_LOCKED), 0);
        let a = 0x7600_0000;
        let result = space.map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, RW, Sharing::Private, lock);
        kassert_eq!(result.map_err(UserVmError::to_errno), Err(errno::EPERM));
        let vol = ktest_files::TmpfsVolume::new(6596, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "locked", b"keep")?;
        let result = space.mmap_file(MapPlace::Fixed(a), PAGE_SIZE, RW, file_vm_open(&file)?, 0, Sharing::Shared, lock);
        kassert_eq!(result.map_err(UserVmError::to_errno), Err(errno::EPERM));
        kassert!(!space.contains_vma(a));
        kassert_eq!(space.vm_status().locked_bytes, 0);
        Ok(())
    }
);

crate::ktest!(
    fn m10_tmpfs_remove_invalidates_before_and_after_punch() {
        use crate::{kassert, kassert_eq};
        let vol = ktest_files::TmpfsVolume::new(7596, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "two-invalidations", b"keep")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x7700_0000;
        space
            .mmap_file(MapPlace::Fixed(a), PAGE_SIZE, RW, file_vm_open(&file)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "file")?;
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        let mut before_clear = false;
        let mut refaulted = false;
        let mut pinned_during_punch = false;
        space
            .madvise_remove_inner(
                a,
                a + PAGE_SIZE,
                || {
                    before_clear = file_vm_leaf(&space, a).is_none();
                    // Model a concurrent fault between the first invalidation and punch.
                    refaulted = space.handle_page_fault(a, FAULT_WRITE).is_resolved();
                },
                || {
                    pinned_during_punch = file_vm_leaf(&space, a).is_some();
                },
            )
            .map_err(|_| "remove")?;
        kassert!(before_clear);
        kassert!(refaulted);
        kassert!(pinned_during_punch);
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert!(space.inner.lock().pinned_pages.is_empty());
        kassert_eq!(ktest_files::read(&file, 0, 4)?, &[0; 4]);
        let _active = crate::sched::UserSpaceGuard::enter(space.clone());
        crate::user::copy_to_user(a, b"live").map_err(|_| "store new page")?;
        kassert_eq!(ktest_files::read(&file, 0, 4)?, b"live");
        Ok(())
    }
);

crate::ktest!(
    fn pressure_user_fault_retries_once_and_preserves_oom() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let addr = space
            .mmap_anon(
                0,
                2 * PAGE_SIZE,
                Prot::READ | Prot::WRITE,
                u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap")?;
        let reclaims = crate::vfs::page_cache::RECLAIM_CALLS.load(Ordering::Relaxed);
        let failure = inject_fault_failures(space.root.as_u64(), 1);
        kassert!(space.handle_page_fault(addr, 6).is_resolved());
        kassert!(paging::walk_user(space.root, VirtAddr::new(addr).unwrap()).mapping().is_some());
        drop(failure);
        let failure = inject_fault_failures(space.root.as_u64(), 3);
        kassert_eq!(space.handle_page_fault(addr + PAGE_SIZE, 6), FaultResult::OutOfMemory);
        kassert_eq!(FAULT_FAILURES.lock().1, 1); // exactly two attempts, never a third
        kassert_eq!(crate::vfs::page_cache::RECLAIM_CALLS.load(Ordering::Relaxed), reclaims + 2);
        kassert!(paging::walk_user(space.root, VirtAddr::new(addr + PAGE_SIZE).unwrap()).mapping().is_none());
        drop(failure);
        kassert!(space.handle_page_fault(addr + PAGE_SIZE, 6).is_resolved());
        Ok(())
    }
);

crate::ktest!(
    fn pressure_shared_anon_accounting_and_retry() {
        use crate::{kassert, kassert_eq};
        let base = page_cache::memory_counters().shmem;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = space
            .map_anon_at(MapPlace::Hint(None), 2 * PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "shared")?;
        kassert_eq!(page_cache::memory_counters().shmem, base);
        let failure = inject_fault_failures(space.root.as_u64(), 1);
        kassert!(space.handle_page_fault(a, FAULT_USER | FAULT_WRITE).is_resolved());
        kassert_eq!(page_cache::memory_counters().shmem, base + 1);
        drop(failure);
        let failure = inject_fault_failures(space.root.as_u64(), 3);
        kassert_eq!(space.handle_page_fault(a + PAGE_SIZE, FAULT_USER | FAULT_WRITE), FaultResult::OutOfMemory);
        kassert_eq!(FAULT_FAILURES.lock().1, 1);
        kassert_eq!(page_cache::memory_counters().shmem, base + 1);
        drop(failure);
        let child = space.fork_copy().map_err(|_| "fork")?;
        // Fork populates the remaining shared object page, not one copy per mm.
        kassert_eq!(page_cache::memory_counters().shmem, base + 2);
        let cached = page_cache::reclaimable_pages();
        page_cache::reclaim_for_memory();
        kassert_eq!(page_cache::memory_counters().shmem, base + 2);
        kassert!(page_cache::reclaimable_pages() <= cached);
        space.madvise(a, a + PAGE_SIZE, general::MADV_REMOVE as i32).map_err(|_| "remove")?;
        kassert_eq!(page_cache::memory_counters().shmem, base + 1);
        space.teardown();
        kassert_eq!(page_cache::memory_counters().shmem, base + 1);
        child.teardown();
        kassert_eq!(page_cache::memory_counters().shmem, base);
        Ok(())
    }
);

crate::ktest!(
    fn pressure_stack_retry_preserves_commit_and_as_limit() {
        use crate::{kassert, kassert_eq};
        let space = AddressSpace::new().map_err(|_| "space")?;
        let bottom = USER_STACK_TOP - 4 * PAGE_SIZE;
        {
            let mut inner = space.inner.lock();
            inner.vmas.map_stack(bottom, 4 * PAGE_SIZE, RW).map_err(|_| "stack")?;
            inner.stack_bottom = bottom;
        }
        let a = USER_STACK_TOP - PAGE_SIZE;
        let tight = StackGrowth::Allow { rlimit_as: PAGE_SIZE };
        let unlimited = StackGrowth::Allow { rlimit_as: u64::MAX };
        let failure = inject_fault_failures(space.root.as_u64(), 1);
        kassert!(space.handle_page_fault_with(a, FAULT_USER | FAULT_WRITE, tight).is_resolved());
        kassert_eq!(space.inner.lock().stack_committed, a);
        let calls = page_cache::RECLAIM_CALLS.load(Ordering::Relaxed);
        kassert_eq!(space.handle_page_fault_with(a - PAGE_SIZE, FAULT_USER | FAULT_WRITE, tight), FaultResult::Invalid);
        kassert_eq!(page_cache::RECLAIM_CALLS.load(Ordering::Relaxed), calls);
        drop(failure);
        let failure = inject_fault_failures(space.root.as_u64(), 3);
        kassert_eq!(
            space.handle_page_fault_with(a - PAGE_SIZE, FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::OutOfMemory
        );
        kassert_eq!(FAULT_FAILURES.lock().1, 1);
        kassert_eq!(space.inner.lock().stack_committed, a);
        drop(failure);
        kassert!(space.handle_page_fault_with(a - PAGE_SIZE, FAULT_USER | FAULT_WRITE, unlimited).is_resolved());
        kassert_eq!(space.inner.lock().stack_committed, a - PAGE_SIZE);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
pub(crate) fn remaining_fault_failures() -> usize {
    FAULT_FAILURES.lock().1
}

#[cfg(feature = "ktest")]
#[must_use]
pub(crate) fn inject_fault_failures(root: u64, count: usize) -> impl Drop {
    struct Restore((u64, usize));
    impl Drop for Restore {
        fn drop(&mut self) {
            *FAULT_FAILURES.lock() = self.0;
        }
    }
    let previous = core::mem::replace(&mut *FAULT_FAILURES.lock(), (root, count));
    Restore(previous)
}

crate::ktest!(
    fn pressure_failed_file_fault_preserves_clean_page() {
        use crate::{kassert, kassert_eq};
        let mnt = ktest_files::fault_ext4(245)?;
        let file = ktest_files::file(&mnt.root, "fault", b"clean")?;
        file.sync(false).map_err(|_| "sync")?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x7800_0000;
        space
            .mmap_file(MapPlace::Fixed(a), PAGE_SIZE, RW, file_vm_open(&file)?, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "mmap")?;
        let mapped = mmap_page(&file, 0).map_err(|_| "pin")?;
        let before = page_cache::memory_counters().dirty;
        {
            let _failure = inject_fault_failures(space.root.as_u64(), 2);
            kassert_eq!(space.handle_page_fault(a, FAULT_USER | FAULT_WRITE), FaultResult::OutOfMemory);
        }
        kassert!(!mapped.page().is_dirty());
        kassert_eq!(mapped.page().writable_maps(), 0);
        kassert_eq!(page_cache::memory_counters().dirty, before);
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert!(space.handle_page_fault(a, FAULT_USER | FAULT_WRITE).is_resolved());
        kassert!(file_vm_leaf(&space, a).is_some_and(|m| m.writable));
        Ok(())
    }
);

crate::ktest!(
    fn oom_rss_counter_matches_statm() {
        use crate::{kassert, kassert_eq};
        fn check(space: &AddressSpace, expected: u64) -> crate::ktest::TestResult {
            kassert_eq!(space.statm().resident, expected);
            kassert_eq!(space.rss_pages(), expected);
            Ok(())
        }
        let parent = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a = 0x3100_0000;
        parent
            .map_anon_at(MapPlace::Fixed(a), 3 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "anonymous VMA")?;
        check(&parent, 0)?;
        kassert!(parent.handle_page_fault(a, FAULT_USER | FAULT_WRITE).is_resolved());
        check(&parent, 1)?;
        parent.mprotect(a, PAGE_SIZE, Prot::NONE).map_err(|_| "PROT_NONE")?;
        check(&parent, 1)?;
        parent.mprotect(a, PAGE_SIZE, RW).map_err(|_| "restore RW")?;
        let vol = ktest_files::TmpfsVolume::new(643, 8 * PAGE_SIZE as usize);
        let file = ktest_files::file(&vol.root, "rss", &[0x43; PAGE_SIZE as usize])?;
        let f = 0x3200_0000;
        parent
            .mmap_file(MapPlace::Fixed(f), PAGE_SIZE, RW, file_vm_open(&file)?, 0, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "file VMA")?;
        kassert!(parent.handle_page_fault(f, FAULT_USER).is_resolved());
        kassert!(ktest_any_leaf(&parent, f)?.shared);
        check(&parent, 2)?;
        let child = parent.fork_copy().map_err(|_| "fork")?;
        check(&parent, 2)?;
        // fork_copy deliberately leaves page-cache leaves to refault.
        check(&child, 1)?;
        let old = ktest_any_leaf(&parent, a)?.phys;
        kassert_eq!(frame::user_count(old), 2);
        kassert!(child.handle_page_fault(a, FAULT_USER | FAULT_WRITE).is_resolved());
        kassert!(ktest_any_leaf(&child, a)?.phys != old);
        check(&child, 1)?;
        check(&parent, 2)?;
        child.madvise(a, a + PAGE_SIZE, general::MADV_DONTNEED as i32).map_err(|_| "DONTNEED")?;
        check(&child, 0)?;
        kassert!(child.handle_page_fault(a, FAULT_USER | FAULT_WRITE).is_resolved());
        check(&child, 1)?;
        kassert!(child.handle_page_fault(f, FAULT_USER).is_resolved());
        check(&child, 2)?;
        for (source, target) in [(a, 0x3300_0000), (f, 0x3400_0000)] {
            kassert_eq!(
                child.mremap(
                    source,
                    PAGE_SIZE,
                    PAGE_SIZE,
                    u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                    target,
                    u64::MAX,
                    VmLimits::UNLIMITED
                ),
                Ok(target)
            );
            kassert!(file_vm_leaf(&child, source).is_none());
            check(&child, 2)?;
        }
        for (target, count) in [(0x3300_0000, 1), (0x3400_0000, 0)] {
            child.munmap(target, PAGE_SIZE).map_err(|_| "munmap")?;
            check(&child, count)?;
        }
        // Teardown must uncount live leaves too, not just an already empty space.
        parent.teardown();
        child.teardown();
        check(&parent, 0)?;
        check(&child, 0)?;
        Ok(())
    }
);

crate::ktest!(
    fn stack_growth_denied_for_gup_paths() {
        use crate::sched::UserSpaceGuard;
        use crate::user::{FaultIn, copy_to_user, fault_in_writable};
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let (_bottom, committed) = space.install_test_stack(8, 2)?;
        let below = committed - PAGE_SIZE;
        let _active = UserSpaceGuard::enter(space.clone());

        // Below `stack_committed`, GUP paths (`fault_in_writable` and
        // `MADV_POPULATE_*`) never grow the stack.
        kassert_eq!(fault_in_writable(below), Err(FaultIn::Fault));
        kassert_eq!(space.inner.lock().stack_committed, committed);
        kassert!(file_vm_leaf(&space, below).is_none());

        kassert_eq!(space.madvise(below, below + PAGE_SIZE, general::MADV_POPULATE_WRITE as i32), Err(errno::ENOMEM));
        kassert_eq!(space.inner.lock().stack_committed, committed);
        kassert!(file_vm_leaf(&space, below).is_none());

        kassert_eq!(space.madvise(below, below + PAGE_SIZE, general::MADV_POPULATE_READ as i32), Err(errno::ENOMEM));
        kassert_eq!(space.inner.lock().stack_committed, committed);
        kassert!(file_vm_leaf(&space, below).is_none());

        // Committed reservation pages at or above `stack_committed` still populate.
        kassert_eq!(space.madvise(committed, committed + PAGE_SIZE, general::MADV_POPULATE_WRITE as i32), Ok(()));
        kassert!(file_vm_leaf(&space, committed).is_some());
        kassert_eq!(fault_in_writable(USER_STACK_TOP - PAGE_SIZE), Ok(()));
        kassert!(file_vm_leaf(&space, USER_STACK_TOP - PAGE_SIZE).is_some());
        kassert_eq!(space.inner.lock().stack_committed, committed);

        // Control: an ordinary user copy faults through `#PF` (`StackGrowth::Allow`)
        // and grows the stack down to `below`.
        copy_to_user(below, b"grow").map_err(|_| "user copy growth")?;
        kassert_eq!(space.inner.lock().stack_committed, below);
        Ok(())
    }
);

crate::ktest!(
    fn mremap_moved_stack_preserves_accounting_and_stops_growth() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let (_bottom, committed) = space.install_test_stack(64, 32)?;
        let src = committed;
        let dst = 0x1000_0000;
        let fixed = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED);

        // Populate a committed stack page.
        kassert!(space.handle_page_fault(src, FAULT_USER | FAULT_WRITE).is_resolved());
        let before = space.statm();
        kassert_eq!(before.size, 32);
        kassert_eq!(before.data_stack, 32);

        // An uncommitted source must fail before destroying a live FIXED destination.
        space
            .map_anon_at(MapPlace::Fixed(dst), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "destination")?;
        kassert!(space.handle_page_fault(dst, FAULT_USER | FAULT_WRITE).is_resolved());
        let destination_vma = *space.inner.lock().vmas.find(dst).ok_or("destination VMA")?;
        let destination_leaf = ktest_any_leaf(&space, dst)?;
        kassert_eq!(
            space.mremap(committed - PAGE_SIZE, PAGE_SIZE, PAGE_SIZE, fixed, dst, u64::MAX, VmLimits::UNLIMITED),
            Err(errno::EFAULT)
        );
        kassert_eq!(*space.inner.lock().vmas.find(dst).ok_or("preserved VMA")?, destination_vma);
        kassert_eq!(ktest_any_leaf(&space, dst)?, destination_leaf);
        kassert_eq!(
            space.mremap(committed - 2 * PAGE_SIZE, 2 * PAGE_SIZE, PAGE_SIZE, 0, 0, u64::MAX, VmLimits::UNLIMITED),
            Err(errno::EFAULT)
        );
        space.munmap(dst, PAGE_SIZE).map_err(|_| "unmap destination")?;

        // Move exactly the lowest committed page out of the reservation.
        kassert_eq!(space.mremap(src, PAGE_SIZE, PAGE_SIZE, fixed, dst, u64::MAX, VmLimits::UNLIMITED), Ok(dst));
        kassert_eq!(space.inner.lock().vmas.find(dst).ok_or("moved vma")?.stack, lumen_vm::StackRole::Moved);

        // `statm().size` and `data_stack` are unchanged (moved page charged in full).
        let after = space.statm();
        kassert_eq!(after.size, before.size);
        kassert_eq!(after.data_stack, before.data_stack);

        // An `mmap` that would exceed `RLIMIT_AS` by one page is refused.
        let tight_as = VmLimits { rlimit_as: before.size * PAGE_SIZE, ..VmLimits::UNLIMITED };
        kassert!(matches!(
            space.mmap_anon_with_limits(
                0,
                PAGE_SIZE,
                Prot::READ,
                u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                tight_as,
                MapLock::UNLIMITED,
            ),
            Err(UserVmError::Vm(VmError::NoMem))
        ));

        // Discarding and refaulting the moved page is an ordinary demand fault
        // and does not lower `stack_committed`.
        kassert_eq!(space.madvise(dst, dst + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert!(file_vm_leaf(&space, dst).is_none());
        let tight = StackGrowth::Allow { rlimit_as: space.statm().size * PAGE_SIZE };
        kassert!(space.handle_page_fault_with(dst, FAULT_USER | FAULT_WRITE, tight).is_resolved());
        kassert_eq!(space.madvise(dst, dst + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert_eq!(space.madvise(dst, dst + PAGE_SIZE, general::MADV_POPULATE_WRITE as i32), Ok(()));
        kassert_eq!(space.madvise(dst, dst + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(crate::user::fault_in_writable(dst), Ok(()));
        }
        kassert_eq!(space.inner.lock().stack_committed, committed);
        kassert_eq!(space.statm().size, before.size);

        // `Moved` is not a data mapping: mprotect RO -> RW passes under 0 RLIMIT_DATA.
        let zero_data = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 0, rlimit_data_max: 0 };
        space.mprotect_with_limits(dst, PAGE_SIZE, Prot::READ, zero_data).map_err(|_| "ro")?;
        space.mprotect_with_limits(dst, PAGE_SIZE, RW, zero_data).map_err(|_| "rw")?;
        Ok(())
    }
);

crate::ktest!(
    fn stack_growth_past_a_moved_page_charges_only_the_reservation() {
        use crate::{kassert, kassert_eq};
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let (_bottom, committed) = space.install_test_stack(64, 32)?;
        let fixed = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED);

        // Populate a committed stack page and move it to `committed - 3P`,
        // splitting `[committed - 5P, committed)` into Reservation `[c - 5P, c - 3P)`,
        // Moved `[c - 3P, c - 2P)`, and Reservation `[c - 2P, c)`.
        kassert!(space.handle_page_fault(committed, FAULT_USER | FAULT_WRITE).is_resolved());
        let before = space.statm().size;
        let moved_dst = committed - 3 * PAGE_SIZE;
        kassert_eq!(
            space.mremap(committed, PAGE_SIZE, PAGE_SIZE, fixed, moved_dst, u64::MAX, VmLimits::UNLIMITED),
            Ok(moved_dst)
        );
        kassert_eq!(space.inner.lock().vmas.find(moved_dst).ok_or("moved vma")?.stack, lumen_vm::StackRole::Moved);
        kassert_eq!(space.stack_committed_for_test(), committed);
        kassert_eq!(space.statm().size, before);

        // Faulting at `committed - 5P` grows the stack reservation by 4 pages
        // (2 below + 2 above the moved page; not 5 for the whole span, not 2 for
        // the faulting piece alone, and not 1).
        let target = committed - 5 * PAGE_SIZE;
        let total = before * PAGE_SIZE;

        // Limit one page short of the 4-page growth refuses and leaves `stack_committed` unchanged.
        kassert_eq!(
            space.handle_page_fault_with(
                target,
                FAULT_USER | FAULT_WRITE,
                StackGrowth::Allow { rlimit_as: total + 3 * PAGE_SIZE },
            ),
            FaultResult::Invalid
        );
        kassert_eq!(space.stack_committed_for_test(), committed);
        kassert!(file_vm_leaf(&space, target).is_none());

        // Limit at the exact 4-page growth resolves as `Resolution::Stack`.
        kassert_eq!(
            space.handle_page_fault_with(
                target,
                FAULT_USER | FAULT_WRITE,
                StackGrowth::Allow { rlimit_as: total + 4 * PAGE_SIZE },
            ),
            FaultResult::Resolved(Resolution::Stack)
        );
        kassert_eq!(space.stack_committed_for_test(), target);
        kassert!(file_vm_leaf(&space, target).is_some());
        kassert_eq!(space.statm().size, before + 4);

        // `StackGrowth::Deny` remains refused below the new `stack_committed`.
        kassert_eq!(
            space.handle_page_fault_with(target - PAGE_SIZE, FAULT_USER | FAULT_WRITE, StackGrowth::Deny),
            FaultResult::Invalid
        );
        kassert_eq!(space.stack_committed_for_test(), target);
        Ok(())
    }
);

crate::ktest!(
    fn mremap_fixed_unmap_order_and_dontunmap_rejection() {
        use crate::{kassert, kassert_eq};
        let fixed = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED);
        let a = 0x5200_0000;
        let b = 0x5400_0000;

        // Positive order (before the failure cases): 3P before unmap, 1P afterwards, plus 1P
        // growth fits exactly at 2P. Checking growth before unmap would fail.
        {
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            space
                .map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "source")?;
            space
                .map_anon_at(MapPlace::Fixed(b), 2 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "destination")?;
            kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
            let source = ktest_any_leaf(&space, a)?.phys;
            let tight = VmLimits { rlimit_as: 2 * PAGE_SIZE, ..VmLimits::UNLIMITED };
            kassert_eq!(space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, fixed, b, u64::MAX, tight), Ok(b));
            kassert_eq!(space.statm().size, 2);
            kassert!(!space.contains_vma(a));
            kassert_eq!(ktest_any_leaf(&space, b)?.phys, source);
        }

        // 1. Shrinking across split VMAs (private and shared anonymous):
        //    destination and source tail lose their VMAs/leaves/refs; source head stays.
        for sharing in [Sharing::Private, Sharing::Shared] {
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            space.map_anon_at(MapPlace::Fixed(a), 3 * PAGE_SIZE, RW, sharing, MapLock::UNLIMITED).map_err(|_| "src")?;
            space.map_anon_at(MapPlace::Fixed(b), 2 * PAGE_SIZE, RW, sharing, MapLock::UNLIMITED).map_err(|_| "dst")?;
            for va in [a, a + PAGE_SIZE, a + 2 * PAGE_SIZE, b, b + PAGE_SIZE] {
                kassert!(space.handle_page_fault(va, FAULT_WRITE).is_resolved());
            }
            // Split [a, a + 3P) into [a, a + P) (RW) and [a + P, a + 3P) (R).
            space.mprotect(a + PAGE_SIZE, 2 * PAGE_SIZE, Prot::READ).map_err(|_| "split")?;

            let head0 = ktest_any_leaf(&space, a)?.phys;
            let head1 = ktest_any_leaf(&space, a + PAGE_SIZE)?.phys;
            let tail = ktest_any_leaf(&space, a + 2 * PAGE_SIZE)?.phys;
            let dst0 = ktest_any_leaf(&space, b)?.phys;
            let dst1 = ktest_any_leaf(&space, b + PAGE_SIZE)?.phys;
            let tail_refs_before = frame::user_count(tail);

            kassert_eq!(
                space.mremap(a, 3 * PAGE_SIZE, 2 * PAGE_SIZE, fixed, b, u64::MAX, VmLimits::UNLIMITED),
                Err(errno::EFAULT)
            );
            // Destination is unmapped and its frames dropped their refs.
            kassert!(!space.contains_vma(b));
            kassert!(!space.contains_vma(b + PAGE_SIZE));
            kassert!(file_vm_leaf(&space, b).is_none());
            kassert!(file_vm_leaf(&space, b + PAGE_SIZE).is_none());
            kassert_eq!(frame::user_count(dst0), 0);
            kassert_eq!(frame::user_count(dst1), 0);
            // Source tail is unmapped and dropped one reference.
            kassert!(!space.contains_vma(a + 2 * PAGE_SIZE));
            kassert!(file_vm_leaf(&space, a + 2 * PAGE_SIZE).is_none());
            kassert_eq!(frame::user_count(tail), tail_refs_before - 1);
            // Source head kept its VMAs and leaves.
            kassert!(space.contains_vma(a));
            kassert!(space.contains_vma(a + PAGE_SIZE));
            kassert_eq!(ktest_any_leaf(&space, a)?.phys, head0);
            kassert_eq!(ktest_any_leaf(&space, a + PAGE_SIZE)?.phys, head1);
            space.teardown();
        }

        // 1b. File-backed shared mapping shrinking across split VMAs releases
        //     the tail cache pin and destination leaves while preserving head pins/leaves.
        {
            let vol = ktest_files::TmpfsVolume::new(631, 16 * PAGE_SIZE as usize);
            let file = ktest_files::file(&vol.root, "shrink-across", &vec![0x5au8; 3 * PAGE_SIZE as usize])?;
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            space
                .mmap_file(
                    MapPlace::Fixed(a),
                    3 * PAGE_SIZE,
                    RW,
                    file_vm_open(&file)?,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "file src")?;
            space
                .map_anon_at(MapPlace::Fixed(b), 2 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "dst")?;
            for va in [a, a + PAGE_SIZE, a + 2 * PAGE_SIZE, b, b + PAGE_SIZE] {
                kassert!(space.handle_page_fault(va, FAULT_WRITE).is_resolved());
            }
            space.mprotect(a + PAGE_SIZE, 2 * PAGE_SIZE, Prot::READ).map_err(|_| "split file")?;
            let tail_page = Arc::clone(space.inner.lock().pinned_pages.get(&(a + 2 * PAGE_SIZE)).ok_or("pin")?);
            let tail_refs = Arc::strong_count(&tail_page);
            kassert_eq!(
                space.mremap(a, 3 * PAGE_SIZE, 2 * PAGE_SIZE, fixed, b, u64::MAX, VmLimits::UNLIMITED),
                Err(errno::EFAULT)
            );
            kassert!(file_vm_leaf(&space, b).is_none());
            kassert!(file_vm_leaf(&space, b + PAGE_SIZE).is_none());
            kassert!(file_vm_leaf(&space, a + 2 * PAGE_SIZE).is_none());
            kassert!(!space.inner.lock().pinned_pages.contains_key(&(a + 2 * PAGE_SIZE)));
            kassert_eq!(Arc::strong_count(&tail_page), tail_refs - 1);
            kassert!(file_vm_leaf(&space, a).is_some());
            kassert!(file_vm_leaf(&space, a + PAGE_SIZE).is_some());
            kassert!(space.inner.lock().pinned_pages.contains_key(&a));
            kassert!(space.inner.lock().pinned_pages.contains_key(&(a + PAGE_SIZE)));
            drop(tail_page);
            space.teardown();
        }

        // 2. Fixed growing remap refused for `RLIMIT_AS`: returns -ENOMEM,
        //    destination has no leaves, source is intact.
        {
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            space
                .map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "src")?;
            space
                .map_anon_at(MapPlace::Fixed(b), 2 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "dst")?;
            for va in [a, b, b + PAGE_SIZE] {
                kassert!(space.handle_page_fault(va, FAULT_WRITE).is_resolved());
            }
            let src_frame = ktest_any_leaf(&space, a)?.phys;
            let dst0 = ktest_any_leaf(&space, b)?.phys;
            let dst1 = ktest_any_leaf(&space, b + PAGE_SIZE)?.phys;
            // Post-unmap size is 1P; growth is +1P -> needs 2P, limit is 1P.
            let tight = VmLimits { rlimit_as: PAGE_SIZE, ..VmLimits::UNLIMITED };
            kassert_eq!(space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, fixed, b, u64::MAX, tight), Err(errno::ENOMEM));
            kassert!(!space.contains_vma(b));
            kassert!(!space.contains_vma(b + PAGE_SIZE));
            kassert!(file_vm_leaf(&space, b).is_none());
            kassert!(file_vm_leaf(&space, b + PAGE_SIZE).is_none());
            kassert_eq!(frame::user_count(dst0), 0);
            kassert_eq!(frame::user_count(dst1), 0);
            kassert!(space.contains_vma(a));
            kassert_eq!(ktest_any_leaf(&space, a)?.phys, src_frame);
            kassert_eq!(frame::user_count(src_frame), 1);
            space.teardown();
        }

        // 2b. Failed FIXED growth releases the last writable shared file
        // destination, including its cache pin, open reference and mapper count.
        {
            let vol = ktest_files::TmpfsVolume::new(647, 8 * PAGE_SIZE as usize);
            let file = ktest_files::file(&vol.root, "fixed-destination", &vec![0x63; 2 * PAGE_SIZE as usize])?;
            let counts = page_cache::page_cache_mappers(&*file).ok_or("mappers")?;
            let opens = file.open_count();
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            space
                .map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "source")?;
            space
                .mmap_file(
                    MapPlace::Fixed(b),
                    2 * PAGE_SIZE,
                    RW,
                    file_vm_open(&file)?,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "file destination")?;
            kassert!(space.handle_page_fault(b, FAULT_WRITE).is_resolved());
            kassert_eq!(space.file_page_counts(), (1, 1));
            kassert_eq!(space.mapped_file_count(), 1);
            kassert_eq!(counts.writable_vmas(), 1);
            let pin = Arc::clone(space.inner.lock().pinned_pages.get(&b).ok_or("pin")?);
            let refs = Arc::strong_count(&pin);
            let tight = VmLimits { rlimit_as: PAGE_SIZE, ..VmLimits::UNLIMITED };
            kassert_eq!(space.mremap(a, PAGE_SIZE, 2 * PAGE_SIZE, fixed, b, u64::MAX, tight), Err(errno::ENOMEM));
            kassert!(!space.contains_vma(b));
            kassert!(file_vm_leaf(&space, b).is_none());
            kassert!(file_vm_leaf(&space, b + PAGE_SIZE).is_none());
            kassert_eq!(space.file_page_counts(), (0, 0));
            // Both the leaf pin and WritableMap own an Arc to this cache page.
            kassert_eq!(Arc::strong_count(&pin), refs - 2);
            kassert_eq!(pin.writable_maps(), 0);
            kassert_eq!(space.mapped_file_count(), 0);
            kassert_eq!(counts.writable_vmas(), 0);
            kassert_eq!(file.open_count(), opens);
        }

        // 3. Lumen refuses every MREMAP_DONTUNMAP by decision at flag validation,
        // before lookup. This checks flag rejection, not Linux unmap order:
        // Linux accepts MAYMOVE|DONTUNMAP for this equal-length mapping.
        {
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            space
                .map_anon_at(MapPlace::Fixed(a), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "src")?;
            space
                .map_anon_at(MapPlace::Fixed(b), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
                .map_err(|_| "dst")?;
            kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
            kassert!(space.handle_page_fault(b, FAULT_WRITE).is_resolved());
            let src_frame = ktest_any_leaf(&space, a)?.phys;
            let dst_frame = ktest_any_leaf(&space, b)?.phys;
            let dontunmap = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_DONTUNMAP);
            kassert_eq!(
                space.mremap(a, PAGE_SIZE, PAGE_SIZE, dontunmap, b, u64::MAX, VmLimits::UNLIMITED),
                Err(errno::EINVAL)
            );
            kassert!(space.contains_vma(a));
            kassert!(space.contains_vma(b));
            kassert_eq!(ktest_any_leaf(&space, a)?.phys, src_frame);
            kassert_eq!(ktest_any_leaf(&space, b)?.phys, dst_frame);
            kassert_eq!(frame::user_count(src_frame), 1);
            kassert_eq!(frame::user_count(dst_frame), 1);
            space.teardown();
        }
        Ok(())
    }
);

crate::ktest!(
    fn credentials_file_remove_privs_write_truncate_and_shared_store() {
        use crate::{kassert_eq, linux::process};
        process::in_test_process(|_| {
            file_vm_on_both(653, |dir| {
                let file = ktest_files::file(dir, "setid", &[0; PAGE_SIZE as usize])?;
                let p = process::current_process();
                for privileged in [false, true] {
                    p.update_creds(|_| {
                        let c = if privileged {
                            lumen_cred::Creds::root().setfsuid(1000).1
                        } else {
                            lumen_cred::Creds::sandbox(1000, 1000, 0).map_err(|_| 22u32)?
                        };
                        // fsuid=1000 removes FS caps; restore just FSETID for the control.
                        let c = if privileged {
                            c.capset(1 << lumen_cred::CAP_FSETID, c.caps().permitted, 0).map_err(|_| 22u32)?
                        } else {
                            c
                        };
                        Ok((c, ()))
                    })
                    .map_err(|_| "credentials")?;
                    for operation in 0..3 {
                        file.set_mode(0o6777).map_err(|_| "setid mode")?;
                        match operation {
                            0 => {
                                file.write_at(0, b"w").map_err(|_| "write")?;
                            }
                            1 => {
                                file.truncate(PAGE_SIZE).map_err(|_| "truncate")?;
                            }
                            _ => {
                                let space = Arc::new(AddressSpace::new().map_err(|_| "address space")?);
                                let va = space
                                    .mmap_file(
                                        MapPlace::Hint(None),
                                        PAGE_SIZE,
                                        RW,
                                        file_vm_open(&file)?,
                                        0,
                                        Sharing::Shared,
                                        MapLock::UNLIMITED,
                                    )
                                    .map_err(|_| "shared map")?;
                                let previous = process::current_process().address_space().ok_or("previous mm")?;
                                assert!(previous.add_user());
                                process::replace_current_mm(space.clone());
                                let stored = crate::user::copy_to_user(va, b"s");
                                process::replace_current_mm(previous);
                                stored.map_err(|_| "shared store")?;
                            }
                        }
                        kassert_eq!(
                            file.stat().map_err(|_| "stat")?.mode & 0o6000,
                            if privileged { 0o6000 } else { 0 }
                        );
                        let mut data = [0];
                        file.read_at(0, &mut data).map_err(|_| "read")?;
                        kassert_eq!(data[0], if operation == 2 { b's' } else { b'w' });
                    }
                }
                p.update_creds(|_| Ok((lumen_cred::Creds::root(), ()))).map_err(|_| "restore")?;
                Ok(())
            })
        })?
    }
);

crate::ktest!(
    fn credentials_mount_noexec_and_mapping_write_reference() {
        use crate::{kassert_eq, vfs};
        use lumen_vfs::mount::{MountPolicy, VfsCacheOps};
        let fixture = crate::linux::exec::ExecFixture::new("/tmp/cred-mount", &[0; PAGE_SIZE as usize])?;
        let policy = vfs::tables().mount_policy(fixture.inode.dev_id()).ok_or("mount policy")?;
        struct Restore(Arc<MountPolicy>, u64);
        impl Drop for Restore {
            fn drop(&mut self) {
                self.0.set_flags(self.1).expect("restore mount flags");
            }
        }
        let _restore = Restore(policy.clone(), policy.flags());
        policy.set_flags(MountPolicy::NOEXEC | MountPolicy::NOSUID | MountPolicy::NODEV).map_err(|_| "flags")?;
        let file = crate::linux::process::open_kernel_file(b"/tmp/cred-mount", 0, 0)
            .map_err(|_| "open mount policy fixture")?;
        let location = file.open_guard().path();
        kassert_eq!(
            lumen_vfs::mount::restricted(vfs::tables(), &*fixture.inode, location.as_ref(), MountPolicy::NOSUID)
                .unwrap(),
            true
        );
        kassert_eq!(
            lumen_vfs::mount::restricted(vfs::tables(), &*fixture.inode, location.as_ref(), MountPolicy::NODEV)
                .unwrap(),
            true
        );
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let opened = |flags| {
            let file = crate::linux::process::open_kernel_file(b"/tmp/cred-mount", flags, 0)
                .map_err(|_| "open mounted fixture")?;
            Ok::<_, &'static str>(MappedFile::of(&file, true))
        };
        kassert_eq!(
            space.mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                Prot::READ | Prot::EXEC,
                opened(lumen_vfs::OpenFlags::O_RDWR)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED
            ),
            Err(UserVmError::Permission)
        );
        let read = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                Prot::READ,
                opened(lumen_vfs::OpenFlags::O_RDONLY)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "read mapping")?;
        policy.set_flags(0).map_err(|_| "clear noexec")?;
        kassert_eq!(space.mprotect(read, PAGE_SIZE, Prot::READ | Prot::EXEC), Err(UserVmError::Vm(VmError::Access)));
        // The first map kept a read-only description. A later shared writable
        // map must still pin the mount after its own description has closed.
        let write = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                opened(lumen_vfs::OpenFlags::O_RDWR)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "write mapping")?;
        kassert_eq!(policy.set_flags(MountPolicy::RDONLY), Err(VfsError::Busy));
        space.munmap(write, PAGE_SIZE).map_err(|_| "unmap writer")?;
        kassert_eq!(policy.set_flags(MountPolicy::RDONLY), Ok(()));
        kassert_eq!(vfs::cred::path(&*fixture.inode).readonly(), true);
        space.munmap(read, PAGE_SIZE).map_err(|_| "unmap reader")?;
        Ok(())
    }
);

crate::ktest!(
    fn page_fault_outcomes_are_classified() {
        use crate::kassert_eq;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let unlimited = StackGrowth::Allow { rlimit_as: u64::MAX };

        // 1. Anon: fresh private anonymous mapping fault + shared anonymous fault.
        let anon = space
            .map_anon_at(MapPlace::Hint(None), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "anon")?;
        kassert_eq!(
            space.handle_page_fault_with(anon, FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Anon)
        );
        let shared_anon = space
            .map_anon_at(MapPlace::Hint(None), PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "shared_anon")?;
        kassert_eq!(
            space.handle_page_fault_with(shared_anon, FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Anon)
        );

        // 2. Spurious: re-faulting an already-mapped writable page.
        kassert_eq!(
            space.handle_page_fault_with(anon, FAULT_PRESENT | FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Spurious)
        );

        // 3. Cow: fork_copy makes private leaf read-only; writing splits it.
        let child = space.fork_copy().map_err(|_| "fork_copy")?;
        kassert_eq!(
            child.handle_page_fault_with(anon, FAULT_PRESENT | FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Cow)
        );
        // Parent now holds sole reference (count 1) and promotes in place: still Cow.
        kassert_eq!(
            space.handle_page_fault_with(anon, FAULT_PRESENT | FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Cow)
        );
        child.teardown();

        // 4. File, private-file CoW, not-present private-file write, shared-file
        //    dirty promotion, and Bus: 1-page file mapped as 2 pages.
        let fixture = crate::linux::exec::ExecFixture::new("/tmp/pf-outcomes", &[0x5a; PAGE_SIZE as usize])?;
        let file_va = space
            .mmap_file(
                MapPlace::Hint(None),
                2 * PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap_file")?;
        // Read fault on private file (`map_file_page` read-only cache leaf -> File).
        kassert_eq!(
            space.handle_page_fault_with(file_va, FAULT_USER, unlimited),
            FaultResult::Resolved(Resolution::File)
        );
        // Private store to the present read-only file cache leaf is Cow.
        kassert_eq!(
            space.handle_page_fault_with(file_va, FAULT_PRESENT | FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Cow)
        );
        // Second page is past EOF: BusError -> FaultOutcome::Bus.
        let bus = space.handle_page_fault_with(file_va + PAGE_SIZE, FAULT_USER, unlimited);
        kassert_eq!(bus, FaultResult::BusError);
        kassert_eq!(bus.outcome(), FaultOutcome::Bus);

        // Not-present private-file write (`map_private_copy` -> File).
        let priv_write_va = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap_file private write")?;
        kassert_eq!(
            space.handle_page_fault_with(priv_write_va, FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::File)
        );

        // Shared file read fault (`map_file_page` -> File), then dirty promotion
        // in `store_to_shared_leaf` (`File`), plus direct shared write (`map_file_page` -> File).
        let shared_file_va = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap_file shared")?;
        kassert_eq!(
            space.handle_page_fault_with(shared_file_va, FAULT_USER, unlimited),
            FaultResult::Resolved(Resolution::File)
        );
        kassert_eq!(
            space.handle_page_fault_with(shared_file_va, FAULT_PRESENT | FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::File)
        );
        let shared_write_va = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap_file shared direct write")?;
        kassert_eq!(
            space.handle_page_fault_with(shared_write_va, FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::File)
        );

        // 5. Stack: demand growth below stack_committed.
        let bottom = USER_STACK_TOP - 4 * PAGE_SIZE;
        {
            let mut inner = space.inner.lock();
            inner.vmas.map_stack(bottom, 4 * PAGE_SIZE, RW).map_err(|_| "map_stack")?;
            inner.stack_bottom = bottom;
        }
        let stack_page = USER_STACK_TOP - PAGE_SIZE;
        kassert_eq!(
            space.handle_page_fault_with(stack_page, FAULT_USER | FAULT_WRITE, unlimited),
            FaultResult::Resolved(Resolution::Stack)
        );
        kassert_eq!(FaultResult::Resolved(Resolution::Stack).outcome(), FaultOutcome::Stack);

        // 6. Segv: unmapped address.
        let segv = space.handle_page_fault_with(USER_MIN, FAULT_USER, unlimited);
        kassert_eq!(segv, FaultResult::Invalid);
        kassert_eq!(segv.outcome(), FaultOutcome::Segv);

        // 7. Oom: injected fault failure exhausts both attempts.
        let oom_va = space
            .map_anon_at(MapPlace::Hint(None), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "oom_va")?;
        let _fail = inject_fault_failures(space.root.as_u64(), 3);
        let oom = space.handle_page_fault_with(oom_va, FAULT_USER | FAULT_WRITE, unlimited);
        kassert_eq!(oom, FaultResult::OutOfMemory);
        kassert_eq!(oom.outcome(), FaultOutcome::Oom);
        drop(_fail);

        space.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn snap_gate_fault_retry_and_every_caller_reruns() {
        use crate::user::{copy_from_user, copy_to_user, fault_in_writable};
        use crate::vfs::ext4::ktest_util::mount;
        use crate::{kassert, kassert_eq};
        use linux_raw_sys::general;

        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 225)?;
        let file = m.root.create(b"retry-file", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create")?;
        let buf = alloc::vec![0x5au8; 5 * PAGE_SIZE as usize];
        file.write_at(0, &buf).map_err(|_| "write")?;
        file.sync(false).map_err(|_| "sync")?;

        let gate = Arc::clone(m.fs.gate());
        let mapped = file_vm_open(&file)?;
        let budget = Arc::new(MemBudget::new(655, 7));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let base = space
            .mmap_file(MapPlace::Hint(None), 5 * PAGE_SIZE, RW, mapped, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "mmap_file")?;

        // Deterministic closer: closes the gate, signals ready, and holds it
        // closed until `open_waiters_total` rises past `before` (confirming
        // the faulter genuinely blocked in `wait_open`), then reopens.
        let hold_until_waiter = |gate: &Arc<crate::vfs::snap_gate::SnapGate>| -> Result<
            (crate::vfs::snap_gate::CloserHandle, usize),
            &'static str,
        > {
            let before = gate.open_waiters_total();
            let g = Arc::clone(gate);
            let h = crate::vfs::snap_gate::close_on_thread(gate, "retry-closer", move || {
                g.open_waiters_total() > before
            })?;
            Ok((h, before))
        };

        // 1. Direct handle_page_fault_with returns FaultResult::Retry after dropping
        // Lock 1 and waiting for the gate to reopen; gate is open right after Retry.
        let (h1, before1) = hold_until_waiter(&gate)?;
        let first = space.handle_page_fault_with(base, FAULT_USER, StackGrowth::Deny);
        kassert_eq!(first, FaultResult::Retry);
        kassert!(!gate.is_closed());
        kassert!(gate.open_waiters_total() > before1);
        kassert!(file_vm_leaf(&space, base).is_none());
        h1.finish()?;
        kassert_eq!(
            space.handle_page_fault_with(base, FAULT_USER, StackGrowth::Deny),
            FaultResult::Resolved(Resolution::File)
        );

        // 2. MADV_POPULATE_WRITE retries past FaultResult::Retry and maps writable.
        let va1 = base + PAGE_SIZE;
        let (h2, before2) = hold_until_waiter(&gate)?;
        kassert_eq!(space.madvise(va1, va1 + PAGE_SIZE, general::MADV_POPULATE_WRITE as i32), Ok(()));
        h2.finish()?;
        kassert!(gate.open_waiters_total() > before2);
        kassert!(file_vm_leaf(&space, va1).ok_or("va1 leaf")?.writable);

        // 3. fault_in_writable and kernel user copies (idt.rs #PF arm) retry on Retry.
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let va2 = base + 2 * PAGE_SIZE;
            let (h3, before3) = hold_until_waiter(&gate)?;
            kassert_eq!(fault_in_writable(va2), Ok(()));
            h3.finish()?;
            kassert!(gate.open_waiters_total() > before3);
            kassert!(file_vm_leaf(&space, va2).ok_or("va2 leaf")?.writable);

            let va3 = base + 3 * PAGE_SIZE;
            let (h4, before4) = hold_until_waiter(&gate)?;
            kassert_eq!(copy_to_user(va3, b"snap-retry"), Ok(()));
            h4.finish()?;
            kassert!(gate.open_waiters_total() > before4);
            let mut got = [0u8; 10];
            kassert_eq!(copy_from_user(&mut got, va3), Ok(()));
            kassert_eq!(&got, b"snap-retry");
        }

        // Gate retries preserve the refusal once four leaves and three tables
        // fill the budget. No reservation survives the wait or refused retry.
        kassert_eq!(budget.charged(), 7);
        let va4 = base + 4 * PAGE_SIZE;
        let (h5, before5) = hold_until_waiter(&gate)?;
        kassert_eq!(
            space.handle_page_fault_retrying(va4, FAULT_WRITE, StackGrowth::Deny),
            Ok(RetriedFault::BudgetExceeded)
        );
        h5.finish()?;
        kassert!(gate.open_waiters_total() > before5);
        kassert_eq!(space.madvise(va4, va4 + PAGE_SIZE, general::MADV_POPULATE_WRITE as i32), Err(errno::ENOMEM));
        kassert_eq!(budget.charged(), 7);
        kassert!(file_vm_leaf(&space, va4).is_none());
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn snap_write_protect_shared_mapping_faults_into_new_layer() {
        use crate::blk::SnapDevice;
        use crate::user::copy_to_user;
        use crate::vfs::ext4::Ext4FileSystem;
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, MemBlockDevice};
        use lumen_vfs::{DevId, FileSystem};

        let img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
        base.seed(0, &img);
        let store = Arc::new(MemBlockDevice::new(512, 256 * lumen_snap::SECTORS_PER_BLOCK));
        lumen_snap::format_store(&*store, [0x99; 16], 16).map_err(|_| "format store")?;

        let (snap_dev, _) =
            SnapDevice::open_and_recover(base.clone() as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
                .map_err(|_| "open snap")?;
        let bcache = Arc::new(crate::sync::SleepMutex::new(
            BlockCache::new(snap_dev.clone() as Arc<dyn BlockDevice>, 64).map_err(|_| "bcache")?,
        ));
        let fs = Ext4FileSystem::mount_with_snap(bcache, DevId::makedev(0, 226), false, Some(snap_dev.clone()))
            .map_err(|_| "mount")?;

        let root = fs.root_inode();
        let file = root.create(b"shared", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create")?;
        file.write_at(0, &[b'A'; PAGE_SIZE as usize]).map_err(|_| "write A")?;
        fs.sync().map_err(|_| "sync A")?;

        // Locate the volume block holding the file's data ('AAAA...') on base.
        let base_bytes = base.durable_snapshot();
        let data_vol_blk = (0..256usize)
            .find(|&b| base_bytes[b * PAGE_SIZE as usize..b * PAGE_SIZE as usize + 16] == [b'A'; 16])
            .ok_or("locate data block on base")? as u64;

        // Snapshot 1: freezes base containing 'A'.
        {
            let _closed = fs.close_gate_and_sync().map_err(|_| "close 1")?;
            fs.update_base_marker(Some(snap_dev.store_id())).map_err(|_| "mark base")?;
            snap_dev.take_snapshot("s1", 10).map_err(|_| "snap 1")?;
        }

        // Map shared writable and store 'B' (lands in layer 1).
        let mapped = file_vm_open(&file)?;
        let budget = Arc::new(MemBudget::new(656, 4));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let va = space
            .mmap_file(MapPlace::Hint(None), PAGE_SIZE, RW, mapped, 0, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "mmap")?;
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(copy_to_user(va, b"BBBB"), Ok(()));
        }
        kassert!(file_vm_leaf(&space, va).ok_or("writable leaf")?.writable);

        // Snapshot 2: write-protects the shared leaf, syncs 'B' into layer 1, seals layer 1, opens layer 2.
        {
            let _closed = fs.close_gate_and_sync().map_err(|_| "close 2")?;
            snap_dev.take_snapshot("s2", 20).map_err(|_| "snap 2")?;
        }
        let leaf_after = file_vm_leaf(&space, va).ok_or("ro leaf after snap")?;
        kassert!(!leaf_after.writable);
        kassert_eq!(budget.charged(), 4);
        kassert_eq!(snap_dev.status().open_layer_id, Some(2));
        kassert_eq!(snap_dev.status().open_layer_blocks, 0);

        // Read the file's data block directly through `snap_dev`: layer 1 holds `BBBB`!
        let mut blk_buf = [0u8; PAGE_SIZE as usize];
        snap_dev.read_sectors(data_vol_blk * lumen_snap::SECTORS_PER_BLOCK, &mut blk_buf).map_err(|_| "read blk s2")?;
        kassert_eq!(&blk_buf[..4], b"BBBB");

        // Next store to the shared mapping faults (promoting PTE writable) and lands in new Open layer 2.
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(copy_to_user(va, b"CCCC"), Ok(()));
        }
        kassert!(file_vm_leaf(&space, va).ok_or("re-promoted leaf")?.writable);
        kassert_eq!(budget.charged(), 4);
        {
            let _closed = fs.close_gate_and_sync().map_err(|_| "sync C")?;
        }
        kassert!(snap_dev.status().open_layer_blocks > 0);
        // Reading through `snap_dev` now sees `CCCC` in layer 2, while sealed layer 1
        // in `store` still preserves `BBBB` untouched.
        snap_dev.read_sectors(data_vol_blk * lumen_snap::SECTORS_PER_BLOCK, &mut blk_buf).map_err(|_| "read blk l2")?;
        kassert_eq!(&blk_buf[..4], b"CCCC");
        let store_snap = store.durable_snapshot();
        kassert!(store_snap.windows(4).any(|w| w == b"BBBB"));
        let mut check = [0u8; 4];
        file.read_at(0, &mut check).map_err(|_| "read C")?;
        kassert_eq!(&check, b"CCCC");

        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
crate::ktest!(
    fn snap_undo_unmap_preserves_cow_private_pages_and_unmaps_cache_leaves() {
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        let mut data = alloc::vec![b'A'; 2 * PAGE_SIZE as usize];
        data[PAGE_SIZE as usize..].fill(b'B');
        let fixture = crate::linux::exec::ExecFixture::new("/tmp/n2-undo-unmap", &data)?;
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);

        // Map 2 pages MAP_PRIVATE (page 0 read-only cache leaf, page 1 CoW'd private copy)
        // and 1 page MAP_SHARED (writable cache leaf).
        let priv_va = space
            .mmap_file(
                MapPlace::Hint(None),
                2 * PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap private")?;
        let shared_va = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap shared")?;

        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut buf = [0u8; 4];
            // Page 0 private: read fault -> stays page-cache-backed (`PTE_SHARED`).
            kassert_eq!(copy_from_user(&mut buf, priv_va), Ok(()));
            kassert_eq!(&buf, b"AAAA");
            // Page 1 private: read then write -> CoW'd private anonymous copy.
            kassert_eq!(copy_from_user(&mut buf, priv_va + PAGE_SIZE), Ok(()));
            kassert_eq!(&buf, b"BBBB");
            kassert_eq!(copy_to_user(priv_va + PAGE_SIZE, b"COW!"), Ok(()));
            // Page 0 shared: writable page-cache leaf.
            kassert_eq!(copy_to_user(shared_va, b"SHRD"), Ok(()));
        }

        let priv_p0_before = file_vm_leaf(&space, priv_va).ok_or("priv p0 before")?;
        let priv_p1_before = file_vm_leaf(&space, priv_va + PAGE_SIZE).ok_or("priv p1 before")?;
        let shared_p0_before = file_vm_leaf(&space, shared_va).ok_or("shared p0 before")?;
        kassert!(!priv_p0_before.writable);
        kassert!(priv_p1_before.writable);
        kassert!(shared_p0_before.writable);
        kassert_eq!(space.file_page_counts(), (2, 1));

        // Leaf-selective undo unmap must remove the 2 page-cache leaves and spare the CoW'd page.
        let unmapped = invalidate_file_cache_mappings(&*fixture.inode).map_err(|_| "invalidate cache")?;
        kassert_eq!(unmapped, 2);
        kassert_eq!(space.file_page_counts(), (0, 0));
        kassert!(file_vm_leaf(&space, priv_va).is_none());
        kassert!(file_vm_leaf(&space, shared_va).is_none());

        // The CoW'd private page survived untouched on the exact same physical frame!
        let priv_p1_after = file_vm_leaf(&space, priv_va + PAGE_SIZE).ok_or("CoW page must survive undo unmap")?;
        kassert_eq!(priv_p1_after.phys, priv_p1_before.phys);
        kassert!(priv_p1_after.writable);
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut buf = [0u8; 4];
            kassert_eq!(copy_from_user(&mut buf, priv_va + PAGE_SIZE), Ok(()));
            kassert_eq!(&buf, b"COW!");
        }

        space.teardown();
        Ok(())
    }
);

/// Non-blocking snap-gate entry under Lock 1 for a file-backed fault (#655).
fn try_enter_file_gate(
    inner: &AddressSpaceInner,
    file_id: u64,
    wait_gate: &mut Option<Arc<crate::vfs::snap_gate::SnapGate>>,
) -> Option<Option<crate::vfs::snap_gate::GateGuard>> {
    let file = inner.mapped_files.get(&file_id).expect("a mapped file stays in mapped_files while a VMA maps it");
    let Some(gate) = crate::vfs::ext4::snap_gate_of(file.inode().as_ref()) else {
        return Some(None);
    };
    match gate.try_enter() {
        Some(guard) => Some(Some(guard)),
        None => {
            *wait_gate = Some(gate);
            None
        }
    }
}

/// Lock 1 may acquire inode locks 4–8; complete privilege removal before a writable PTE.
fn prepare_shared_write(inner: &AddressSpaceInner, id: u64) -> Result<(), lumen_vfs::VfsError> {
    crate::vfs::cred::remove_privs(inner.mapped_files.get(&id).expect("mapped file").guard().inode().as_ref())
}

crate::ktest!(
    fn sandbox_budget_balances_fork_unmap_and_exit() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(657, 64));
        let parent = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let a = parent
            .map_anon_at(MapPlace::Hint(None), 2 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "anon")?;
        for va in [a, a + PAGE_SIZE] {
            kassert!(parent.handle_page_fault(va, FAULT_WRITE).is_resolved());
        }
        let parent_charge = 2 + parent.vm_status().page_table_bytes / PAGE_SIZE;
        kassert_eq!(budget.charged(), parent_charge);
        let child = parent.fork_copy().map_err(|_| "fork")?;
        kassert!(Arc::ptr_eq(child.budget().ok_or("child budget")?, &budget));
        let child_charge = 2 + child.vm_status().page_table_bytes / PAGE_SIZE;
        kassert_eq!(budget.charged(), parent_charge + child_charge);
        // A CoW replacement reserves its new leaf, then uncharges the old one.
        kassert!(child.handle_page_fault(a, FAULT_PRESENT | FAULT_WRITE).is_resolved());
        kassert_eq!(budget.charged(), parent_charge + child_charge);
        child.munmap(a, 2 * PAGE_SIZE).map_err(|_| "unmap")?;
        kassert_eq!(budget.charged(), parent_charge + child_charge - 2);
        child.teardown();
        kassert_eq!(budget.charged(), parent_charge);
        parent.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_refusal_and_spurious_fault_do_not_take_frames() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(658, 4));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let a = space
            .map_anon_at(MapPlace::Hint(None), 2 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "anon")?;
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        kassert_eq!(budget.charged(), 4);
        let low_water = frame::LowWaterGuard::reset();
        let before = frame::free_frames();
        kassert_eq!(space.handle_page_fault(a + PAGE_SIZE, FAULT_WRITE), FaultResult::BudgetExceeded);
        kassert_eq!(frame::free_frames(), before);
        // An allocate-then-refund implementation also restores free_frames,
        // but would lower the allocator's watermark and fail this assertion.
        kassert_eq!(frame::counts().min_free, before);
        drop(low_water);
        kassert_eq!(budget.charged(), 4);
        kassert!(file_vm_leaf(&space, a + PAGE_SIZE).is_none());
        // The competing fault already installed the leaf: no reservation is
        // needed on the now-spurious path, even with the budget exhausted.
        kassert_eq!(
            space.handle_page_fault(a, FAULT_PRESENT | FAULT_WRITE),
            FaultResult::Resolved(Resolution::Spurious)
        );
        kassert_eq!(budget.charged(), 4);
        kassert!(space.fork_copy().is_err());
        kassert_eq!(budget.charged(), 4);
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_unused_fault_reservation_is_refunded() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(659, 32));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let a = space
            .map_anon_at(MapPlace::Hint(None), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "anon")?;
        let before = budget.charged();
        let token = space.reserve(1).map_err(|_| "reservation")?;
        // Model a competing winner while this token is outstanding. Lock 1
        // serializes actual installs; a retry sees Spurious and drops its token.
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        let installed = 1 + space.vm_status().page_table_bytes / PAGE_SIZE;
        kassert_eq!(budget.charged(), before + installed + 1);
        kassert!(space.handle_page_fault(a, FAULT_PRESENT | FAULT_WRITE).is_resolved());
        drop(token);
        kassert_eq!(budget.charged(), before + installed);
        drop(space);
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_file_fault_and_mremap_balance() {
        use crate::{kassert, kassert_eq};
        let fixture = crate::linux::exec::ExecFixture::new("/tmp/s3-budget-file", &[0x5a; PAGE_SIZE as usize])?;
        let budget = Arc::new(MemBudget::new(665, 64));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let a = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "file map")?;
        kassert_eq!(budget.charged(), 0);
        kassert!(space.handle_page_fault(a, FAULT_USER).is_resolved());
        kassert_eq!(budget.charged(), 1 + space.table_pages());
        kassert!(space.handle_page_fault(a, FAULT_PRESENT | FAULT_USER | FAULT_WRITE).is_resolved());
        kassert_eq!(budget.charged(), 1 + space.table_pages());
        let b = 0x1000_0000;
        kassert_eq!(
            space.mremap(
                a,
                PAGE_SIZE,
                PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                b,
                u64::MAX,
                VmLimits::UNLIMITED
            ),
            Ok(b)
        );
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert!(file_vm_leaf(&space, b).is_some());
        kassert_eq!(budget.charged(), 1 + space.table_pages());
        space.munmap(b, PAGE_SIZE).map_err(|_| "unmap")?;
        kassert_eq!(budget.charged(), space.table_pages());
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_full_preserves_invalid_and_bus_faults() {
        use crate::{kassert, kassert_eq};
        let fixture = crate::linux::exec::ExecFixture::new("/tmp/s3-invalid-file", &[1; PAGE_SIZE as usize])?;
        let budget = Arc::new(MemBudget::new(671, 32));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let (_, committed) = space.install_test_stack(8, 2)?;
        let file = space
            .mmap_file(
                MapPlace::Hint(None),
                2 * PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "file")?;
        let shared = space
            .map_anon_at(MapPlace::FixedNoReplace(0x6700_0000), PAGE_SIZE, RW, Sharing::Shared, MapLock::UNLIMITED)
            .map_err(|_| "shmem")?;
        space
            .mremap(shared, PAGE_SIZE, 2 * PAGE_SIZE, 0, 0, u64::MAX, VmLimits::UNLIMITED)
            .map_err(|_| "grow shmem")?;
        let held = budget.try_charge(budget.limit_pages - budget.charged()).map_err(|_| "fill")?;
        kassert_eq!(
            space.handle_page_fault_with(committed - PAGE_SIZE, FAULT_WRITE, StackGrowth::Deny),
            FaultResult::Invalid
        );
        kassert_eq!(
            space.handle_page_fault_with(committed - PAGE_SIZE, FAULT_WRITE, StackGrowth::Allow { rlimit_as: 0 }),
            FaultResult::Invalid
        );
        kassert_eq!(space.handle_page_fault(file + PAGE_SIZE, FAULT_WRITE), FaultResult::BusError);
        kassert_eq!(space.handle_page_fault(shared + PAGE_SIZE, FAULT_WRITE), FaultResult::BusError);
        kassert_eq!(budget.charged(), budget.limit_pages);
        kassert!(!budget.pending());
        kassert!(!space.oom.is_victim());
        drop(held);
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_mremap_moves_without_double_charge() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(671, 8));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let a = 0x6700_0000;
        let b = a + 8 * PAGE_SIZE;
        space.map_eager_with_bytes(a, 4 * PAGE_SIZE, RW, b"move").map_err(|_| "map")?;
        kassert_eq!(budget.charged(), 7);
        let fixed = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED);
        kassert_eq!(space.mremap(a, 4 * PAGE_SIZE, 4 * PAGE_SIZE, fixed, b, u64::MAX, VmLimits::UNLIMITED), Ok(b));
        kassert_eq!(budget.charged(), 7);
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert!(file_vm_leaf(&space, b).is_some());
        // Destination stays intact when growth cannot reserve before FIXED unmap.
        space.map_eager_with_bytes(a, PAGE_SIZE, RW, b"keep").map_err(|_| "destination")?;
        let saved = file_vm_leaf(&space, a).ok_or("destination leaf")?.phys;
        kassert_eq!(
            space.mremap(b, 4 * PAGE_SIZE, 6 * PAGE_SIZE, fixed, a, u64::MAX, VmLimits::UNLIMITED),
            Err(errno::ENOMEM)
        );
        kassert_eq!(file_vm_leaf(&space, a).ok_or("preserved")?.phys, saved);
        kassert_eq!(budget.charged(), 8);
        space.munmap(a, PAGE_SIZE).map_err(|_| "unmap")?;
        kassert_eq!(space.mremap(b, 4 * PAGE_SIZE, 5 * PAGE_SIZE, 0, 0, u64::MAX, VmLimits::UNLIMITED), Ok(b));
        kassert!(space.handle_page_fault(b + 4 * PAGE_SIZE, FAULT_WRITE).is_resolved());
        kassert_eq!(budget.charged(), 8);
        kassert_eq!(space.mremap(b, 5 * PAGE_SIZE, 3 * PAGE_SIZE, 0, 0, u64::MAX, VmLimits::UNLIMITED), Ok(b));
        kassert_eq!(budget.charged(), 6);
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_exact_fit_fork_and_shared_anon_population() {
        use crate::{kassert, kassert_eq};
        for shared in [false, true] {
            let budget = Arc::new(MemBudget::new(671, 14));
            let parent = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "parent")?);
            let a = parent
                .map_anon_at(
                    MapPlace::FixedNoReplace(0x6700_0000),
                    4 * PAGE_SIZE,
                    RW,
                    if shared { Sharing::Shared } else { Sharing::Private },
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "map")?;
            // Leave three shared pages missing: fork must populate and charge
            // them in the parent before it charges the child's inherited leaves.
            for i in 0..if shared { 1 } else { 4 } {
                kassert!(parent.handle_page_fault(a + i * PAGE_SIZE, FAULT_WRITE).is_resolved());
            }
            let child = parent.fork_copy().map_err(|_| "exact fit fork")?;
            kassert_eq!(budget.charged(), 14);
            kassert_eq!(parent.rss_pages(), 4);
            kassert_eq!(child.rss_pages(), 4);
            kassert!(child.handle_page_fault(a, FAULT_WRITE).is_resolved());
            kassert!(parent.handle_page_fault(a + PAGE_SIZE, FAULT_WRITE).is_resolved());
            kassert_eq!(budget.charged(), 14);
            kassert!(!child.oom.is_victim() && !parent.oom.is_victim());
            child.teardown();
            parent.teardown();
            kassert_eq!(budget.charged(), 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_budget_populate_usercopy_shared_file_and_injected_failure() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(671, 128));
        let space = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?);
        let flags = u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS | general::MAP_POPULATE);
        let a = space.mmap_anon(0, PAGE_SIZE, RW, flags, MapLock::UNLIMITED).map_err(|_| "populate")?;
        // MAP_POPULATE is advisory and mlock is accounting-only in the
        // M7/M10 design. Neither reserves resident pages before the fault.
        kassert!(file_vm_leaf(&space, a).is_none());
        kassert_eq!(budget.charged(), 0);
        kassert!(space.handle_page_fault(a, FAULT_WRITE).is_resolved());
        let b = space
            .map_anon_at(MapPlace::Hint(None), 3 * PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "lazy")?;
        let before_lock = budget.charged();
        space.mlock(b, PAGE_SIZE, true, u64::MAX).map_err(|_| "mlock")?;
        kassert_eq!(budget.charged(), before_lock);
        kassert!(space.handle_page_fault(b, FAULT_WRITE).is_resolved());
        space.madvise(b + PAGE_SIZE, b + 2 * PAGE_SIZE, general::MADV_POPULATE_WRITE as i32).map_err(|_| "madvise")?;
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            kassert_eq!(crate::user::fault_in_writable(b + 2 * PAGE_SIZE), Ok(()));
        }
        kassert_eq!(space.rss_pages(), 4);
        kassert_eq!(budget.charged(), space.rss_pages() + space.table_pages());
        let fixture = crate::linux::exec::ExecFixture::new("/tmp/s3-shared-budget", &[1; PAGE_SIZE as usize])?;
        let f = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE,
                RW,
                file_vm_open(&fixture.inode)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "file")?;
        kassert!(space.handle_page_fault(f, FAULT_WRITE).is_resolved());
        kassert_eq!(budget.charged(), space.rss_pages() + space.table_pages());
        let lazy = space
            .map_anon_at(MapPlace::Hint(None), PAGE_SIZE, RW, Sharing::Private, MapLock::UNLIMITED)
            .map_err(|_| "failure map")?;
        let before = budget.charged();
        let fail = inject_fault_failures(space.root().as_u64(), 2);
        kassert_eq!(space.handle_page_fault(lazy, FAULT_WRITE), FaultResult::OutOfMemory);
        kassert_eq!(budget.charged(), before);
        drop(fail);
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
static REMAP_LEAF_FAILURE: crate::sync::SpinLock<Option<(u64, usize)>> = crate::sync::SpinLock::new(None);
fn remap_leaf_failure(_root: PhysFrame) -> bool {
    #[cfg(feature = "ktest")]
    if let Some((root, remaining)) = REMAP_LEAF_FAILURE.lock().as_mut()
        && *root == _root.as_u64()
    {
        if *remaining == 0 {
            return true;
        }
        *remaining -= 1;
    }
    false
}
crate::ktest!(
    fn sandbox_budget_partial_mremap_rollback_preserves_source() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(657, 7));
        let space = AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "space")?;
        let a = 0x6700_0000;
        let b = a + 16 * PAGE_SIZE;
        space.map_eager_with_bytes(a, 4 * PAGE_SIZE, RW, b"source").map_err(|_| "source")?;
        let before = budget.charged();
        let old = [0, 1, 2, 3].map(|i| file_vm_leaf(&space, a + i * PAGE_SIZE).unwrap().phys);
        *REMAP_LEAF_FAILURE.lock() = Some((space.root().as_u64(), 2));
        let result = space.mremap(
            a,
            4 * PAGE_SIZE,
            4 * PAGE_SIZE,
            u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
            b,
            u64::MAX,
            VmLimits::UNLIMITED,
        );
        let seam = REMAP_LEAF_FAILURE.lock().take();
        kassert_eq!(result, Err(crate::linux::errno::ENOMEM));
        kassert_eq!(seam, Some((space.root().as_u64(), 0)));
        kassert_eq!(budget.charged(), before);
        kassert_eq!(space.rss_pages(), 4);
        for i in 0..4 {
            kassert_eq!(file_vm_leaf(&space, a + i * PAGE_SIZE).ok_or("source")?.phys, old[i as usize]);
            kassert!(file_vm_leaf(&space, b + i * PAGE_SIZE).is_none());
        }
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

/// The image and its read-only data page share permanent counted frames (#718).
pub(crate) static VDSO_IMAGE: &[u8] = include_bytes!(env!("LUMEN_VDSO"));
pub(crate) const VDSO_PAGES: usize = VDSO_IMAGE.len().div_ceil(PAGE_SIZE as usize);
pub(crate) const VDSO_BASE: u64 = MMAP_TOP - (1 + VDSO_PAGES as u64) * PAGE_SIZE;
pub(crate) const VVAR_BASE: u64 = VDSO_BASE - PAGE_SIZE;
static SPECIAL_FRAMES: SpinLock<[Option<frame::UserFrame>; 3]> = SpinLock::new([const { None }; 3]);
static VVAR_PTR: AtomicU64 = AtomicU64::new(0);

/// Allocate the permanent, zero-padded image and data pages once at boot.
pub(crate) fn init_vdso() {
    const { assert!(VDSO_PAGES > 0 && VDSO_PAGES <= 2) };
    let mut frames = SPECIAL_FRAMES.lock();
    assert!(frames[0].is_none());
    let pages = if cfg!(feature = "ktest") { 2 } else { VDSO_PAGES };
    for i in 0..=pages {
        let page = frame::alloc_user().expect("vDSO frame");
        let ptr = super::phys_to_virt(page.frame().start()).as_mut_ptr::<u8>();
        if i == 0 {
            // SAFETY: this freshly zeroed frame is exclusively owned here,
            // aligned for VvarData, and its counted reference is kept forever.
            unsafe {
                ptr.cast::<lumen_time::VvarData>().write(lumen_time::VvarData::new());
            }
            VVAR_PTR.store(ptr as u64, Ordering::Release);
        } else if (i - 1) * (PAGE_SIZE as usize) < VDSO_IMAGE.len() {
            let start = (i - 1) * PAGE_SIZE as usize;
            let bytes = &VDSO_IMAGE[start..VDSO_IMAGE.len().min(start + PAGE_SIZE as usize)];
            // SAFETY: the new frame is exclusively owned, the copy is bounded
            // to one page, and the embedded image does not overlap it.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
            }
        }
        frames[i] = Some(page);
    }
}

/// The permanent data page, initialized before clock publication.
pub(crate) fn vvar() -> &'static lumen_time::VvarData {
    let ptr = VVAR_PTR.load(Ordering::Acquire);
    assert_ne!(ptr, 0, "vvar before initialization");
    // SAFETY: init_vdso published an initialized structure in a permanent frame;
    // all subsequent accesses to its fields are atomic.
    unsafe { &*(ptr as *const lumen_time::VvarData) }
}

impl AddressSpace {
    /// Map one special leaf under Lock 1, taking a counted reference.
    fn map_special(&self, vma: &Vma, va: VirtAddr) -> Result<(), UserVmError> {
        let Backing::Special { kind, offset } = vma.backing else {
            return Err(UserVmError::InvalidArg);
        };
        let index = ((va.as_u64() - vma.start + offset) / PAGE_SIZE) as usize + usize::from(kind == SpecialKind::Vdso);
        let page = {
            let frames = SPECIAL_FRAMES.lock();
            let frame = frames.get(index).and_then(Option::as_ref).ok_or(UserVmError::InvalidArg)?;
            // SAFETY: the permanent reference is protected by the frames lock.
            // Special VMAs can never be writable.
            unsafe { frame::UserFrame::share_leaf(frame.frame()) }.ok_or(UserVmError::InvalidArg)?
        };
        let mut reservation = self.reserve(1).map_err(map_error_vm)?;
        // SAFETY: caller holds Lock 1, the leaf is absent, and the counted
        // reference owns immutable special storage with the VMA's permissions.
        unsafe { map_user_frame(self, va, page, prot_to_attrs(vma.prot), &mut reservation) }.map_err(map_error_vm)
    }
}

#[cfg(feature = "ktest")]
pub(crate) fn test_vdso_mappings_and_lifetime() -> crate::ktest::TestResult {
    use crate::user::copy_from_user;
    use crate::{kassert, kassert_eq};
    let clash = [MappedRange { start: VVAR_BASE, end: MMAP_TOP, perm: Perm::RX }];
    kassert_eq!(check_layout(&clash, &[], USER_STACK_BOTTOM, true), Err(UserVmError::Layout(LayoutClash::VdsoOverlap)));
    kassert_eq!(check_layout(&[], &clash, USER_STACK_BOTTOM, true), Err(UserVmError::Layout(LayoutClash::VdsoOverlap)));
    kassert_eq!(check_layout(&clash, &[], USER_STACK_BOTTOM, false), Ok(()));
    let clash = [MappedRange { start: VDSO_BASE, end: VDSO_BASE + PAGE_SIZE, perm: Perm::RX }];
    kassert_eq!(check_layout(&clash, &[], USER_STACK_BOTTOM, true), Err(UserVmError::Layout(LayoutClash::VdsoOverlap)));
    kassert_eq!(check_layout(&[], &clash, USER_STACK_BOTTOM, true), Err(UserVmError::Layout(LayoutClash::VdsoOverlap)));
    let frames = {
        let storage = SPECIAL_FRAMES.lock();
        core::array::from_fn::<_, 3, _>(|i| storage[i].as_ref().unwrap().frame())
    };
    let counts = frames.map(frame::user_count);
    let bytes = frames.map(|f| {
        // SAFETY: the permanent frames remain live, and only atomic fields of
        // vvar were written during boot, before any ktest starts.
        unsafe { core::slice::from_raw_parts(super::phys_to_virt(f.start()).as_ptr::<u8>(), PAGE_SIZE as usize) }
            .to_vec()
    });
    kassert!(bytes[0][core::mem::size_of::<lumen_time::VvarData>()..].iter().all(|&b| b == 0));
    let last = VDSO_PAGES;
    let used = VDSO_IMAGE.len() - (last - 1) * PAGE_SIZE as usize;
    kassert!(bytes[last][used..].iter().all(|&b| b == 0));
    let elf = build_relro_test_elf();
    let plan = LoadedElf::parse(&elf).map_err(|_| "ELF")?;
    let source = ImageSource::Bytes(alloc::borrow::Cow::Borrowed(&elf));
    let (space, prog) = AddressSpace::from_images_with_stack(
        ElfImage { plan: &plan, source: &source, file: None },
        None,
        &[],
        &[],
        b"vdso",
        [0; 16],
        lumen_vm::StackSize::DEFAULT,
        u64::MAX,
        None,
        true,
    )
    .map_err(|_| "vDSO load")?;
    let parent = Arc::new(space);
    {
        let _active = crate::sched::UserSpaceGuard::enter(parent.clone());
        let mut aux = [0u8; 16];
        kassert_eq!(copy_from_user(&mut aux, prog.aux_start(0, 0)), Ok(()));
        kassert_eq!(u64::from_le_bytes(aux[..8].try_into().unwrap()), lumen_elf::stack::AT_SYSINFO_EHDR);
        kassert_eq!(u64::from_le_bytes(aux[8..].try_into().unwrap()), VDSO_BASE);
        kassert!(crate::user::copy_to_user(VVAR_BASE, &[1]).is_err());
        kassert!(crate::user::copy_to_user(VDSO_BASE, &[1]).is_err());
        kassert_eq!(parent.madvise(VVAR_BASE, VVAR_BASE + PAGE_SIZE, general::MADV_DOFORK as i32), Err(errno::EINVAL));
        // [vvar] and [vdso] only: the page below MMAP_TOP is unmapped, and mlock over a hole is ENOMEM.
        let special_len = VDSO_BASE + VDSO_PAGES as u64 * PAGE_SIZE - VVAR_BASE;
        kassert_eq!(parent.mlock(VVAR_BASE, special_len, true, special_len - 1), Err(errno::ENOMEM));
        kassert_eq!(parent.mlock(VVAR_BASE, special_len, true, special_len), Ok(()));
        kassert_eq!(parent.vm_status().locked_bytes, 0);
        let ordinary_bytes = parent
            .inner
            .lock()
            .vmas
            .iter()
            .filter(|v| !matches!(v.backing, Backing::Special { .. }))
            .map(Vma::len)
            .sum::<u64>();
        kassert_eq!(parent.mlockall(true, false, ordinary_bytes), Err(errno::ENOMEM));
        kassert_eq!(parent.vm_status().locked_bytes, 0);
        kassert_eq!(parent.mlockall(true, false, ordinary_bytes + special_len), Ok(()));
        kassert_eq!(parent.vm_status().locked_bytes, ordinary_bytes);
        for addr in [VVAR_BASE, VDSO_BASE] {
            kassert!(!parent.inner.lock().vmas.find(addr).unwrap().flags.contains(VmaFlags::LOCKED));
        }
        kassert_eq!(parent.madvise(VDSO_BASE, VDSO_BASE + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert!(parent.handle_page_fault(VDSO_BASE, 0).is_resolved());
        parent.munlockall();
        let maps = parent.format_maps_text();
        kassert!(maps.lines().any(|l| l.contains("r-xp") && l.ends_with("[vdso]")));
        kassert!(maps.lines().any(|l| l.contains("r--p") && l.ends_with("[vvar]")));
        for (addr, attrs) in [(VVAR_BASE, (false, false)), (VDSO_BASE, (false, true))] {
            let WalkEnd::Mapped(m) = paging::walk_user(parent.root, VirtAddr::new(addr).unwrap()).end() else {
                return Err("missing special leaf");
            };
            kassert!(m.user && !m.shared);
            kassert_eq!((m.writable, m.executable), attrs);
            kassert_eq!(parent.mprotect(addr, PAGE_SIZE, Prot::WRITE), Err(UserVmError::Vm(VmError::Access)));
            kassert_eq!(
                parent.mremap(addr, PAGE_SIZE, PAGE_SIZE, 0, 0, u64::MAX, VmLimits::UNLIMITED),
                Err(errno::EINVAL)
            );
        }
        kassert_eq!(parent.mprotect(VVAR_BASE, PAGE_SIZE, Prot::EXEC), Err(UserVmError::Vm(VmError::Access)));
        kassert_eq!(
            parent.madvise(VVAR_BASE, VVAR_BASE + PAGE_SIZE, general::MADV_DONTNEED as i32),
            Err(errno::EINVAL)
        );
        let child = parent.fork_copy().map_err(|_| "fork")?;
        for i in 0..=VDSO_PAGES {
            kassert_eq!(frame::user_count(frames[i]), counts[i] + 2);
        }
        child.teardown();
        drop(child);
        kassert_eq!(parent.madvise(VVAR_BASE, VVAR_BASE + PAGE_SIZE, general::MADV_DONTFORK as i32), Ok(()));
        kassert_eq!(parent.madvise(VVAR_BASE, VVAR_BASE + PAGE_SIZE, general::MADV_DOFORK as i32), Err(errno::EINVAL));
        kassert_eq!(parent.madvise(VDSO_BASE, VDSO_BASE + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert_eq!(frame::user_count(frames[1]), counts[1]);
        kassert!(parent.handle_page_fault(VDSO_BASE, 0).is_resolved());
        let mut header = [0u8; 4];
        kassert_eq!(copy_from_user(&mut header, VDSO_BASE), Ok(()));
        kassert_eq!(&header, b"\x7fELF");
        // A synthetic two-page special VMA exercises split offsets even when
        // the optimized production image fits on a single page. The ktest
        // build reserves an additional zero frame for this case only.
        const SYNTH: u64 = 0x6600_0000;
        {
            let mut inner = parent.inner.lock();
            inner
                .vmas
                .map(
                    MapPlace::FixedNoReplace(SYNTH),
                    2 * PAGE_SIZE,
                    Prot::READ,
                    Backing::Special { kind: SpecialKind::Vdso, offset: 0 },
                )
                .map_err(|_| "synthetic mapping")?;
        }
        kassert!(parent.handle_page_fault(SYNTH + PAGE_SIZE, 0).is_resolved());
        parent.munmap(SYNTH, PAGE_SIZE).map_err(|_| "split")?;
        parent
            .madvise(SYNTH + PAGE_SIZE, SYNTH + 2 * PAGE_SIZE, general::MADV_DONTNEED as i32)
            .map_err(|_| "discard split")?;
        kassert!(parent.handle_page_fault(SYNTH + PAGE_SIZE, 0).is_resolved());
        let WalkEnd::Mapped(m) = paging::walk_user(parent.root, VirtAddr::new(SYNTH + PAGE_SIZE).unwrap()).end() else {
            return Err("refault split");
        };
        kassert_eq!(m.phys, frames[2]);
        parent.munmap(SYNTH + PAGE_SIZE, PAGE_SIZE).map_err(|_| "unmap split")?;
        parent.munmap(VDSO_BASE, VDSO_PAGES as u64 * PAGE_SIZE).map_err(|_| "unmap image")?;
    }
    parent.teardown();
    drop(parent);
    for i in 0..3 {
        kassert_eq!(frame::user_count(frames[i]), counts[i]);
        // SAFETY: permanent frames, no writer after boot, as for the snapshot above.
        let after = unsafe {
            core::slice::from_raw_parts(super::phys_to_virt(frames[i].start()).as_ptr::<u8>(), PAGE_SIZE as usize)
        };
        kassert_eq!(after, bytes[i].as_slice());
    }
    Ok(())
}

crate::ktest!(
    fn set_exec_ids_rejects_bad_auxv_without_writes() {
        use crate::kassert_eq;
        use lumen_elf::stack::{AT_EGID, AT_EUID, AT_GID, AT_NULL, AT_SECURE, AT_UID};
        let elf = build_relro_test_elf();
        let (space, program) = AddressSpace::from_elf(&elf, &[], &[], b"auxv", [0; 16]).map_err(|_| "ELF")?;
        let result = lumen_cred::ExecResult {
            creds: lumen_cred::Creds::root(),
            secure: true,
            dumpable: true,
            clear_pdeathsig: false,
        };
        let at = program.rsp - 2048;
        for bad in 0..3 {
            let mut bytes = [0xa5u8; 64 * 16];
            let keys: &[u64] = if bad == 0 {
                &[AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE, AT_UID, AT_NULL]
            } else {
                &[AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE, AT_NULL]
            };
            for (i, &key) in keys.iter().enumerate() {
                let key = match (bad, i) {
                    (1, 4) => 0x1234,
                    (2, 5) => 0x1234,
                    _ => key,
                };
                bytes[i * 16..i * 16 + 8].copy_from_slice(&key.to_ne_bytes());
            }
            {
                let _inner = space.inner.lock();
                space.write_mapped_bytes_locked(at, &bytes).map_err(|_| "write auxv")?;
            }
            kassert_eq!(space.set_exec_ids(at, &result), Err(UserVmError::InvalidArg));
            let mut after = [0u8; 64 * 16];
            {
                let _inner = space.inner.lock();
                space.read_mapped_bytes_locked(at, &mut after).map_err(|_| "read auxv")?;
            }
            kassert_eq!(after, bytes);
        }
        Ok(())
    }
);

crate::ktest!(
    fn vdso_refault_exhausted_budget_returns_enomem() {
        use crate::{kassert, kassert_eq};
        let budget = Arc::new(MemBudget::new(721, 1024));
        let elf = build_relro_test_elf();
        let plan = LoadedElf::parse(&elf).map_err(|_| "ELF")?;
        let source = ImageSource::Bytes(alloc::borrow::Cow::Borrowed(&elf));
        let (space, _) = AddressSpace::from_images_with_stack(
            ElfImage { plan: &plan, source: &source, file: None },
            None,
            &[],
            &[],
            b"vdso-budget",
            [0; 16],
            lumen_vm::StackSize::DEFAULT,
            u64::MAX,
            Some(budget.clone()),
            true,
        )
        .map_err(|_| "budgeted vDSO load")?;
        // Model other users of the same sandbox budget holding all remaining pages.
        let held = budget.try_charge(budget.limit_pages - budget.charged()).map_err(|_| "exhaust budget")?;
        kassert_eq!(budget.charged(), budget.limit_pages);
        kassert_eq!(space.madvise(VDSO_BASE, VDSO_BASE + PAGE_SIZE, general::MADV_DONTNEED as i32), Ok(()));
        kassert!(file_vm_leaf(&space, VDSO_BASE).is_none());
        // Discard refunds its leaf; another reservation consumes that credit before refault.
        let refunded = budget.try_charge(budget.limit_pages - budget.charged()).map_err(|_| "consume refund")?;
        let low_water = frame::LowWaterGuard::reset();
        let before = frame::free_frames();
        kassert_eq!(space.handle_page_fault(VDSO_BASE, 0), FaultResult::BudgetExceeded);
        kassert_eq!(
            space.madvise(VDSO_BASE, VDSO_BASE + PAGE_SIZE, general::MADV_POPULATE_READ as i32),
            Err(errno::ENOMEM)
        );
        kassert_eq!(budget.charged(), budget.limit_pages);
        kassert_eq!(frame::free_frames(), before);
        kassert_eq!(frame::counts().min_free, before);
        kassert!(file_vm_leaf(&space, VDSO_BASE).is_none());
        drop(low_water);
        drop(refunded);
        drop(held);
        kassert!(space.handle_page_fault(VDSO_BASE, 0).is_resolved());
        space.teardown();
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
pub(crate) use device_ktest_helpers::reserve_test_bar;

#[cfg(feature = "ktest")]
mod device_ktest_helpers {
    use super::*;

    // Tests run serially and need at most one live BAR. Take the run out of
    // the slot while in use so cache switches can yield without the lock.
    static FREE_BAR: SpinLock<Result<Option<PhysFrame>, &'static str>> = SpinLock::new(Err("test BAR not reserved"));

    /// Called once before any ktest can fragment the frame allocator.
    pub(crate) fn reserve_test_bar() {
        *FREE_BAR.lock() = frame::alloc_contiguous(paging::TEST_BAR_FRAMES, paging::TEST_BAR_FRAMES)
            .map(Some)
            .ok_or("cannot reserve aligned 2 MiB test BAR");
    }

    /// A RAM-backed device. A BAR owns a full aligned HHDM leaf, even
    /// when only a few of its pages are exposed to userspace.
    pub(super) struct TestDeviceObject {
        first: PhysFrame,
        pages: usize,
        offset: u64,
        kind: DeviceKind,
        max_prot: Prot,
        pub(super) lookups: AtomicU64,
        pub(super) ceiling_reads: AtomicU64,
        dropped: Arc<AtomicBool>,
        record_release: bool,
    }

    pub(super) type TestDeviceParts = (Arc<TestDeviceObject>, Arc<AtomicBool>, Vec<PhysFrame>);

    impl TestDeviceObject {
        pub(super) fn new(
            pages: usize,
            kind: DeviceKind,
            max_prot: Prot,
            record_release: bool,
        ) -> Result<TestDeviceParts, &'static str> {
            Self::new_at(0, pages, kind, max_prot, record_release)
        }

        pub(super) fn new_at(
            offset: u64,
            pages: usize,
            kind: DeviceKind,
            max_prot: Prot,
            record_release: bool,
        ) -> Result<TestDeviceParts, &'static str> {
            assert!((1..=paging::TEST_BAR_FRAMES).contains(&pages));
            assert!(lumen_vm::is_page_aligned(offset) && offset.checked_add(pages as u64 * PAGE_SIZE).is_some());
            let (first, count) = if kind.is_uncached() {
                let first = FREE_BAR.lock().as_mut().map_err(|e| *e)?.take().ok_or("test BAR already in use")?;
                (first, paging::TEST_BAR_FRAMES)
            } else {
                let first = frame::alloc_contiguous(pages, 1).ok_or("out of frames for TestDeviceObject")?;
                (first, pages)
            };
            // SAFETY: this private run is mapped only through the writable
            // HHDM. A BAR owns a whole aligned 2 MiB run for the cache switch.
            unsafe {
                core::ptr::write_bytes(
                    crate::mm::phys_to_virt(first.start()).as_mut_ptr::<u8>(),
                    0,
                    count * PAGE_SIZE as usize,
                );
                if kind.is_uncached() {
                    paging::set_test_bar_uncached(first, true);
                }
            }
            let raw = (0..pages).map(|i| first.checked_add(i as u64).unwrap()).collect();
            let dropped = Arc::new(AtomicBool::new(false));
            let obj = Arc::new(Self {
                first,
                pages,
                offset,
                kind,
                max_prot,
                lookups: AtomicU64::new(0),
                ceiling_reads: AtomicU64::new(0),
                dropped: Arc::clone(&dropped),
                record_release,
            });
            Ok((obj, dropped, raw))
        }
    }

    // SAFETY: the immutable run belongs only to this object until its final
    // Arc drops after all VMA shootdowns. Each index selects a fixed frame.
    // The HHDM and every returned page use UC for BARs and WB otherwise.
    unsafe impl DeviceObject for TestDeviceObject {
        fn kind(&self) -> DeviceKind {
            self.kind
        }

        fn len(&self) -> u64 {
            self.offset + self.pages as u64 * PAGE_SIZE
        }

        fn page_at(&self, offset: u64) -> Option<DevicePage> {
            self.lookups.fetch_add(1, Ordering::Relaxed);
            if !lumen_vm::is_page_aligned(offset) || offset >= self.len() {
                return None;
            }
            let phys = self.first.checked_add(offset.checked_sub(self.offset)? / PAGE_SIZE)?;
            let cache = if self.kind.is_uncached() { Cache::Uncached } else { Cache::WriteBack };
            Some(DevicePage { phys, cache, msix_shadow: false })
        }

        fn max_prot(&self) -> Prot {
            self.ceiling_reads.fetch_add(1, Ordering::Relaxed);
            self.max_prot
        }
    }

    impl Drop for TestDeviceObject {
        fn drop(&mut self) {
            if self.record_release {
                for i in 0..self.pages {
                    release_order::record(self.first.as_u64() + i as u64 * PAGE_SIZE, release_order::Step::Released);
                }
            }
            if self.kind.is_uncached() {
                // SAFETY: all user translations are gone. We still own the
                // entire aligned run until the HHDM is back to WB on every CPU.
                unsafe { paging::set_test_bar_uncached(self.first, false) };
                assert!(FREE_BAR.lock().as_mut().expect("reserved BAR").replace(self.first).is_none());
            } else {
                // SAFETY: all mappings are gone and this is the original WB allocation.
                unsafe { frame::free_contiguous(self.first, self.pages) }.expect("owned device run");
            }
            self.dropped.store(true, Ordering::Release);
        }
    }

    pub(super) fn syscall(nr: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64) -> u64 {
        let mut frame =
            crate::arch::syscall::SyscallFrame { rax: u64::from(nr), rdi, rsi, rdx, r10, r8, ..Default::default() };
        let _ = crate::linux::syscall::dispatch(&mut frame);
        frame.rax
    }

    pub(super) fn neg(e: u32) -> u64 {
        (-(e as i64)) as u64
    }
}

crate::ktest!(
    fn device_mapping_uc_and_wb_survive_mprotect_and_fork() {
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let rw = Prot::READ | Prot::WRITE;
        let (bar_obj, _, bar_frames) = TestDeviceObject::new(3, DeviceKind::Bar, rw, false)?;
        let (dma_obj, _, dma_frames) = TestDeviceObject::new(2, DeviceKind::DmaBlock, rw, false)?;
        let (ro_obj, _, ro_frames) = TestDeviceObject::new(1, DeviceKind::MsixShadow, Prot::READ, false)?;

        let bar = DeviceHandle::register(bar_obj).map_err(|_| "register bar")?;
        let dma = DeviceHandle::register(dma_obj).map_err(|_| "register dma")?;
        let ro = DeviceHandle::register(ro_obj).map_err(|_| "register ro")?;

        let parent = Arc::new(AddressSpace::new().map_err(|_| "new space")?);
        kassert!(!parent.has_device_mappings());
        let bar_va = parent.mmap_device(MapPlace::Hint(None), 3 * PAGE_SIZE, rw, &bar, 0).map_err(|_| "map bar")?;
        let dma_va = parent.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, rw, &dma, 0).map_err(|_| "map dma")?;
        let ro_va = parent.mmap_device(MapPlace::Hint(None), PAGE_SIZE, Prot::READ, &ro, 0).map_err(|_| "map ro")?;
        kassert!(parent.has_device_mappings());

        // Device leaves are never counted in rss_pages or /proc/<pid>/statm resident/shared.
        kassert_eq!(parent.rss_pages(), 0);
        let st = parent.statm();
        kassert_eq!((st.resident, st.shared), (0, 0));
        kassert_eq!(st.size, 6);

        // Check PTE_DEVICE and explicit cache attributes on initial map.
        for (i, &phys) in bar_frames.iter().enumerate() {
            let alias = paging::walk(crate::mm::phys_to_virt(phys.start())).mapping().ok_or("missing HHDM alias")?;
            kassert_eq!(alias.cache(), Some(Cache::Uncached));
            let m = ktest_any_leaf(&parent, bar_va + i as u64 * PAGE_SIZE)?;
            kassert!(m.present && m.user && m.writable && !m.executable && m.device && !m.shared);
            kassert_eq!(m.phys, phys);
            kassert_eq!(m.cache(), Some(Cache::Uncached));
        }
        for (i, &phys) in dma_frames.iter().enumerate() {
            let m = ktest_any_leaf(&parent, dma_va + i as u64 * PAGE_SIZE)?;
            kassert!(m.present && m.user && m.writable && !m.executable && m.device && !m.shared);
            kassert_eq!(m.phys, phys);
            kassert_eq!(m.cache(), Some(Cache::WriteBack));
        }
        let ro_m = ktest_any_leaf(&parent, ro_va)?;
        kassert!(ro_m.present && !ro_m.writable && ro_m.device && !ro_m.shared);
        kassert_eq!(ro_m.phys, ro_frames[0]);
        kassert_eq!(ro_m.cache(), Some(Cache::WriteBack));

        // /proc/<pid>/maps prints shared ('s') with the device offset.
        let maps = parent.format_maps_text();
        kassert!(
            maps.lines().any(|l| l.starts_with(&alloc::format!("{bar_va:08x}-")) && l.contains(" rw-s 00000000 "))
        );

        // Partial mprotect on UC BAR: splits into 3 VMAs, never re-merges, and keeps UC across RO, PROT_NONE, RW.
        parent.mprotect(bar_va + PAGE_SIZE, PAGE_SIZE, Prot::READ).map_err(|_| "mprotect bar ro")?;
        kassert_eq!(bar.use_count(), 3);
        let m_ro = ktest_any_leaf(&parent, bar_va + PAGE_SIZE)?;
        kassert!(m_ro.present && !m_ro.writable && m_ro.device && !m_ro.shared);
        kassert_eq!(m_ro.cache(), Some(Cache::Uncached));

        parent.mprotect(bar_va + PAGE_SIZE, PAGE_SIZE, Prot::NONE).map_err(|_| "mprotect bar none")?;
        let m_pn = ktest_any_leaf(&parent, bar_va + PAGE_SIZE)?;
        kassert!(!m_pn.present && m_pn.is_prot_none() && m_pn.device && !m_pn.shared);
        kassert_eq!(m_pn.phys, bar_frames[1]);
        kassert_eq!(m_pn.cache(), Some(Cache::Uncached));

        parent.mprotect(bar_va + PAGE_SIZE, PAGE_SIZE, rw).map_err(|_| "mprotect bar rw")?;
        let m_rw = ktest_any_leaf(&parent, bar_va + PAGE_SIZE)?;
        kassert!(m_rw.present && m_rw.writable && m_rw.device && !m_rw.shared);
        kassert_eq!(m_rw.phys, bar_frames[1]);
        kassert_eq!(m_rw.cache(), Some(Cache::Uncached));
        // Restoring mprotect must never merge device VMAs.
        kassert_eq!(bar.use_count(), 3);

        for prot in [Prot::READ, Prot::NONE, rw] {
            parent.mprotect(dma_va, 2 * PAGE_SIZE, prot).map_err(|_| "change DMA protection")?;
            for (i, &phys) in dma_frames.iter().enumerate() {
                let m = ktest_any_leaf(&parent, dma_va + i as u64 * PAGE_SIZE)?;
                kassert!(m.device && m.user && !m.shared && m.phys == phys);
                kassert_eq!(
                    (m.present, m.writable, m.cache()),
                    (!prot.is_none(), prot.write(), Some(Cache::WriteBack))
                );
            }
        }

        // Leave page 2 of BAR as PROT_NONE to verify fork preserves UC on both present and PROT_NONE leaves.
        parent.mprotect(bar_va + 2 * PAGE_SIZE, PAGE_SIZE, Prot::NONE).map_err(|_| "mprotect bar p2 none")?;
        // Max-prot enforcement: cannot add WRITE to read-only object or EXEC to any device object.
        kassert_eq!(parent.mprotect(ro_va, PAGE_SIZE, rw), Err(UserVmError::Vm(VmError::Access)));
        kassert_eq!(parent.mprotect(bar_va, PAGE_SIZE, Prot::READ | Prot::EXEC), Err(UserVmError::Vm(VmError::Access)));
        kassert_eq!(parent.mprotect(dma_va, PAGE_SIZE, Prot::READ | Prot::EXEC), Err(UserVmError::Vm(VmError::Access)));

        // Fork copies device leaves directly (preserving UC, WB, PROT_NONE, and physical frames) and takes refs.
        let child = parent.fork_copy().map_err(|_| "fork_copy")?;
        kassert_eq!(bar.use_count(), 6);
        kassert_eq!(dma.use_count(), 2);
        kassert_eq!(ro.use_count(), 2);
        kassert_eq!(child.rss_pages(), 0);
        kassert_eq!((child.statm().resident, child.statm().shared), (0, 0));

        let c0 = ktest_any_leaf(&child, bar_va)?;
        kassert!(c0.present && c0.writable && c0.device && !c0.shared && c0.phys == bar_frames[0]);
        kassert_eq!(c0.cache(), Some(Cache::Uncached));
        let c2 = ktest_any_leaf(&child, bar_va + 2 * PAGE_SIZE)?;
        kassert!(!c2.present && c2.is_prot_none() && c2.device && !c2.shared && c2.phys == bar_frames[2]);
        kassert_eq!(c2.cache(), Some(Cache::Uncached));
        let shadow = ktest_any_leaf(&child, ro_va)?;
        kassert!(
            shadow.present && shadow.user && !shadow.writable && !shadow.executable && shadow.device && !shadow.shared
        );
        kassert_eq!((shadow.phys, shadow.cache()), (ro_frames[0], Some(Cache::WriteBack)));
        for (i, &phys) in dma_frames.iter().enumerate() {
            let m = ktest_any_leaf(&child, dma_va + i as u64 * PAGE_SIZE)?;
            kassert!(m.present && m.user && m.writable && !m.executable && m.device && !m.shared);
            kassert_eq!((m.phys, m.cache()), (phys, Some(Cache::WriteBack)));
        }
        // Restoring PROT_NONE in child keeps UC.
        child.mprotect(bar_va + 2 * PAGE_SIZE, PAGE_SIZE, rw).map_err(|_| "child restore bar p2")?;
        let c2_rw = ktest_any_leaf(&child, bar_va + 2 * PAGE_SIZE)?;
        kassert!(c2_rw.present && c2_rw.writable && c2_rw.device && c2_rw.cache() == Some(Cache::Uncached));

        // Shared WB DMA block stores in child are immediately visible in parent (no CoW).
        {
            let _guard = crate::sched::UserSpaceGuard::enter(child.clone());
            copy_to_user(dma_va + 64, b"lumen-dma").map_err(|_| "child dma write")?;
        }
        {
            let _guard = crate::sched::UserSpaceGuard::enter(parent.clone());
            let mut seen = [0u8; 9];
            copy_from_user(&mut seen, dma_va + 64).map_err(|_| "parent dma read")?;
            kassert_eq!(&seen, b"lumen-dma");
        }

        // MADV_DONTFORK omits a device page from a subsequent fork.
        kassert_eq!(parent.madvise(ro_va, ro_va + PAGE_SIZE, general::MADV_DONTFORK as i32), Ok(()));
        let child2 = parent.fork_copy().map_err(|_| "fork_copy 2")?;
        kassert!(!child2.contains_vma(ro_va));
        kassert_eq!(ro.use_count(), 2);

        child2.teardown();
        drop(child2);
        child.teardown();
        drop(child);
        parent.teardown();
        drop(parent);
        kassert_eq!((bar.use_count(), dma.use_count(), ro.use_count()), (0, 0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_refusals_and_mlock_skip() {
        use crate::linux::process::in_test_process;
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::{TestDeviceObject, neg, syscall};

        let rw = Prot::READ | Prot::WRITE;
        in_test_process(move |_| {
            let space = crate::sched::current_address_space().ok_or("space")?;
            let (bar_obj, _, bar_frames) = TestDeviceObject::new(3, DeviceKind::Bar, rw, false)?;
            let (dma_obj, _, _) = TestDeviceObject::new(2, DeviceKind::DmaBlock, rw, false)?;
            let (ro_obj, _, _) = TestDeviceObject::new(1, DeviceKind::MsixShadow, Prot::READ, false)?;
            let bar = DeviceHandle::register(bar_obj).map_err(|_| "reg bar")?;
            let dma = DeviceHandle::register(dma_obj).map_err(|_| "reg dma")?;
            let ro = DeviceHandle::register(ro_obj).map_err(|_| "reg ro")?;

            // mmap_device refusals: len == 0, misaligned offset, out-of-bounds offset/len, EXEC, exceeding max_prot.
            kassert_eq!(space.mmap_device(MapPlace::Hint(None), 0, rw, &bar, 0), Err(UserVmError::InvalidArg));
            kassert_eq!(
                space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, rw, &bar, 1),
                Err(UserVmError::Vm(VmError::Misaligned))
            );
            kassert_eq!(
                space.mmap_device(MapPlace::Hint(None), 4 * PAGE_SIZE, rw, &bar, 0),
                Err(UserVmError::InvalidArg)
            );
            kassert_eq!(
                space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, rw, &bar, 3 * PAGE_SIZE),
                Err(UserVmError::InvalidArg)
            );
            kassert_eq!(
                space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, Prot::READ | Prot::EXEC, &bar, 0),
                Err(UserVmError::Vm(VmError::Access))
            );
            kassert_eq!(
                space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, rw, &ro, 0),
                Err(UserVmError::Vm(VmError::Access))
            );
            kassert_eq!(bar.use_count(), 0);

            let bar_va = space.mmap_device(MapPlace::Hint(None), 3 * PAGE_SIZE, rw, &bar, 0).map_err(|_| "map bar")?;

            // Every mremap shape on a device VMA returns -EINVAL through sys_mremap.
            let dest = bar_va + 16 * PAGE_SIZE;
            for (old_len, new_len, flags, target) in [
                (3 * PAGE_SIZE, 3 * PAGE_SIZE, 0u64, 0u64),
                (3 * PAGE_SIZE, 2 * PAGE_SIZE, 0, 0),
                (3 * PAGE_SIZE, 4 * PAGE_SIZE, u64::from(general::MREMAP_MAYMOVE), 0),
                (3 * PAGE_SIZE, 3 * PAGE_SIZE, u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED), dest),
                (0, PAGE_SIZE, u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED), dest),
            ] {
                kassert_eq!(syscall(general::__NR_mremap, bar_va, old_len, new_len, flags, target), neg(errno::EINVAL));
            }

            for advice in [general::MADV_DONTFORK, general::MADV_DONTDUMP] {
                kassert_eq!(syscall(general::__NR_madvise, bar_va, 3 * PAGE_SIZE, u64::from(advice), 0, 0), 0);
            }
            for advice in [
                general::MADV_DONTNEED,
                general::MADV_DONTNEED_LOCKED,
                general::MADV_FREE,
                general::MADV_REMOVE,
                general::MADV_DOFORK,
                general::MADV_DODUMP,
                general::MADV_COLD,
                general::MADV_PAGEOUT,
                general::MADV_POPULATE_READ,
                general::MADV_POPULATE_WRITE,
            ] {
                kassert_eq!(
                    syscall(general::__NR_madvise, bar_va, 3 * PAGE_SIZE, u64::from(advice), 0, 0),
                    neg(errno::EINVAL)
                );
            }
            kassert!(space.inner.lock().vmas.find(bar_va).ok_or("BAR VMA")?.flags.contains(VmaFlags::DONTFORK));
            for (i, &phys) in bar_frames.iter().enumerate() {
                let m = ktest_any_leaf(&space, bar_va + i as u64 * PAGE_SIZE)?;
                kassert!(m.present && m.device && m.phys == phys && m.cache() == Some(Cache::Uncached));
            }

            // mprotect(PROT_EXEC) returns -EACCES through sys_mprotect.
            kassert_eq!(
                syscall(
                    general::__NR_mprotect,
                    bar_va,
                    PAGE_SIZE,
                    u64::from(general::PROT_READ | general::PROT_EXEC),
                    0,
                    0,
                ),
                neg(errno::EACCES)
            );

            // The request must fit the limit even though VmLck stays zero.
            kassert_eq!(space.mlock(bar_va, 3 * PAGE_SIZE, true, PAGE_SIZE), Err(errno::ENOMEM));
            kassert_eq!(space.mlock(bar_va, 3 * PAGE_SIZE, true, 3 * PAGE_SIZE), Ok(()));
            kassert_eq!(space.vm_status().locked_bytes, 0);
            kassert_eq!(bar.use_count(), 1);
            kassert_eq!(syscall(general::__NR_mlock, bar_va, 3 * PAGE_SIZE, 0, 0, 0), 0);
            kassert_eq!(
                syscall(general::__NR_mlock2, bar_va, 3 * PAGE_SIZE, u64::from(general::MLOCK_ONFAULT), 0, 0),
                0
            );
            kassert_eq!(space.vm_status().locked_bytes, 0);

            // mlock on a PROT_NONE device VMA also skips it and succeeds.
            space.mprotect(bar_va + 2 * PAGE_SIZE, PAGE_SIZE, Prot::NONE).map_err(|_| "prot none")?;
            kassert_eq!(space.mlock(bar_va + 2 * PAGE_SIZE, PAGE_SIZE, true, PAGE_SIZE), Ok(()));
            kassert_eq!(space.vm_status().locked_bytes, 0);

            // MCL_CURRENT checks total VM before skipping the BAR.
            let ordinary_bytes: u64 =
                space.inner.lock().vmas.iter().filter(|v| !v.backing.is_device()).map(Vma::len).sum();
            kassert_eq!(space.mlockall(true, true, ordinary_bytes + 2 * PAGE_SIZE), Err(errno::ENOMEM));
            kassert_eq!(space.vm_status().locked_bytes, 0);
            kassert_eq!(space.mlockall(true, true, ordinary_bytes + 3 * PAGE_SIZE), Ok(()));
            let locked_before = space.vm_status().locked_bytes;
            kassert!(locked_before <= ordinary_bytes);

            // Under MCL_FUTURE, mapping a new device object skips locking and does not raise VmLck.
            let dma_va = space.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, rw, &dma, 0).map_err(|_| "map dma")?;
            kassert_eq!(space.vm_status().locked_bytes, locked_before);
            kassert!(!space.inner.lock().vmas.find(dma_va).ok_or("dma vma")?.flags.contains(VmaFlags::LOCKED));
            // Ordinary anon mmap under MCL_FUTURE still locks and raises VmLck.
            let anon_va = space
                .mmap_anon(
                    0,
                    PAGE_SIZE,
                    rw,
                    u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "anon mmap")?;
            kassert_eq!(space.vm_status().locked_bytes, locked_before + PAGE_SIZE);

            kassert_eq!(syscall(general::__NR_munlockall, 0, 0, 0, 0, 0), 0);
            kassert_eq!(space.vm_status().locked_bytes, 0);
            kassert_eq!(syscall(general::__NR_munmap, anon_va, PAGE_SIZE, 0, 0, 0), 0);
            kassert_eq!(syscall(general::__NR_munmap, dma_va, 2 * PAGE_SIZE, 0, 0, 0), 0);
            kassert_eq!(syscall(general::__NR_munmap, bar_va, 3 * PAGE_SIZE, 0, 0, 0), 0);
            kassert_eq!((bar.use_count(), dma.use_count(), ro.use_count()), (0, 0, 0));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn device_mapping_frame_counts_unchanged_through_map_fork_and_unmap() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let rw = Prot::READ | Prot::WRITE;
        // Warm heap so BTreeMap/Vec allocations reuse existing heap pages.
        let _warm: Vec<u8> = alloc::vec![0u8; 32 * 1024];
        drop(_warm);

        let (uc_obj, uc_dropped, uc_frames) = TestDeviceObject::new(2, DeviceKind::Bar, rw, false)?;
        let (wb_obj, wb_dropped, wb_frames) = TestDeviceObject::new(2, DeviceKind::DmaBlock, rw, false)?;
        let uc = DeviceHandle::register(uc_obj).map_err(|_| "reg uc")?;
        let wb = DeviceHandle::register(wb_obj).map_err(|_| "reg wb")?;

        let all_frames: Vec<PhysFrame> = uc_frames.iter().chain(wb_frames.iter()).copied().collect();
        for &f in &all_frames {
            kassert_eq!(frame::user_count(f), 0);
            kassert!(frame::is_allocated(f));
        }
        let free_before = frame::free_frames();

        {
            let parent = Arc::new(AddressSpace::new().map_err(|_| "parent")?);
            let uc_va = parent.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, rw, &uc, 0).map_err(|_| "map uc")?;
            let wb_va = parent.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, rw, &wb, 0).map_err(|_| "map wb")?;
            for &f in &all_frames {
                kassert_eq!(frame::user_count(f), 0);
            }
            kassert_eq!(parent.rss_pages(), 0);

            let child = parent.fork_copy().map_err(|_| "fork")?;
            for &f in &all_frames {
                kassert_eq!(frame::user_count(f), 0);
            }
            kassert_eq!(child.rss_pages(), 0);

            parent.mprotect(uc_va, PAGE_SIZE, Prot::NONE).map_err(|_| "mprotect none")?;
            parent.mprotect(uc_va, PAGE_SIZE, rw).map_err(|_| "mprotect rw")?;
            child.munmap(wb_va, PAGE_SIZE).map_err(|_| "child partial unmap")?;
            for &f in &all_frames {
                kassert_eq!(frame::user_count(f), 0);
                kassert!(frame::is_allocated(f));
            }

            parent.munmap(uc_va, 2 * PAGE_SIZE).map_err(|_| "parent unmap uc")?;
            parent.munmap(wb_va, 2 * PAGE_SIZE).map_err(|_| "parent unmap wb")?;
            child.teardown();
            drop(child);
            parent.teardown();
            drop(parent);
        }

        // Every device frame stayed uncounted and still owned by its DeviceObject;
        // every page-table frame allocated for parent and child was returned.
        for &f in &all_frames {
            kassert_eq!(frame::user_count(f), 0);
            kassert!(frame::is_allocated(f));
        }
        kassert!(!uc_dropped.load(Ordering::Acquire));
        kassert!(!wb_dropped.load(Ordering::Acquire));
        kassert_eq!(frame::free_frames(), free_before);

        // SAFETY: both user spaces have been torn down. The live UC
        // object owns the whole aligned run, including its final page.
        let tail = crate::mm::phys_to_virt(uc_frames[0].start())
            .as_mut_ptr::<u8>()
            .wrapping_add(paging::TEST_BAR_FRAMES * PAGE_SIZE as usize - 1);
        // SAFETY: the run remains exclusively owned until drop below.
        unsafe { tail.write_volatile(0xa5) };
        drop(uc);
        drop(wb);
        kassert!(uc_dropped.load(Ordering::Acquire));
        kassert!(wb_dropped.load(Ordering::Acquire));
        // Only the WB allocation returns to the allocator. The BAR stays reserved.
        kassert_eq!(frame::free_frames(), free_before + wb_frames.len());
        for &f in &uc_frames {
            kassert!(frame::is_allocated(f));
            let alias = paging::walk(crate::mm::phys_to_virt(f.start())).mapping().ok_or("missing HHDM alias")?;
            kassert_eq!(alias.cache(), Some(Cache::WriteBack));
        }
        let (_bar, _, reused) = TestDeviceObject::new(2, DeviceKind::Bar, rw, false)?;
        kassert_eq!(reused, uc_frames);
        // SAFETY: the same run is again exclusively held with a UC alias.
        kassert_eq!(unsafe { tail.read_volatile() }, 0);
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_use_refs_split_and_drop_after_shootdown() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let rw = Prot::READ | Prot::WRITE;
        let (obj, dropped, frames) = TestDeviceObject::new(3, DeviceKind::Bar, rw, true)?;
        let handle = DeviceHandle::register(obj).map_err(|_| "register")?;
        let id = handle.id();
        kassert_eq!(device_use_count(id), 0);

        let parent = Arc::new(AddressSpace::new().map_err(|_| "parent")?);
        let base = parent.mmap_device(MapPlace::Hint(None), 3 * PAGE_SIZE, rw, &handle, 0).map_err(|_| "map")?;
        kassert_eq!(device_use_count(id), 1);

        // Drop the owner handle while mapped: the object stays alive via the VMA's use reference.
        drop(handle);
        kassert!(!dropped.load(Ordering::Acquire));
        kassert_eq!(device_use_count(id), 1);

        // Fork takes its own use reference.
        let child = parent.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(device_use_count(id), 2);

        // Partial munmap of the middle page splits [0, 3P) into [0, P) and [2P, 3P),
        // taking a new use reference for the split tail.
        parent.munmap(base + PAGE_SIZE, PAGE_SIZE).map_err(|_| "split middle")?;
        kassert_eq!(device_use_count(id), 3);
        kassert!(!dropped.load(Ordering::Acquire));
        kassert!(parent.contains_vma(base));
        kassert!(!parent.contains_vma(base + PAGE_SIZE));
        kassert!(parent.contains_vma(base + 2 * PAGE_SIZE));

        // Unmapping the head drops its reference; the split tail still holds one.
        parent.munmap(base, PAGE_SIZE).map_err(|_| "unmap head")?;
        kassert_eq!(device_use_count(id), 2);
        kassert!(!dropped.load(Ordering::Acquire));

        // MAP_FIXED anonymous replacement over the split tail drops parent's last reference.
        parent
            .mmap_anon(
                base + 2 * PAGE_SIZE,
                PAGE_SIZE,
                rw,
                u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS | general::MAP_FIXED),
                MapLock::UNLIMITED,
            )
            .map_err(|_| "map_fixed replace")?;
        kassert_eq!(device_use_count(id), 1);
        kassert!(!parent.has_device_mappings());
        kassert!(!dropped.load(Ordering::Acquire));

        // Last unmap in child must clear every leaf, complete shootdown (Flushed),
        // and only THEN drop the final use reference (running DeviceObject::drop -> Released).
        let steps = {
            let _guard = crate::sched::UserSpaceGuard::enter(child.clone());
            release_order::start();
            let res = child.munmap(base, 3 * PAGE_SIZE);
            let steps = release_order::stop();
            res.map_err(|_| "last munmap")?;
            steps
        };
        kassert!(dropped.load(Ordering::Acquire));
        kassert_eq!(device_use_count(id), 0);
        kassert!(!child.has_device_mappings());

        // Verify every page recorded Cleared < Flushed < Released, and every Released came after all Flushed.
        let last_flushed =
            steps.iter().rposition(|&(_, s)| s == release_order::Step::Flushed).ok_or("no Flushed step recorded")?;
        let first_released =
            steps.iter().position(|&(_, s)| s == release_order::Step::Released).ok_or("no Released step recorded")?;
        kassert!(last_flushed < first_released);
        for &f in &frames {
            kassert!(file_vm_ordered(&steps, f.as_u64()));
        }

        // Also verify mremap(MREMAP_FIXED) of an anon VMA onto a device VMA drops its ref cleanly.
        let (obj2, dropped2, _) = TestDeviceObject::new(1, DeviceKind::DmaBlock, rw, false)?;
        let handle2 = DeviceHandle::register(obj2).map_err(|_| "reg 2")?;
        let id2 = handle2.id();
        let dev2_va = parent.mmap_device(MapPlace::Hint(None), PAGE_SIZE, rw, &handle2, 0).map_err(|_| "map 2")?;
        let src_va = parent
            .mmap_anon(0, PAGE_SIZE, rw, u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS), MapLock::UNLIMITED)
            .map_err(|_| "anon src")?;
        drop(handle2);
        kassert_eq!(device_use_count(id2), 1);
        kassert!(!dropped2.load(Ordering::Acquire));
        parent
            .mremap(
                src_va,
                PAGE_SIZE,
                PAGE_SIZE,
                u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED),
                dev2_va,
                u64::MAX,
                VmLimits::UNLIMITED,
            )
            .map_err(|_| "mremap fixed over device")?;
        kassert_eq!(device_use_count(id2), 0);
        kassert!(dropped2.load(Ordering::Acquire));

        child.teardown();
        drop(child);
        parent.teardown();
        drop(parent);
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_futex_key_shared_across_fork() {
        use crate::linux::futex::{FutexKey, KeyResolution};
        use crate::linux::process::{in_test_process, spawn_test_thread};
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;
        use lumen_futex::FUTEX_BITSET_MATCH_ANY as ANY;

        let rw = Prot::READ | Prot::WRITE;
        in_test_process(move |_| {
            let space = crate::sched::current_address_space().ok_or("space")?;
            let (dma_obj, _, frames) = TestDeviceObject::new(2, DeviceKind::DmaBlock, rw, false)?;
            let dma = DeviceHandle::register(dma_obj).map_err(|_| "register dma")?;
            let base = space.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, rw, &dma, 0).map_err(|_| "map dma")?;
            let addr = base + PAGE_SIZE + 16;

            let expected_key = FutexKey::Device { object_id: dma.id(), offset: PAGE_SIZE + 16 };
            kassert!(matches!(space.futex_key(addr), Ok(KeyResolution::Key(k)) if k == expected_key));
            kassert!(matches!(space.futex_key(addr + 4), Ok(KeyResolution::Key(k)) if k != expected_key));

            let alias =
                space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, rw, &dma, PAGE_SIZE).map_err(|_| "map page 1")?;
            kassert_eq!(ktest_any_leaf(&space, alias)?.phys, frames[1]);
            kassert!(matches!(space.futex_key(alias + 16), Ok(KeyResolution::Key(k)) if k == expected_key));
            space.munmap(alias, PAGE_SIZE).map_err(|_| "unmap alias")?;

            // Adding the VA before subtracting the VMA start would overflow.
            let high = u64::MAX - 2 * PAGE_SIZE + 1;
            let (sparse, _, _) = TestDeviceObject::new_at(high, 1, DeviceKind::DmaBlock, rw, false)?;
            let sparse = DeviceHandle::register(sparse).map_err(|_| "register sparse DMA")?;
            let va =
                space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, rw, &sparse, high).map_err(|_| "map high offset")?;
            let key = FutexKey::Device { object_id: sparse.id(), offset: high + 16 };
            kassert!(matches!(space.futex_key(va + 16), Ok(KeyResolution::Key(k)) if k == key));
            space.munmap(va, PAGE_SIZE).map_err(|_| "unmap high offset")?;

            // Fork into child; key matches before and after partial munmap splits page 0 away.
            let child = space.fork_copy().map_err(|_| "fork")?;
            kassert!(matches!(child.futex_key(addr), Ok(KeyResolution::Key(k)) if k == expected_key));
            child.munmap(base, PAGE_SIZE).map_err(|_| "split child page 0")?;
            kassert!(matches!(child.futex_key(addr), Ok(KeyResolution::Key(k)) if k == expected_key));

            // Wait in parent on shared futex at `addr`, then wake from forked child.
            copy_to_user(addr, &42u32.to_ne_bytes()).map_err(|_| "store 42")?;
            let waiter = spawn_test_thread(move |_| {
                let res = crate::linux::futex::wait(addr, general::FUTEX_WAIT, 42, ANY, None);
                crate::sched::clear_current_sigpending();
                res
            })?;
            let blocked = waiter.settle();

            // Private wake in parent must NOT wake the shared waiter.
            kassert_eq!(crate::linux::futex::wake(addr, true, 1, ANY), Ok(0));

            // Shared wake from the forked child MUST wake the parent waiter.
            let checked = Arc::new(SpinLock::new(Err("child waker did not run")));
            let out = Arc::clone(&checked);
            let child_for_waker = Arc::clone(&child);
            let waker = crate::sched::spawn("dev-futex-waker", move || {
                let res = (|| {
                    let _active = crate::sched::UserSpaceGuard::enter(child_for_waker);
                    kassert_eq!(crate::linux::futex::read_word(addr), Ok(42));
                    copy_to_user(addr, &99u32.to_ne_bytes()).map_err(|_| "child store 99")?;
                    kassert_eq!(crate::linux::futex::wake(addr, false, 1, ANY), Ok(1));
                    Ok(())
                })();
                *out.lock() = res;
            });
            if let Ok(waker) = waker {
                waker.join();
            }
            crate::linux::signal::raise_for_test(waiter.thread(), lumen_signal::Signal::USR1);
            let wait_res = waiter.join()?;
            (*checked.lock())?;
            kassert!(blocked);
            kassert_eq!(wait_res, Ok(0));
            kassert_eq!(crate::linux::futex::read_word(addr), Ok(99));

            child.teardown();
            drop(child);
            space.munmap(base, 2 * PAGE_SIZE).map_err(|_| "unmap dma")?;
            kassert_eq!(dma.use_count(), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn device_pages_validate_each_offset_once_and_require_kind_cache() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        for (kind, expected) in [
            (DeviceKind::Bar, Cache::Uncached),
            (DeviceKind::DmaBlock, Cache::WriteBack),
            (DeviceKind::MsixShadow, Cache::WriteBack),
        ] {
            let (object, _, frames) = TestDeviceObject::new(3, kind, RW, false)?;
            let mut calls = Vec::new();
            let pages = device_pages(kind, PAGE_SIZE..3 * PAGE_SIZE, |offset| {
                calls.push(offset);
                object.page_at(offset)
            })
            .map_err(|_| "valid device pages")?;
            kassert_eq!(calls.as_slice(), &[PAGE_SIZE, 2 * PAGE_SIZE]);
            kassert_eq!(pages.len(), 2);
            for (page, &frame) in pages.iter().zip(&frames[1..]) {
                kassert_eq!((page.phys, page.cache), (frame, expected));
            }
            // Exercise malformed descriptors at the validation boundary.
            // No unsafe implementation promises ownership of mismatched aliases.
            for cache in [Cache::WriteBack, Cache::Uncached, Cache::WriteCombining] {
                if cache != expected {
                    let result = device_pages(kind, 0..2 * PAGE_SIZE, |offset| {
                        let mut page = object.page_at(offset)?;
                        if offset != 0 {
                            page.cache = cache;
                        }
                        Some(page)
                    });
                    kassert_eq!(result.map_err(UserVmError::to_errno), Err(errno::EINVAL));
                }
            }
            kassert!(matches!(device_pages(kind, 0..PAGE_SIZE, |_| None), Err(UserVmError::InvalidArg)));
        }
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_table_oom_preserves_fixed_target() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;
        use lumen_mm::paging::Level;

        let space = AddressSpace::new().map_err(|_| "space")?;
        let (device, _, frames) = TestDeviceObject::new(2, DeviceKind::DmaBlock, RW, false)?;
        let handle = DeviceHandle::register(device.clone()).map_err(|_| "register")?;
        let base = Level::L2.span() - PAGE_SIZE;
        // The first page already has an L1. The second needs a new one.
        space.map_eager_with_bytes(base, PAGE_SIZE, RW, b"old").map_err(|_| "map target")?;
        let old = ktest_any_leaf(&space, base)?;
        kassert!(old.present && !old.device && old.writable);
        let before = handle.use_count();
        release_order::start();
        let result = paging::fail_user_table_alloc(space.root(), || {
            space.mmap_device(MapPlace::Fixed(base), 2 * PAGE_SIZE, RW, &handle, 0)
        });
        let steps = release_order::stop();
        kassert_eq!(result.map_err(UserVmError::to_errno), Err(errno::ENOMEM));
        kassert!(steps.is_empty());
        kassert_eq!(device.lookups.load(Ordering::Relaxed), 2);
        kassert!(space.contains_vma(base) && !space.contains_vma(base + PAGE_SIZE));
        kassert_eq!(ktest_any_leaf(&space, base)?, old);
        kassert!(matches!(
            paging::walk_user(space.root(), VirtAddr::new(base + PAGE_SIZE).unwrap()).end(),
            WalkEnd::NotPresent(_)
        ));
        kassert_eq!(frame::user_count(old.phys), 1);
        kassert_eq!(space.rss_pages(), 1);
        kassert_eq!(handle.use_count(), before);
        kassert!(!space.has_device_mappings());

        space.mmap_device(MapPlace::Fixed(base), 2 * PAGE_SIZE, RW, &handle, 0).map_err(|_| "retry")?;
        kassert_eq!(device.lookups.load(Ordering::Relaxed), 4);
        for (i, frame) in frames.iter().enumerate() {
            let leaf = ktest_any_leaf(&space, base + i as u64 * PAGE_SIZE)?;
            kassert!(leaf.device && leaf.phys == *frame);
        }
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_fixed_replacement_releases_after_flush() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let (old, dropped, frames) = TestDeviceObject::new(2, DeviceKind::DmaBlock, RW, true)?;
        let (new, _, replacement) = TestDeviceObject::new(2, DeviceKind::DmaBlock, RW, false)?;
        let old = DeviceHandle::register(old).map_err(|_| "register old")?;
        let new = DeviceHandle::register(new).map_err(|_| "register new")?;
        let base = space.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, RW, &old, 0).map_err(|_| "map old")?;
        drop(old);
        kassert!(!dropped.load(Ordering::Acquire));
        let _active = crate::sched::UserSpaceGuard::enter(space.clone());
        release_order::start();
        let result = space.mmap_device(MapPlace::Fixed(base), 2 * PAGE_SIZE, RW, &new, 0);
        let steps = release_order::stop();
        kassert_eq!(result, Ok(base));
        kassert!(dropped.load(Ordering::Acquire));
        kassert!(file_vm_released_after_the_walk(&steps));
        for (i, f) in frames.iter().enumerate() {
            kassert!(file_vm_ordered(&steps, f.as_u64()));
            kassert_eq!(ktest_any_leaf(&space, base + i as u64 * PAGE_SIZE)?.phys, replacement[i]);
        }
        kassert_eq!(new.use_count(), 1);
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_drop_and_raw_sweep_leave_both_frames_owned() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let (object, _, frames) = TestDeviceObject::new(2, DeviceKind::DmaBlock, RW, false)?;
        let handle = DeviceHandle::register(object).map_err(|_| "register")?;
        let space = AddressSpace::new().map_err(|_| "space")?;
        let base = space.mmap_device(MapPlace::Hint(None), 2 * PAGE_SIZE, RW, &handle, 0).map_err(|_| "map")?;
        space.mprotect(base + PAGE_SIZE, PAGE_SIZE, Prot::NONE).map_err(|_| "protect")?;
        for (i, &phys) in frames.iter().enumerate() {
            let leaf = ktest_any_leaf(&space, base + i as u64 * PAGE_SIZE)?;
            kassert!(leaf.device && leaf.phys == phys && leaf.present == (i == 0));
            kassert_eq!(frame::user_count(phys), 0);
        }
        drop(space); // exercise untorn-down Drop
        kassert_eq!(handle.use_count(), 0);
        for &phys in &frames {
            kassert!(frame::is_allocated(phys));
            kassert_eq!(frame::user_count(phys), 0);
        }

        let _reference = acquire_device_use(handle.id()).ok_or("raw use")?;
        let root = paging::new_user_root().ok_or("raw root")?;
        let mut seen = [None; 2];
        // SAFETY: the fresh root is exclusively ours and never loaded. The
        // use reference keeps both WB pages owned through the inactive sweep.
        unsafe {
            for (i, attrs) in [Attrs::USER_RW, Attrs::USER_NONE].into_iter().enumerate() {
                let va = VirtAddr::new(base + i as u64 * PAGE_SIZE).unwrap();
                if paging::map_user_page(root, va, frames[i], attrs.with_device(true)).is_err() {
                    paging::destroy_user_root(root, |_| {});
                    return Err("raw map");
                }
            }
            paging::destroy_user_root(root, |leaf| {
                let i = ((leaf.va.as_u64() - base) / PAGE_SIZE) as usize;
                seen[i] = Some((leaf.phys, leaf.was_present, leaf.was_device, leaf.was_shared));
            });
        }
        for (i, &phys) in frames.iter().enumerate() {
            kassert_eq!(seen[i], Some((phys, i == 0, true, false)));
            kassert!(frame::is_allocated(phys));
            kassert_eq!(frame::user_count(phys), 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_protection_errors_follow_vma_order() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let space = AddressSpace::new().map_err(|_| "space")?;
        let (shadow, _, _) = TestDeviceObject::new(1, DeviceKind::MsixShadow, Prot::READ, false)?;
        let handle = DeviceHandle::register(shadow).map_err(|_| "register")?;
        let base = USER_MIN + PAGE_SIZE;
        space.mmap_device(MapPlace::Fixed(base), PAGE_SIZE, Prot::READ, &handle, 0).map_err(|_| "shadow")?;
        for (start, error) in [(base, errno::EACCES), (base - PAGE_SIZE, errno::ENOMEM)] {
            kassert_eq!(space.mprotect(start, 2 * PAGE_SIZE, RW).map_err(UserVmError::to_mprotect_errno), Err(error));
            kassert!(!ktest_any_leaf(&space, base)?.writable);
            kassert_eq!(handle.use_count(), 1);
        }
        space.map_eager_with_bytes(base - PAGE_SIZE, PAGE_SIZE, Prot::READ, b"anon").map_err(|_| "anon")?;
        let exhausted = VmLimits { rlimit_data_cur: 0, rlimit_data_max: 0, ..VmLimits::UNLIMITED };
        for (limits, error) in [(exhausted, errno::ENOMEM), (VmLimits::UNLIMITED, errno::EACCES)] {
            let result = space.mprotect_with_limits(base - PAGE_SIZE, 2 * PAGE_SIZE, RW, limits);
            kassert_eq!(result.map_err(UserVmError::to_mprotect_errno), Err(error));
            for addr in [base - PAGE_SIZE, base] {
                kassert!(!ktest_any_leaf(&space, addr)?.writable);
                kassert_eq!(space.inner.lock().vmas.find(addr).ok_or("VMA")?.prot, Prot::READ);
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn device_mapping_advice_splits_refs_and_mlock_charges_both_neighbors() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let (object, _, _) = TestDeviceObject::new(3, DeviceKind::DmaBlock, RW, false)?;
        let handle = DeviceHandle::register(object).map_err(|_| "register")?;
        let base = space
            .mmap_anon(
                0,
                5 * PAGE_SIZE,
                RW,
                u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS),
                MapLock::UNLIMITED,
            )
            .map_err(|_| "anon")?;
        let dev = base + PAGE_SIZE;
        space.mmap_device(MapPlace::Fixed(dev), 3 * PAGE_SIZE, RW, &handle, 0).map_err(|_| "map")?;
        kassert_eq!(space.mlock(base, 5 * PAGE_SIZE, true, PAGE_SIZE), Err(errno::ENOMEM));
        kassert_eq!(space.vm_status().locked_bytes, 0);
        kassert_eq!(space.mlock(base, 5 * PAGE_SIZE, true, 2 * PAGE_SIZE), Err(errno::ENOMEM));
        kassert_eq!(space.mlock(base, 5 * PAGE_SIZE, true, 5 * PAGE_SIZE), Ok(()));
        kassert_eq!(space.vm_status().locked_bytes, 2 * PAGE_SIZE);
        for i in 0..5 {
            kassert_eq!(space.has_locked_vma(base + i * PAGE_SIZE, base + (i + 1) * PAGE_SIZE), i == 0 || i == 4);
        }
        kassert_eq!(handle.use_count(), 1);
        let middle = dev + PAGE_SIZE;
        kassert_eq!(space.madvise(middle, middle + PAGE_SIZE, general::MADV_DONTFORK as i32), Ok(()));
        kassert_eq!(handle.use_count(), 3);
        let child = space.fork_copy().map_err(|_| "fork")?;
        kassert_eq!(handle.use_count(), 5);
        kassert!(child.contains_vma(dev) && !child.contains_vma(middle) && child.contains_vma(dev + 2 * PAGE_SIZE));
        drop(child);
        kassert_eq!(handle.use_count(), 3);
        drop(space);
        kassert_eq!(handle.use_count(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn device_registration_validates_and_retains_the_ceiling() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        for invalid in [Prot::WRITE, Prot::EXEC, RW | Prot::EXEC] {
            let (object, _, _) = TestDeviceObject::new(1, DeviceKind::DmaBlock, invalid, false)?;
            kassert!(matches!(DeviceHandle::register(object), Err(UserVmError::InvalidArg)));
        }
        let space = AddressSpace::new().map_err(|_| "space")?;
        let (object, _, _) = TestDeviceObject::new(1, DeviceKind::MsixShadow, Prot::READ, false)?;
        let handle = DeviceHandle::register(object.clone()).map_err(|_| "register")?;
        kassert_eq!(object.ceiling_reads.load(Ordering::Relaxed), 1);
        let base = space.mmap_device(MapPlace::Hint(None), PAGE_SIZE, Prot::NONE, &handle, 0).map_err(|_| "map")?;
        space.mprotect(base, PAGE_SIZE, Prot::READ).map_err(|_| "restore")?;
        kassert_eq!(space.mprotect(base, PAGE_SIZE, RW), Err(UserVmError::Vm(VmError::Access)));
        kassert!(!ktest_any_leaf(&space, base)?.writable);
        kassert_eq!(object.ceiling_reads.load(Ordering::Relaxed), 1);
        Ok(())
    }
);

crate::ktest!(
    fn device_bar_registrations_and_fork_share_one_futex_key() {
        use crate::linux::futex::{FutexKey, KeyResolution};
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let parent = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let (object, dropped, _) = TestDeviceObject::new(1, DeviceKind::Bar, RW, false)?;
        let first = DeviceHandle::register(object.clone()).map_err(|_| "first")?;
        let second = DeviceHandle::register(object.clone()).map_err(|_| "second")?;
        let id = first.id();
        kassert_eq!(id, second.id());
        let a = parent.mmap_device(MapPlace::Hint(None), PAGE_SIZE, RW, &first, 0).map_err(|_| "map first")?;
        drop(first);
        let b = parent.mmap_device(MapPlace::Hint(None), PAGE_SIZE, RW, &second, 0).map_err(|_| "alias")?;
        kassert_eq!(second.use_count(), 2);
        drop(second);
        // The two VMAs keep the registration live even without handles.
        let again = DeviceHandle::register(object).map_err(|_| "register while mapped")?;
        kassert_eq!(again.id(), id);
        let child = parent.fork_copy().map_err(|_| "fork")?;
        let key = FutexKey::Device { object_id: id, offset: 16 };
        for addr in [a + 16, b + 16] {
            kassert!(matches!(parent.futex_key(addr), Ok(KeyResolution::Key(k)) if k == key));
            kassert!(matches!(child.futex_key(addr), Ok(KeyResolution::Key(k)) if k == key));
        }
        kassert_eq!(again.use_count(), 4);
        drop(child);
        drop(parent);
        kassert_eq!(again.use_count(), 0);
        kassert!(!dropped.load(Ordering::Acquire));
        drop(again);
        kassert!(dropped.load(Ordering::Acquire));
        Ok(())
    }
);

crate::ktest!(
    fn device_sparse_fixed_mapping_preserves_original_leaf() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;
        use lumen_mm::paging::Level;

        let space = AddressSpace::new().map_err(|_| "space")?;
        let base = Level::L2.span() - PAGE_SIZE;
        space.map_eager_with_bytes(base, PAGE_SIZE, RW, b"kept").map_err(|_| "target")?;
        let old = ktest_any_leaf(&space, base)?;
        let (object, _, _) = TestDeviceObject::new_at(PAGE_SIZE, 1, DeviceKind::DmaBlock, RW, false)?;
        let handle = DeviceHandle::register(object).map_err(|_| "register")?;
        // Page zero is missing but the requested range fits. Validation
        // must fail even before trying to allocate the second L1.
        let result = paging::fail_user_table_alloc(space.root(), || {
            space.mmap_device(MapPlace::Fixed(base), 2 * PAGE_SIZE, RW, &handle, 0)
        });
        kassert_eq!(result.map_err(UserVmError::to_errno), Err(errno::EINVAL));
        kassert_eq!(ktest_any_leaf(&space, base)?, old);
        kassert_eq!(frame::user_count(old.phys), 1);
        kassert!(space.contains_vma(base) && !space.contains_vma(base + PAGE_SIZE));
        kassert!(!space.has_device_mappings());
        kassert_eq!(handle.use_count(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn device_partial_fixed_destinations_keep_both_use_refs() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let (object, _, frames) = TestDeviceObject::new(3, DeviceKind::DmaBlock, RW, false)?;
        let handle = DeviceHandle::register(object).map_err(|_| "register")?;
        for remap in [true, false] {
            let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
            let base = space.mmap_device(MapPlace::Hint(None), 3 * PAGE_SIZE, RW, &handle, 0).map_err(|_| "device")?;
            let middle = base + PAGE_SIZE;
            if remap {
                space.map_eager_with_bytes(USER_MIN, PAGE_SIZE, RW, b"move").map_err(|_| "source")?;
                let src = ktest_any_leaf(&space, USER_MIN)?.phys;
                let flags = u64::from(general::MREMAP_MAYMOVE | general::MREMAP_FIXED);
                let moved = space
                    .mremap(USER_MIN, PAGE_SIZE, PAGE_SIZE, flags, middle, u64::MAX, VmLimits::UNLIMITED)
                    .map_err(|_| "remap")?;
                kassert_eq!(moved, middle);
                kassert_eq!(ktest_any_leaf(&space, middle)?.phys, src);
                kassert!(!space.contains_vma(USER_MIN));
            } else {
                let flags = u64::from(general::MAP_ANONYMOUS | general::MAP_PRIVATE | general::MAP_FIXED);
                space.mmap_anon(middle, PAGE_SIZE, RW, flags, MapLock::UNLIMITED).map_err(|_| "fixed")?;
                kassert!(space.handle_page_fault(middle, FAULT_WRITE).is_resolved());
            }
            kassert!(!ktest_any_leaf(&space, middle)?.device);
            kassert_eq!(handle.use_count(), 2);
            for index in [0, 2] {
                let addr = base + index as u64 * PAGE_SIZE;
                let leaf = ktest_any_leaf(&space, addr)?;
                kassert!(leaf.device && leaf.phys == frames[index]);
                let vma = *space.inner.lock().vmas.find(addr).ok_or("survivor")?;
                kassert_eq!((vma.start, vma.len(), vma.backing.offset()), (addr, PAGE_SIZE, Some(addr - base)));
            }
            drop(space);
            kassert_eq!(handle.use_count(), 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn device_fork_budget_charges_only_tables() {
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::TestDeviceObject;

        let budget = Arc::new(MemBudget::new(734, 6));
        let parent = Arc::new(AddressSpace::new_with_budget(Some(budget.clone())).map_err(|_| "parent")?);
        let (object, _, frames) = TestDeviceObject::new(4, DeviceKind::DmaBlock, RW, false)?;
        let handle = DeviceHandle::register(object).map_err(|_| "register")?;
        parent.mmap_device(MapPlace::Fixed(USER_MIN), 4 * PAGE_SIZE, RW, &handle, 0).map_err(|_| "map")?;
        kassert_eq!((budget.charged(), parent.rss_pages()), (3, 0));
        let child = parent.fork_copy().map_err(|_| "fork under six-page budget")?;
        kassert_eq!((budget.charged(), child.rss_pages()), (6, 0));
        for (i, frame) in frames.iter().enumerate() {
            let leaf = ktest_any_leaf(&child, USER_MIN + i as u64 * PAGE_SIZE)?;
            kassert!(leaf.device && leaf.phys == *frame);
        }
        drop(child);
        kassert_eq!(budget.charged(), 3);
        drop(parent);
        kassert_eq!(budget.charged(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn device_bar_memlock_limit_applies_without_ipc_lock() {
        use crate::linux::process::{Rlimit, RlimitKind, current_process, in_test_process};
        use crate::{kassert, kassert_eq};
        use device_ktest_helpers::{TestDeviceObject, neg, syscall};

        in_test_process(|_| {
            let space = crate::sched::current_address_space().ok_or("space")?;
            let (object, _, _) = TestDeviceObject::new(3, DeviceKind::Bar, RW, false)?;
            let handle = DeviceHandle::register(object).map_err(|_| "register")?;
            let base = space.mmap_device(MapPlace::Hint(None), 3 * PAGE_SIZE, RW, &handle, 0).map_err(|_| "map")?;
            current_process()
                .rlimit(RlimitKind::Memlock, Some(Rlimit::new(PAGE_SIZE, u64::MAX).unwrap()))
                .map_err(|_| "set memlock")?;
            current_process()
                .update_creds(|c| {
                    let caps = c.caps();
                    let effective = caps.effective & !(1 << lumen_cred::CAP_IPC_LOCK);
                    let reduced = c.capset(effective, caps.permitted, caps.inheritable).map_err(|_| errno::EINVAL)?;
                    Ok((reduced, ()))
                })
                .map_err(|_| "drop effective CAP_IPC_LOCK")?;
            let creds = crate::vfs::cred::current();
            kassert_eq!(creds.uids().effective, 0);
            kassert!(creds.capable(lumen_cred::CAP_SYS_RAWIO));
            kassert!(!creds.capable(lumen_cred::CAP_IPC_LOCK));
            kassert_eq!(syscall(general::__NR_mlock, base, 3 * PAGE_SIZE, 0, 0, 0), neg(errno::ENOMEM));
            kassert_eq!(syscall(general::__NR_mlock, base, PAGE_SIZE, 0, 0, 0), 0);
            kassert_eq!(space.vm_status().locked_bytes, 0);
            kassert_eq!(handle.use_count(), 1);
            Ok(())
        })?
    }
);
