//! Writable `ext4` VFS adapter over `ext4plus = "=0.1.0-rc.2"` and `lumen_bcache::BlockCache`.
//!
//! Enforces `docs/ARCHITECTURE.md` §9 lock ordering (`Lock 3 rename_lock ->
//! Lock 4 VfsInode (dirs asc lock_id -> non-dirs asc lock_id) -> Lock 5
//! PageCache -> Lock 6 Ext4 -> Lock 7 BlockCache -> Lock 8 BlockDevice`),
//! Gate 6 open-unlinked detach to `PageCache`, `>= 60B` block symlinks +
//! `<= 60B` inline symlink `readlink`/`unlink` workarounds, truncate tail
//! zeroing, explicit `rmdir` / `rename` (`0`, `NOREPLACE`, `EXCHANGE`), and
//! device numbers and signed times read and written past `ext4plus`
//! (`lumen_vfs::ext4`, [`InodeTimes`], [`new_inode`]).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::num::NonZeroU32;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use ext4plus::dir::Dir;
use ext4plus::error::{Corrupt, Ext4Error};
use ext4plus::file::{read_at as ext4_read_at, truncate as ext4_truncate, write_at as ext4_write_at};
use ext4plus::inode::{Inode, InodeFlags, InodeMode};
use ext4plus::{DirEntryName, Ext4, Ext4Read, Ext4Write, FileType, IncompatibleFeatures};
use lumen_bcache::{BlockCache, BlockDevice, BlockError};
use lumen_vfs::NewInode;
use lumen_vfs::ext4::{BitmapBit, BlockMapError, Geometry, first_block_freed, rdev_from_i_block};
use lumen_vfs::nlink::NlinkBounds;
use lumen_vfs::page;
use lumen_vfs::{
    AdvisoryLocks, DevId, DirEntry, FileSystem, Ino, InodeType, Metadata, RenameFlags, SetTime, Timespec, VfsError,
    VfsInode, next_detached_ino, next_lock_id,
};

use log::{debug, error, warn};

use crate::blk::SnapDevice;
use crate::mm::user_vm::Mappers;
use crate::sync::{SleepMutex, SleepMutexGuard};
use crate::time;

use super::page_cache::{self, CachePage, DetachedQuotaGuard, PAGE_SIZE, PageCache};
use super::snap_gate::{GateClosed, GateGuard, SnapGate};

/// A volume's block cache as the filesystem reads and writes it: over
/// `virtio-blk` devices and the ktests' in-memory ones.
pub trait BlockCacheBackend: Send + Sync {
    fn total_bytes(&self) -> u64;
    fn read_at(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), BlockError>;
    fn write_at(&self, byte_off: u64, src: &[u8]) -> Result<(), BlockError>;
    fn sync(&self) -> Result<(), BlockError>;
}

/// A block cache an `ext4` volume mounts over, with the controls its
/// `errors=remount-ro` (#349) needs, which only the volume's latch
/// ([`LatchedCache`]) calls. The latch is no `LatchableCache` itself, so
/// nothing past it can freeze the cache below behind its back.
pub trait LatchableCache: BlockCacheBackend {
    /// Writeback stopped and writes into the cache refused
    /// ([`BlockCache::freeze`]).
    fn freeze(&self);
    /// Stop device writeback while allowing running operations' cache
    /// writes, including undo after detected corruption (#350).
    fn stop_writeback(&self);
    /// The first device write or flush that failed
    /// ([`BlockCache::first_failure`]): the one signal that one did.
    fn first_failure(&self) -> Option<BlockError>;
    /// From now on the first failed device write or flush stops writeback
    /// ([`BlockCache::stop_writeback_on_failure`]): nothing more reaches
    /// the device after it.
    fn stop_writeback_on_failure(&self);
    /// Whether any slot is pinned or an inner borrow is active
    /// ([`BlockCache::has_pinned_slots`], M11 N2 live `undo`, #658).
    fn has_pinned_slots(&self) -> bool;
    /// Discard every cached block (clean and dirty) without writeback
    /// ([`BlockCache::invalidate_all`], M11 N2 live `undo`, #658).
    fn invalidate_all(&self) -> Result<(), BlockError>;
    /// Resume writeback and clear `first_failure` after dirty blocks were
    /// discarded during `StoreFull` recovery ([`BlockCache::resume_writeback`], #658).
    fn resume_writeback(&self) -> Result<(), BlockError>;
}

impl<B: BlockDevice + Send + Sync + 'static> BlockCacheBackend for SleepMutex<BlockCache<B>> {
    fn total_bytes(&self) -> u64 {
        self.lock().total_bytes()
    }

    fn read_at(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), BlockError> {
        self.lock().read_at(byte_off, dst)
    }

    fn write_at(&self, byte_off: u64, src: &[u8]) -> Result<(), BlockError> {
        self.lock().write_at(byte_off, src)
    }

    fn sync(&self) -> Result<(), BlockError> {
        self.lock().sync()
    }
}

impl<B: BlockDevice + Send + Sync + 'static> LatchableCache for SleepMutex<BlockCache<B>> {
    fn freeze(&self) {
        self.lock().freeze();
    }

    fn stop_writeback(&self) {
        self.lock().stop_writeback();
    }

    fn first_failure(&self) -> Option<BlockError> {
        self.lock().first_failure()
    }

    fn stop_writeback_on_failure(&self) {
        self.lock().stop_writeback_on_failure();
    }

    fn has_pinned_slots(&self) -> bool {
        self.lock().has_pinned_slots()
    }

    fn invalidate_all(&self) -> Result<(), BlockError> {
        self.lock().invalidate_all()
    }

    fn resume_writeback(&self) -> Result<(), BlockError> {
        self.lock().resume_writeback()
    }
}

/// The volume's handle on its block cache: every call goes through the latch.
type SharedBlockCache = Arc<LatchedCache>;

/// The volume's state under `errors=remount-ro` (#349, ARCHITECTURE §9):
/// writable.
const HEALTHY: u8 = 0;
/// A device write failed or an allocator detected corrupt accounting;
/// writeback has stopped, but running write-type operations still write
/// into the cache (the failing one's undo among them).
const TRIPPED: u8 = 1;
/// Settled and frozen: writes into the cache are refused too.
const FROZEN: u8 = 2;

/// No thread's id: [`LatchedCache`]'s tripper before a trip.
const NO_THREAD: u64 = u64::MAX;

/// The running thread's id ([`NO_THREAD`] before the scheduler runs), for
/// telling which write-type operation met the failure.
fn thread_id() -> u64 {
    let _irq = crate::arch::irq::push_off();
    crate::sched::running_here().map_or(NO_THREAD, |(id, _)| id)
}

/// Why the volume's `errors=remount-ro` latch tripped (#349, #350, #655).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TripCause {
    /// A device write or flush failed.
    Device,
    /// The snapshot store had no free block for a CoW write (known state; N2's
    /// `undo` and boot recovery may reset it).
    StoreFull,
    /// An ext4 allocator detected bitmap/count corruption (#350).
    Corrupt(Corrupt),
}

/// The block cache a mounted volume reaches its own through: the one seam
/// every call of the volume goes through (`ext4plus`'s, the adapter's raw
/// writes, the syncs). `errors=remount-ro` (#349) trips it ([`TRIPPED`])
/// when the cache below has a failed device write or flush
/// ([`LatchableCache::first_failure`], set wherever a block is written back,
/// a read's eviction included, #331), or an allocator detects a count/bitmap
/// mismatch (#350). The cache below stops writing back at detection, so nothing more
/// reaches the device, while it still takes writes. When the last
/// write-type operation running then ends ([`WriteOp`]'s drop), or at once
/// when none runs (a read's), it settles ([`Self::settle`]): it refuses
/// every write ([`FROZEN`]: `ReadOnly`, so `EROFS`), freezes the cache below
/// and logs the one line, naming the operation that met the failure.
struct LatchedCache {
    inner: Arc<dyn LatchableCache>,
    dev: DevId,
    /// Optional snapshot device backing `inner`, inspected to classify a failed
    /// write as [`TripCause::StoreFull`] vs [`TripCause::Device`] (#655).
    snap: Option<Arc<SnapDevice>>,
    state: AtomicU8,
    /// The winning trip's cause (`Device`, `StoreFull`, or allocator `Corrupt`).
    /// The lock serializes cause publication with the state transition; the slot
    /// is read only together with the state (#350, #655).
    trip_cause: crate::sync::SpinLock<Option<TripCause>>,
    /// Write-type operations running ([`WriteOp`]s alive).
    ops: AtomicUsize,
    /// The thread whose call met the failure ([`NO_THREAD`] before).
    tripper: AtomicU64,
    /// The innermost write-type operation of [`Self::tripper`]'s that was
    /// running then, named when it ends; none for a read outside one.
    failed_op: crate::sync::SpinLock<Option<&'static str>>,
}

impl LatchedCache {
    /// Over `inner`, which from now on stops writing back at its first
    /// failed device write or flush.
    fn new(inner: Arc<dyn LatchableCache>, dev: DevId, snap: Option<Arc<SnapDevice>>) -> Self {
        inner.stop_writeback_on_failure();
        Self {
            inner,
            dev,
            snap,
            state: AtomicU8::new(HEALTHY),
            trip_cause: crate::sync::SpinLock::new(None),
            ops: AtomicUsize::new(0),
            tripper: AtomicU64::new(NO_THREAD),
            failed_op: crate::sync::SpinLock::new(None),
        }
    }

    fn healthy(&self) -> bool {
        self.state.load(Ordering::SeqCst) == HEALTHY
    }

    /// Settled: writes into the cache are refused too.
    fn frozen(&self) -> bool {
        self.state.load(Ordering::SeqCst) == FROZEN
    }

    /// Winning trip cause, if the latch has tripped.
    fn cause(&self) -> Option<TripCause> {
        if self.healthy() {
            return None;
        }
        self.trip_cause.lock().clone()
    }

    /// Trip for a device failure, full snapshot store, or allocator corruption,
    /// publishing its cause and thread together. Only the first non-recoverable
    /// cause wins; a [`TripCause::StoreFull`] trip escalates to [`TripCause::Device`]
    /// or [`TripCause::Corrupt`] if a fatal error is observed afterward so live
    /// `undo` cannot reset a volume whose corruption may predate the snapshot
    /// (#350, #655, #658).
    fn trip(&self, new_cause: TripCause) {
        let mut cause = self.trip_cause.lock();
        if self.state.compare_exchange(HEALTHY, TRIPPED, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            if *cause == Some(TripCause::StoreFull) && new_cause != TripCause::StoreFull {
                let already_frozen = self.state.load(Ordering::SeqCst) == FROZEN;
                *cause = Some(new_cause.clone());
                drop(cause);
                if already_frozen {
                    // `settle()` already logged "until undo or reboot", which
                    // is no longer true after escalation; log once now.
                    match new_cause {
                        TripCause::Corrupt(corruption) => error!(
                            target: "vfs",
                            "ext4 {:?}: escalated from snapshot store full: found {corruption}; \
                             the volume is read-only until reboot (errors=remount-ro); run e2fsck -f",
                            self.dev
                        ),
                        TripCause::Device => error!(
                            target: "vfs",
                            "ext4 {:?}: escalated from snapshot store full: device write failed; \
                             the volume is read-only until reboot (errors=remount-ro); run e2fsck -f",
                            self.dev
                        ),
                        TripCause::StoreFull => {}
                    }
                }
                return;
            }
            drop(cause);
            if let TripCause::Corrupt(corruption) = new_cause {
                debug!(target: "vfs", "ext4 {:?}: also found {corruption}; keeping the first failure cause", self.dev);
            }
            return;
        }
        *cause = Some(new_cause);
        self.tripper.store(thread_id(), Ordering::SeqCst);
    }

    fn device_or_store_full(&self) -> TripCause {
        if self.snap.as_ref().is_some_and(|s| s.is_store_full()) { TripCause::StoreFull } else { TripCause::Device }
    }

    /// Whether the underlying block cache has any pinned slots (#658).
    fn has_pinned_slots(&self) -> bool {
        self.inner.has_pinned_slots()
    }

    /// Discard every cached block (clean and dirty) without writeback (#658).
    fn invalidate_all(&self) -> Result<(), BlockError> {
        self.inner.invalidate_all()
    }

    /// Stop writeback and trip the latch with [`TripCause::Device`] when a
    /// direct snapshot-engine I/O operation (`snap`, `commit`, `undo`,
    /// `mark_clean`, `clear_clean`) fails outside `BlockCache` (#655).
    fn trip_device(&self, op: &'static str) {
        self.inner.stop_writeback();
        self.trip(TripCause::Device);
        self.name_failed_op(op);
        if self.ops.load(Ordering::SeqCst) == 0 {
            self.settle();
        }
    }

    /// Force the latch to [`FROZEN`] with [`TripCause::Device`], even if it was
    /// previously tripped with [`TripCause::StoreFull`] (M11 N2, #658: a failure
    /// during live `undo` after the commit point leaves the volume state unknown).
    fn force_trip_device(&self, op: &'static str, err: impl fmt::Display) {
        // Freeze the cache with no SpinLock held (`inner` uses Lock 7 `SleepMutex`).
        self.inner.freeze();
        let should_log = {
            let mut cause = self.trip_cause.lock();
            let prev = self.state.swap(FROZEN, Ordering::SeqCst);
            let escalate = prev == HEALTHY || *cause == Some(TripCause::StoreFull);
            if escalate {
                *cause = Some(TripCause::Device);
            }
            escalate
        };
        if should_log {
            *self.failed_op.lock() = Some(op);
            error!(
                target: "vfs",
                "ext4 {:?}: {op} failed ({err}); the volume is read-only until reboot \
                 (errors=remount-ro); run e2fsck -f",
                self.dev
            );
        }
    }

    /// Reset a [`TripCause::StoreFull`] latch after live `undo` freed store
    /// blocks and invalidated dirty cached blocks (M11 N2, #658).
    ///
    /// Returns `Ok(())` only if the latch is healthy or StoreFull was reset cleanly.
    /// Returns `Err` with writeback frozen if dirty blocks remain or the audit
    /// worker escalated the latch before or during the reset.
    /// Caller must hold `GateClosed`; the audit worker can still trip outside the gate.
    fn reset_store_full(&self) -> Result<(), BlockError> {
        match *self.trip_cause.lock() {
            None => return Ok(()),
            Some(TripCause::StoreFull) => {}
            // live_undo admits only healthy/StoreFull volumes. A fatal cause
            // here was raised while undo ran, even before this reset began.
            Some(TripCause::Device | TripCause::Corrupt(_)) => return Err(BlockError::Io),
        }
        // Resume the cache with no SpinLock held (`inner` uses Lock 7 `SleepMutex`).
        if let Some(ref snap) = self.snap {
            snap.clear_store_full();
        }
        if let Err(err) = self.inner.resume_writeback() {
            self.force_trip_device("undo", err);
            return Err(err);
        }
        *self.failed_op.lock() = None;
        {
            let mut cause = self.trip_cause.lock();
            if *cause != Some(TripCause::StoreFull) {
                // The audit worker bypasses the snap gate and may have escalated
                // to Device before resume_writeback. Never leave its cache thawed.
                drop(cause);
                self.inner.freeze();
                return Err(BlockError::Io);
            }
            *cause = None;
            self.tripper.store(NO_THREAD, Ordering::SeqCst);
            self.state.store(HEALTHY, Ordering::SeqCst);
        }
        Ok(())
    }

    /// Stop writeback on a bitmap mismatch, leaving cache writes available
    /// for running operations' undo. An earlier non-recoverable device failure
    /// keeps its cause (#350), whereas a recoverable [`TripCause::StoreFull`]
    /// trip escalates to [`TripCause::Corrupt`] so live `undo` cannot reset a
    /// corrupt volume (#658).
    fn trip_corrupt(&self, corruption: &Corrupt) {
        self.inner.stop_writeback();
        if self.inner.first_failure().is_some() && self.device_or_store_full() != TripCause::StoreFull {
            self.trip(TripCause::Device);
            debug!(target: "vfs", "ext4 {:?}: also found {corruption}; keeping the first failure cause", self.dev);
        } else {
            self.trip(TripCause::Corrupt(corruption.clone()));
        }
    }

    /// Write-type operation `op` of the tripping thread ends: the first so
    /// named (the innermost) is the one that met the failure.
    fn name_failed_op(&self, op: &'static str) {
        self.failed_op.lock().get_or_insert(op);
    }

    /// No write-type operation runs any more (or a read met the failure
    /// outside one): if a device failure, full snapshot store, or allocator
    /// corruption tripped the latch (and nobody settled it yet),
    /// refuse every write from now on, freeze the cache below and log it,
    /// once, naming the operation that met the failure.
    fn settle(&self) {
        if self.state.compare_exchange(TRIPPED, FROZEN, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return;
        }
        self.inner.freeze();
        let op = self.failed_op.lock().unwrap_or("a read's eviction");
        let cause = self.trip_cause.lock().clone().unwrap_or(TripCause::Device);
        match cause {
            TripCause::Corrupt(corruption) => {
                error!(
                    target: "vfs",
                    "ext4 {:?}: {op} found {corruption}; the volume is read-only until reboot \
                     (errors=remount-ro); run e2fsck -f",
                    self.dev
                );
            }
            TripCause::StoreFull => {
                error!(
                    target: "snap",
                    "ext4 {:?}: {op} failed: snapshot store is full; the volume is read-only until undo or reboot",
                    self.dev
                );
            }
            TripCause::Device => {
                let err = self.inner.first_failure().unwrap_or(BlockError::Io);
                error!(
                    target: "vfs",
                    "ext4 {:?}: {op} failed writing to the device ({err}); the volume is read-only until reboot \
                     (errors=remount-ro); run e2fsck -f",
                    self.dev
                );
            }
        }
    }

    /// `call` on the cache below, tripping if a device write failed
    /// meanwhile (or before), whatever `call` returns: a failed pre-read or
    /// a full cache fails a `write_at` with no write failing, and `ext4plus`
    /// can retry past a failed write to `Ok`.
    fn watched(&self, call: impl FnOnce() -> Result<(), BlockError>) -> Result<(), BlockError> {
        let res = call();
        if self.healthy() && self.inner.first_failure().is_some() {
            self.trip(self.device_or_store_full());
        }
        res
    }

    /// `ReadOnly` once settled; else `call`, [`Self::watched`].
    fn written(&self, call: impl FnOnce() -> Result<(), BlockError>) -> Result<(), BlockError> {
        if self.frozen() {
            return Err(BlockError::ReadOnly);
        }
        self.watched(call)
    }
}

impl BlockCacheBackend for LatchedCache {
    fn total_bytes(&self) -> u64 {
        self.inner.total_bytes()
    }

    fn read_at(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), BlockError> {
        // A read whose eviction meets the failure is served all the same
        // (the cache below looks again for a clean slot, or reads past
        // itself); with no write-type operation running, the latch settles
        // here.
        let res = self.watched(|| self.inner.read_at(byte_off, dst));
        if !self.healthy() && self.ops.load(Ordering::SeqCst) == 0 {
            self.settle();
        }
        res
    }

    fn write_at(&self, byte_off: u64, src: &[u8]) -> Result<(), BlockError> {
        self.written(|| self.inner.write_at(byte_off, src))
    }

    fn sync(&self) -> Result<(), BlockError> {
        self.written(|| self.inner.sync())
    }
}

/// `ro_compat` bits the adapter recognises (up to `ORPHAN_PRESENT`, 0x10000).
/// Any other bit forces a read-only mount, and so do the recognised ones in
/// [`DISALLOWED_RW_RO_COMPAT_BITS`].
const KNOWN_RO_COMPAT_BITS: u32 = 0x1_bfff;
/// Recognised `ro_compat` bits that still force a read-only mount
/// (ARCHITECTURE §9's `mke2fs -O ^metadata_csum,...` mask is the writable
/// profile): `BTREE_DIR` (0x4), `GDT_CSUM` (0x10), `QUOTA` (0x100),
/// `BIGALLOC` (0x200), `METADATA_CSUM` (0x400: the adapter's raw inode-table
/// and `..` writes (`zero_inline_symlink_before_unlink`,
/// `write_inline_symlink_target`, `SavedInlineSymlink::restore`,
/// `update_dir_dotdot`) never update checksums), `READONLY` (0x1000),
/// `PROJECT` (0x2000) and `ORPHAN_PRESENT` (0x10000: the orphan file has
/// entries, which `ext4plus` never processes).
const DISALLOWED_RW_RO_COMPAT_BITS: u32 = 0x0004 | 0x0010 | 0x0100 | 0x0200 | 0x0400 | 0x1000 | 0x2000 | 0x1_0000;
// A disallowed bit dropped from the known set would be reported as unknown.
const _: () = assert!(DISALLOWED_RW_RO_COMPAT_BITS & !KNOWN_RO_COMPAT_BITS == 0);

/// Where the superblock's `s_flags` is, within it.
const S_FLAGS_OFFSET: usize = 0x160;
/// Where the superblock's `s_feature_compat` is, within it.
const COMPAT_OFFSET: usize = 0x5c;
/// `s_flags`' `EXT2_FLAGS_SIGNED_HASH`.
const EXT2_FLAGS_SIGNED_HASH: u32 = 0x1;
/// `s_flags`' `EXT2_FLAGS_UNSIGNED_HASH`.
const EXT2_FLAGS_UNSIGNED_HASH: u32 = 0x2;
/// `s_feature_compat`'s `dir_index`: directories may be indexed (htree).
const COMPAT_DIR_INDEX: u32 = 0x20;

/// The reason [`forced_read_only_reason`] gives for [`DirHash::Unknown`].
const UNKNOWN_HASH_REASON: &str =
    "its directories may hash names unsigned (dir_index, but neither hash flag in s_flags), which ext4plus can't write";

/// How a volume's htree directories hash their names' bytes, by its
/// superblock. The vendored `ext4plus` hashes them unsigned when `s_flags`
/// has [`EXT2_FLAGS_UNSIGNED_HASH`], signed otherwise (#313; its release
/// always hashed signed, #308). A volume with neither flag may have been
/// indexed either way, so it mounts read-only, and a lookup there of a name
/// with a byte of 0x80 or above that misses in an htree directory walks the
/// directory's entries ([`scan_dir_for`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DirHash {
    /// `EXT2_FLAGS_SIGNED_HASH` without `EXT2_FLAGS_UNSIGNED_HASH`, or
    /// neither flag without `dir_index` (no directory has been indexed).
    /// (`ext4plus` takes the htree path by a directory's own flag, so on a
    /// volume whose `dir_index` was cleared after indexing with neither hash
    /// flag, such a directory is hashed signed, which may be wrong;
    /// `e2fsck` would clear its index.)
    Signed,
    /// `EXT2_FLAGS_UNSIGNED_HASH` (which Linux's `ext4_hash_info_init` checks
    /// first): `mke2fs` sets it where `char` is unsigned, e.g. Linux on
    /// aarch64.
    Unsigned,
    /// Neither flag, with `dir_index`: Linux since 6.2 builds with
    /// `-funsigned-char` on every architecture, so it indexes such a volume
    /// unsigned, and stamps the flag only on a mount writable from the start,
    /// not on a read-only one later remounted read-write: such a volume's
    /// directories may have been indexed unsigned without a flag saying so.
    Unknown,
}

impl DirHash {
    fn from_superblock(s_flags: u32, compat: u32) -> Self {
        if s_flags & EXT2_FLAGS_UNSIGNED_HASH != 0 {
            Self::Unsigned
        } else if s_flags & EXT2_FLAGS_SIGNED_HASH == 0 && compat & COMPAT_DIR_INDEX != 0 {
            Self::Unknown
        } else {
            Self::Signed
        }
    }

    /// The reason a volume hashing so mounts read-only, if it does.
    fn read_only_reason(self) -> Option<&'static str> {
        match self {
            Self::Signed | Self::Unsigned => None,
            Self::Unknown => Some(UNKNOWN_HASH_REASON),
        }
    }
}

/// Why a filesystem's superblock forces a read-only mount, if it does.
fn forced_read_only_reason(needs_recovery: bool, ro_compat_bits: u32, hash: DirHash) -> Option<&'static str> {
    if needs_recovery {
        Some("the journal needs recovery")
    } else if let Some(why) = hash.read_only_reason() {
        Some(why)
    } else if ro_compat_bits & !KNOWN_RO_COMPAT_BITS != 0 {
        Some("unknown ro_compat feature")
    } else if ro_compat_bits & DISALLOWED_RW_RO_COMPAT_BITS != 0 {
        Some("ro_compat feature not supported for writing (metadata_csum, quota, bigalloc, orphan_present, ...)")
    } else {
        None
    }
}

/// Lowest free-block count at which `create`/`mkdir`/`symlink` still allocate
/// an inode. Linking the new entry can need a block for the directory (plus
/// an extent-index or indirect block), `mkdir` one for the new directory and
/// a long symlink up to 4 for its target; with fewer free blocks the link
/// could fail with `ENOSPC` after the inode is allocated, and without a free
/// directory slot that inode couldn't be released (`discard_orphan`).
const CREATE_RESERVE_BLOCKS: u64 = 8;

/// The most links an inode may have (Linux's `EXT4_LINK_MAX`): `mkdir` in a
/// directory already at it is refused.
const EXT4_LINK_MAX: u32 = 65_000;

/// `ext4plus::file::write_at` writes at most one filesystem block per call on
/// block-mapped files and may stop short (e.g. out of space): loop until all
/// of `buf` is written, a zero-length write counting as out of space.
fn ext4_write_all(ext4: &Ext4, disk: &mut Inode, buf: &[u8], offset: u64) -> Result<(), Ext4Error> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = ext4_write_at(ext4, disk, &buf[done..], offset + done as u64)?;
        if n == 0 {
            return Err(Ext4Error::NoSpace);
        }
        done += n;
    }
    Ok(())
}

/// Fill `buf` from `offset` (stopping early only at the end of the file).
fn ext4_read_full(ext4: &Ext4, disk: &Inode, buf: &mut [u8], offset: u64) -> Result<usize, Ext4Error> {
    let mut got = 0usize;
    while got < buf.len() {
        let n = ext4_read_at(ext4, disk, &mut buf[got..], offset + got as u64)?;
        if n == 0 {
            break;
        }
        got += n;
    }
    Ok(got)
}

/// `Exist` if `dir` has an entry `name`, nothing if it hasn't, and any other
/// lookup error (an unreadable directory block) as itself: never "absent".
fn ensure_absent(dir: &Dir, name: DirEntryName<'_>) -> Result<(), VfsError> {
    match dir.get_entry(name) {
        Ok(_) => Err(VfsError::Exist),
        Err(Ext4Error::NotFound) => Ok(()),
        Err(e) => Err(map_ext4_err(e)),
    }
}

/// The largest file `ext4plus` can map with `block_size` blocks: with
/// extents, 2^32 - 1 logical blocks; block-mapped, the smallest of 12 direct
/// blocks plus the single, double and triple indirect trees, that same
/// logical-block limit, and 2^32 - 1 512-byte sectors (`i_blocks` without
/// `HUGE_FILE`). Linux also caps extent files at 2^32 - 1 sectors without
/// `huge_file`; this adapter follows `ext4plus`, which doesn't.
fn max_file_size(block_size: u64, extents: bool) -> u64 {
    let extent_limit = u64::from(u32::MAX).saturating_mul(block_size);
    if extents {
        return extent_limit;
    }
    let per = block_size / 4;
    let blocks = 12u64
        .saturating_add(per)
        .saturating_add(per.saturating_mul(per))
        .saturating_add(per.saturating_mul(per).saturating_mul(per));
    blocks.saturating_mul(block_size).min(extent_limit).min(u64::from(u32::MAX) * 512)
}

/// `NoSpc` unless at least [`CREATE_RESERVE_BLOCKS`] blocks are free.
fn ensure_create_reserve(ext4: &Ext4) -> Result<(), VfsError> {
    if ext4.superblock().free_blocks_count() < CREATE_RESERVE_BLOCKS {
        return Err(VfsError::NoSpc);
    }
    Ok(())
}

/// Zero-sized error markers boxed into `Ext4Error::Io` so `BcacheIo` error
/// paths (including post-commit live `undo` step 6b/7 failure paths) perform
/// zero heap allocations (`Box::new` on a ZST never calls `alloc`; #658).
#[derive(Debug)]
struct BcacheReadOnlyErr;

impl fmt::Display for BcacheReadOnlyErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "block cache error: {}", BlockError::ReadOnly)
    }
}

impl Error for BcacheReadOnlyErr {}

#[derive(Debug)]
struct BcacheIoErr;

impl fmt::Display for BcacheIoErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "block cache error: {}", BlockError::Io)
    }
}

impl Error for BcacheIoErr {}

fn box_bcache_err(err: BlockError) -> Box<dyn Error + Send + Sync + 'static> {
    match err {
        BlockError::ReadOnly => Box::new(BcacheReadOnlyErr),
        _ => Box::new(BcacheIoErr),
    }
}

#[derive(Clone)]
struct BcacheIo(SharedBlockCache);

impl Ext4Read for BcacheIo {
    fn read(&self, start_byte: u64, dst: &mut [u8]) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.0.read_at(start_byte, dst).map_err(box_bcache_err)
    }
}

impl Ext4Write for BcacheIo {
    /// Latch allocator corruption before retries or undo can hide it (#350).
    fn on_allocation_corruption(&self, corruption: &Corrupt) {
        self.0.trip_corrupt(corruption);
    }

    fn write(&self, start_byte: u64, src: &[u8]) -> Result<(), Box<dyn Error + Send + Sync + 'static>> {
        self.0.write_at(start_byte, src).map_err(box_bcache_err)
    }
}

/// A block-cache error as the filesystem reports it: `EROFS` for a
/// read-only device, else `EIO` (an address past the device comes from the
/// filesystem's own metadata, not from the caller's arguments).
fn map_block_error(err: &BlockError) -> VfsError {
    match err {
        BlockError::ReadOnly => VfsError::RoFs,
        _ => VfsError::Io,
    }
}

fn map_ext4_err(err: Ext4Error) -> VfsError {
    match err {
        Ext4Error::NotFound => VfsError::NoEnt,
        Ext4Error::AlreadyExists => VfsError::Exist,
        Ext4Error::IsADirectory => VfsError::IsDir,
        Ext4Error::NotADirectory => VfsError::NotDir,
        Ext4Error::Readonly => VfsError::RoFs,
        Ext4Error::NoSpace => VfsError::NoSpc,
        Ext4Error::PathTooLong => VfsError::NameTooLong,
        Ext4Error::NotASymlink | Ext4Error::MalformedPath | Ext4Error::NotAbsolute | Ext4Error::DotEntry => {
            VfsError::Inval
        }
        Ext4Error::TooManySymlinks => VfsError::Loop,
        Ext4Error::FileTooLarge => VfsError::FBig,
        Ext4Error::Io(ref inner) => {
            if inner.is::<BcacheReadOnlyErr>() {
                VfsError::RoFs
            } else {
                VfsError::Io
            }
        }
        _ => VfsError::Io,
    }
}

#[derive(Clone, Copy)]
struct Ext4DiskLayout {
    inode_count: u64,
    reserved_blocks: u64,
    inode_size: u16,
    inodes_per_group: u32,
    desc_size: u16,
    /// The block size, the groups' blocks and the volume's, checked: where
    /// a block is on the device and where its bitmap bit is (#330).
    geometry: Geometry,
}

/// A group descriptor's block-number fields; each one's high half is
/// `BG_HI` bytes further on, on a 64-bit volume.
const BG_BLOCK_BITMAP: usize = 0x0;
const BG_INODE_BITMAP: usize = 0x4;
const BG_INODE_TABLE: usize = 0x8;
const BG_HI: usize = 0x20;

impl Ext4DiskLayout {
    /// The layout in superblock `sb`; a refusal is logged with `dev` and
    /// what was refused.
    fn from_superblock_bytes(sb: &[u8; 1024], dev: DevId) -> Result<Self, VfsError> {
        let refuse = |why: &dyn core::fmt::Display| {
            warn!(target: "vfs", "ext4 on {dev:?}: refusing to mount: {why}");
            VfsError::Inval
        };
        let geometry = Geometry::from_superblock(sb).map_err(|e| refuse(&e))?;
        let inodes_per_group = u32::from_le_bytes(sb[0x28..0x2c].try_into().unwrap());
        if inodes_per_group == 0 {
            return Err(refuse(&"s_inodes_per_group 0"));
        }
        let inode_size = u16::from_le_bytes(sb[0x58..0x5a].try_into().unwrap());
        let desc_size = if geometry.is_64bit() { u16::from_le_bytes(sb[0xfe..0x100].try_into().unwrap()) } else { 32 };
        if geometry.is_64bit() && desc_size != 64 {
            return Err(refuse(&format_args!("s_desc_size {desc_size} on a 64-bit volume, not 64")));
        }
        let inode_count = u64::from(u32::from_le_bytes(sb[0..4].try_into().unwrap()));
        let reserved_low = u64::from(u32::from_le_bytes(sb[8..12].try_into().unwrap()));
        let reserved_high =
            if geometry.is_64bit() { u64::from(u32::from_le_bytes(sb[0x154..0x158].try_into().unwrap())) } else { 0 };
        Ok(Self {
            inode_count,
            reserved_blocks: reserved_low | (reserved_high << 32),
            inode_size,
            inodes_per_group,
            desc_size,
            geometry,
        })
    }

    fn block_size(&self) -> u64 {
        self.geometry.block_size()
    }

    /// Block `block`'s first byte on the device; `Inval` for block 0 or a
    /// block past the volume (a map or descriptor naming one is corrupt).
    fn block_byte(&self, block: u64) -> Result<u64, VfsError> {
        self.geometry.block_byte(block).ok_or(VfsError::Inval)
    }

    /// Group `bg_idx`'s descriptor field at `field` ([`BG_BLOCK_BITMAP`],
    /// [`BG_INODE_TABLE`]), with its high half on a 64-bit volume: a block
    /// number.
    fn group_block(&self, bcache: &SharedBlockCache, bg_idx: u32, field: usize) -> Result<u64, VfsError> {
        let bgd_start_block: u64 = if self.block_size() == 1024 { 2 } else { 1 };
        let desc_sz = u64::from(self.desc_size);
        let bgd_per_block = self.block_size() / desc_sz;
        let bgd_block = bgd_start_block + u64::from(bg_idx) / bgd_per_block;
        let bgd_off = (u64::from(bg_idx) % bgd_per_block) * desc_sz;
        let bgd_byte = bgd_block * self.block_size() + bgd_off;

        let mut bgd = [0u8; 64];
        let read_len = usize::from(self.desc_size).min(bgd.len());
        bcache.read_at(bgd_byte, &mut bgd[..read_len]).map_err(|e| map_block_error(&e))?;

        let lo = u32::from_le_bytes(bgd[field..field + 4].try_into().unwrap());
        let hi_off = field + BG_HI;
        let hi = if self.geometry.is_64bit() && read_len >= hi_off + 4 {
            u32::from_le_bytes(bgd[hi_off..hi_off + 4].try_into().unwrap())
        } else {
            0
        };
        Ok((u64::from(hi) << 32) | u64::from(lo))
    }

    /// Whether `bit` is clear in its group's block bitmap (its block free),
    /// as `ext4plus`'s allocator would read it (through the block cache).
    fn bit_is_clear(&self, bcache: &SharedBlockCache, bit: BitmapBit) -> Result<bool, BitmapFault> {
        let bitmap = self.group_block(bcache, bit.group, BG_BLOCK_BITMAP).map_err(BitmapFault::Read)?;
        // `bit.byte` is below the block size: `Geometry`'s groups fit their
        // bitmaps.
        let off = self.block_byte(bitmap).map_err(|_| BitmapFault::Outside(bitmap))? + u64::from(bit.byte);
        let mut bits = [0u8; 1];
        bcache.read_at(off, &mut bits).map_err(|e| BitmapFault::Read(map_block_error(&e)))?;
        Ok(bits[0] & bit.mask == 0)
    }

    fn inode_disk_offset(&self, bcache: &SharedBlockCache, ino: u32) -> Result<u64, VfsError> {
        let ino_m1 = ino.checked_sub(1).ok_or(VfsError::Inval)?;
        let bg_idx = ino_m1 / self.inodes_per_group;
        let idx_in_group = ino_m1 % self.inodes_per_group;
        let inode_table_block = self.group_block(bcache, bg_idx, BG_INODE_TABLE)?;
        self.block_byte(inode_table_block)?
            .checked_add(u64::from(idx_in_group) * u64::from(self.inode_size))
            .ok_or(VfsError::Inval)
    }

    /// Inode `ino`'s `i_block` from its start, `buf`'s length of it (at
    /// most 60 bytes), read raw: what `ext4plus` doesn't hand out (a
    /// device's number, the block map as stored).
    fn read_i_block(&self, bcache: &SharedBlockCache, ino: u32, buf: &mut [u8]) -> Result<(), VfsError> {
        let off = self.inode_disk_offset(bcache, ino)?;
        bcache.read_at(off + I_BLOCK_OFFSET, buf).map_err(|e| map_block_error(&e))
    }

    /// Whether inode `ino`'s bit is set (allocated) in its group's inode
    /// bitmap on disk (M11 N2 live-undo revalidation, #658).
    fn inode_bit_is_set(&self, bcache: &SharedBlockCache, ino: u32) -> Result<bool, VfsError> {
        if ino == 0 || u64::from(ino) > self.inode_count {
            return Ok(false);
        }
        let ino_m1 = ino - 1;
        let bg_idx = ino_m1 / self.inodes_per_group;
        let idx_in_group = ino_m1 % self.inodes_per_group;
        let bitmap = self.group_block(bcache, bg_idx, BG_INODE_BITMAP)?;
        let off = self.block_byte(bitmap)? + u64::from(idx_in_group / 8);
        let mut byte = [0u8; 1];
        bcache.read_at(off, &mut byte).map_err(|e| map_block_error(&e))?;
        Ok((byte[0] & (1u8 << (idx_in_group % 8))) != 0)
    }
}

/// Where `i_block` (60 bytes: block numbers, an extent tree, a fast
/// symlink's target or a device's number) starts in an on-disk inode.
const I_BLOCK_OFFSET: u64 = 0x28;

use self::times::{InodeTimes, new_inode};

/// An inode's three times, kept as the inode holds them on disk. The fields
/// are private, so every time goes in through [`InodeTimes::from_disk`] or a
/// setter, which clamp it to what this inode can hold, and out to the disk
/// through [`InodeTimes::store`] or [`InodeTimes::store_ctime`]; a new inode
/// gets its times through [`new_inode`]. `stat` then shows what the disk
/// holds or will hold, before and after a flush or a remount (#294).
mod times {
    use core::time::Duration;

    use ext4plus::error::Ext4Error;
    use ext4plus::inode::{Inode, InodeCreationOptions, InodeFlags, InodeMode};
    use ext4plus::{Ext4, FileType};
    use lumen_vfs::ext4::{time_from_disk, time_to_disk, truncate_time};
    use lumen_vfs::{NewInode, Timespec};

    /// Which of an inode's times have their extra field (nanoseconds and the
    /// epoch bits that carry a time past 2038).
    ///
    /// `ext4plus` reads and writes each one only when the inode's
    /// `i_extra_isize` reaches it (`i_ctime_extra` from 8, `i_mtime_extra`
    /// from 12, `i_atime_extra` from 16), as Linux's `EXT4_FITS_IN_INODE`
    /// does. Two differences from Linux, both because `ext4plus` never grows
    /// `i_extra_isize`: an `i_extra_isize` of 0 on a volume with large
    /// inodes means no extra fields here, where Linux's `__ext4_iget` takes
    /// it as 32 (and writes 32 back); and a time a field is missing for is
    /// clamped here for good, where Linux grows the inode
    /// (`ext4_try_to_expand_extra_isize`) or, failing that, stores the time
    /// clamped while keeping it untruncated in memory.
    #[derive(Clone, Copy)]
    struct ExtraTimes {
        atime: bool,
        mtime: bool,
        ctime: bool,
    }

    impl ExtraTimes {
        /// Check which extra timestamp fields `ext4plus` reads/writes from
        /// `disk.entry_size()` (`128 + i_extra_isize`) without cloning `disk`
        /// (allocation-free for live `undo` step 7 revalidation, #658).
        fn of(disk: &Inode) -> Self {
            let size = disk.entry_size().get();
            Self { atime: size >= 0x8C + 4, mtime: size >= 0x88 + 4, ctime: size >= 0x84 + 4 }
        }
    }

    /// A new inode from `ext4plus`'s `create_inode`, with atime, mtime,
    /// ctime and crtime `now` as it holds them. `create_inode` sets those
    /// times before `i_extra_isize`, so it writes only the low 32 bits of the
    /// first three (no epoch: a time past 2038 would read as 1901 to 1970; no
    /// nanoseconds) and nothing of crtime (`ext4plus` places `i_crtime`, at
    /// 0x90, by `128 + i_extra_isize`, still 0 then, so it stayed 0, read as
    /// 1970 by Linux's `statx`; #303). They are set again here; the caller's next write of the inode
    /// stores them, before the inode is linked. Lumen itself reports no
    /// btime. The uid, gid and mode are already final in `create_inode`'s own write (#667).
    pub(super) fn new_inode(
        ext4: &Ext4,
        file_type: FileType,
        type_mode: InodeMode,
        owner: NewInode,
        now: Timespec,
    ) -> Result<Inode, Ext4Error> {
        let mut disk = ext4.create_inode(InodeCreationOptions {
            file_type,
            mode: type_mode | InodeMode::from_bits_retain(owner.mode & 0o7777),
            uid: owner.uid,
            gid: owner.gid,
            time: Duration::ZERO,
            flags: InodeFlags::empty(),
        })?;
        let mut times = InodeTimes::from_disk(&disk);
        times.set_atime(now);
        times.modified(now);
        times.store(&mut disk);
        // `set_crtime` writes `i_crtime_extra` (0x94) only when `entry_size` reaches it.
        disk.set_crtime(time_to_disk(now, disk.entry_size().get() >= 0x94 + 4));
        Ok(disk)
    }

    #[derive(Clone, Copy)]
    pub(super) struct InodeTimes {
        atime: Timespec,
        mtime: Timespec,
        ctime: Timespec,
        extra: ExtraTimes,
    }

    impl InodeTimes {
        /// `disk`'s times. The clamp is defensive: it changes nothing
        /// `ext4plus` decodes (its getters' range is its setters'), so a
        /// loaded inode needs no write-back; it keeps the invariant local.
        /// A corrupt extra word whose nanoseconds are 1e9 or more is carried
        /// into the seconds by `ext4plus`'s `Duration::new`, which can cross
        /// the base word's sign bit (base `0x7fff_ffff`, extra `0xffff_fffc`
        /// reads as 1901 here and 2038 in Linux): garbage in, garbage out.
        pub(super) fn from_disk(disk: &Inode) -> Self {
            let extra = ExtraTimes::of(disk);
            Self {
                atime: truncate_time(time_from_disk(disk.atime()), extra.atime),
                mtime: truncate_time(time_from_disk(disk.mtime()), extra.mtime),
                ctime: truncate_time(time_from_disk(disk.ctime()), extra.ctime),
                extra,
            }
        }

        pub(super) fn atime(&self) -> Timespec {
            self.atime
        }

        pub(super) fn mtime(&self) -> Timespec {
            self.mtime
        }

        pub(super) fn ctime(&self) -> Timespec {
            self.ctime
        }

        /// Each setter keeps the time as this inode holds it: Linux's
        /// `timestamp_truncate` (seconds clamped to the range, nanoseconds
        /// gone if that changed the second, whole seconds without the extra
        /// field), applied per field from `i_extra_isize`; see
        /// [`ExtraTimes`] for how that differs from Linux.
        pub(super) fn set_atime(&mut self, ts: Timespec) {
            self.atime = truncate_time(ts, self.extra.atime);
        }

        pub(super) fn set_mtime(&mut self, ts: Timespec) {
            self.mtime = truncate_time(ts, self.extra.mtime);
        }

        pub(super) fn set_ctime(&mut self, ts: Timespec) {
            self.ctime = truncate_time(ts, self.extra.ctime);
        }

        /// The contents changed at `now`: mtime and ctime.
        pub(super) fn modified(&mut self, now: Timespec) {
            self.set_mtime(now);
            self.set_ctime(now);
        }

        /// Write all three to `disk` (not yet to the device). Each is already
        /// what the inode holds, so it reads back unchanged.
        pub(super) fn store(&self, disk: &mut Inode) {
            disk.set_atime(time_to_disk(self.atime, self.extra.atime));
            disk.set_mtime(time_to_disk(self.mtime, self.extra.mtime));
            self.store_ctime(disk);
        }

        /// Write ctime alone to `disk`.
        pub(super) fn store_ctime(&self, disk: &mut Inode) {
            disk.set_ctime(time_to_disk(self.ctime, self.extra.ctime));
        }
    }
}

/// A live directory record's inode number and name bytes.
type LiveRecord<'a> = (u32, &'a [u8]);

/// What is wrong with a directory record, for the warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BadRecord {
    /// Fewer than 8 bytes left in the block for its header.
    ShortHeader,
    /// `rec_len` below 8, which would never move on.
    RecLenTooSmall,
    /// `rec_len` running past the end of its block.
    PastBlock,
    /// `name_len` running past `rec_len`.
    NamePastRecord,
}

/// The directory record at `off` in `block`: its `rec_len`, and, if it is
/// live (inode not 0), its inode number and name bytes. A block's records
/// chain by `rec_len` to its end, as `ext4plus`'s `ReadDir` walks them;
/// records with inode 0 are free space, the checksum tail, or an htree's
/// index nodes (the root's index sits inside `..`'s `rec_len`, so it is
/// never read as records).
fn dir_record(block: &[u8], off: usize) -> Result<(usize, Option<LiveRecord<'_>>), BadRecord> {
    let header = block.get(off..off + 8).ok_or(BadRecord::ShortHeader)?;
    let ino = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let rec_len = usize::from(u16::from_le_bytes([header[4], header[5]]));
    if rec_len < 8 {
        return Err(BadRecord::RecLenTooSmall);
    }
    if off + rec_len > block.len() {
        return Err(BadRecord::PastBlock);
    }
    if ino == 0 {
        return Ok((rec_len, None));
    }
    let name_len = usize::from(header[6]);
    if 8 + name_len > rec_len {
        return Err(BadRecord::NamePastRecord);
    }
    Ok((rec_len, Some((ino, &block[off + 8..off + 8 + name_len]))))
}

/// A live directory record found by [`LiveDirents`].
struct LiveDirent {
    /// Its byte position in the directory's data: the `readdir` cursor.
    pos: u64,
    ino: u32,
    name: Vec<u8>,
}

/// Why [`LiveDirents`] stopped.
enum WalkError {
    /// A block couldn't be read: the read's own error.
    Read(VfsError),
    /// A malformed record at this position.
    Record(u64, BadRecord),
}

/// A directory's live records in order, with their byte positions, read a
/// block at a time (one block-sized buffer, the blocks read only as far as
/// the walk goes), beside `ReadDir`, which checks each block's checksum but
/// doesn't say where an entry sits.
struct LiveDirents<'a> {
    ext4: &'a Ext4,
    inode: Inode,
    size: u64,
    block: Vec<u8>,
    /// The loaded block's position, `None` before the first.
    block_at: Option<u64>,
    /// The next record's offset in the loaded block.
    off: usize,
}

impl<'a> LiveDirents<'a> {
    fn new(ext4: &'a Ext4, inode: Inode, block_size: usize) -> Self {
        let size = inode.size_in_bytes();
        Self { ext4, inode, size, block: alloc::vec![0; block_size], block_at: None, off: block_size }
    }

    /// The next live record, `None` at the end of the directory's data.
    fn next(&mut self) -> Result<Option<LiveDirent>, WalkError> {
        let bs = self.block.len();
        loop {
            if self.off >= bs {
                let at = self.block_at.map_or(0, |b| b + bs as u64);
                if at >= self.size {
                    return Ok(None);
                }
                self.block.fill(0);
                ext4_read_at(self.ext4, &self.inode, &mut self.block, at)
                    .map_err(|e| WalkError::Read(map_ext4_err(e)))?;
                self.block_at = Some(at);
                self.off = 0;
            }
            let block_at = self.block_at.unwrap_or(0);
            let pos = block_at + self.off as u64;
            let (rec_len, live) = dir_record(&self.block, self.off).map_err(|why| WalkError::Record(pos, why))?;
            self.off += rec_len;
            if let Some((ino, name)) = live {
                return Ok(Some(LiveDirent { pos, ino, name: name.to_vec() }));
            }
        }
    }
}

fn map_file_type(ft: FileType) -> InodeType {
    match ft {
        FileType::Regular => InodeType::File,
        FileType::Directory => InodeType::Dir,
        FileType::Symlink => InodeType::Symlink,
        FileType::CharacterDevice => InodeType::CharDevice,
        FileType::BlockDevice => InodeType::BlockDevice,
        FileType::Fifo => InodeType::Fifo,
        FileType::Socket => InodeType::Socket,
    }
}

/// Classify i_block with the same rule used before allowing a writable mount.
fn inode_block_kind(inner: &Ext4FsInner, inode: &Inode) -> Result<lumen_vfs::ext4::IBlockKind, VfsError> {
    let off = inner.layout.inode_disk_offset(&inner.bcache, inode.index.get())?;
    let mut raw = [0; 128];
    inner.bcache.read_at(off, &mut raw).map_err(|e| map_block_error(&e))?;
    lumen_vfs::ext4::i_block_kind_raw(&raw, inner.layout.geometry.is_64bit(), inner.layout.block_size())
        .map_err(|lumen_vfs::ext4::InlineDataFlag| VfsError::Io)
}

fn is_inline_symlink(inner: &Ext4FsInner, inode: &Inode) -> Result<bool, VfsError> {
    Ok(inode_block_kind(inner, inode)? == lumen_vfs::ext4::IBlockKind::FastSymlink)
}

/// Fast symlinks and non-extent special inodes hold text or rdev, not blocks.
fn i_block_holds_no_block_numbers(inner: &Ext4FsInner, inode: &Inode) -> Result<bool, VfsError> {
    Ok(matches!(
        inode_block_kind(inner, inode)?,
        lumen_vfs::ext4::IBlockKind::FastSymlink | lumen_vfs::ext4::IBlockKind::Special
    ))
}

fn entry_name(name: &[u8]) -> Result<DirEntryName<'_>, VfsError> {
    if name.len() > lumen_vfs::NAME_MAX {
        return Err(VfsError::NameTooLong);
    }
    DirEntryName::try_from(name).map_err(|_| VfsError::Inval)
}

/// Most uncached pages `prepare_detach` reads looking for an open file's
/// on-disk data before refusing the unlink with `ENOSPC` (128 MiB, four times
/// the detached quota).
const DETACHED_SCAN_LIMIT_PAGES: usize = 4 * page_cache::DETACHED_QUOTA_PAGES;

/// One mounted filesystem's state behind Lock 6.
///
/// `nlink` ([`NlinkBounds`]) holds in-memory corrections to on-disk
/// `links_count`s. A namespace operation that fails part-way (a write error
/// after `ext4plus` already changed one count) rolls the counts back, and if
/// a rollback write fails too, the disk keeps a count that disagrees with the
/// entries that really exist. The bounds record what the count must be (at
/// least a floor, at most a ceiling, or exactly both): `get_or_create_inode`
/// applies them when an inode is (re)loaded, so `nlink` stays right after the
/// inode is evicted from the cache, and the next namespace operation on that
/// inode writes the corrected count before it changes it. A bound is cleared
/// as soon as a write of the right count lands. They live only in memory: if
/// the volume is unmounted or the machine reboots first, the disk keeps the
/// wrong count until `e2fsck` fixes it.
///
/// Setting a bound (`set_nlink_exact`, `record_nlink_floor`, and a failed
/// `raise_links_or_floor`) first reads the disk count: if the disk already
/// agrees there is nothing to keep, and if it
/// doesn't (or can't be read) the bound is kept and logged at `error`, once
/// per change of the bound, because that is the one place a failed undo of a
/// `links_count` leaves the disk wrong.
struct Ext4FsInner {
    dev: DevId,
    ext4: Ext4,
    /// The same seam as [`Ext4Shared::cache`] (one `LatchedCache`), here
    /// for the adapter's raw reads and writes under Lock 6.
    bcache: SharedBlockCache,
    layout: Ext4DiskLayout,
    live_inodes: BTreeMap<u32, Weak<Ext4Inode>>,
    nlink: NlinkBounds,
}

impl Ext4FsInner {
    fn apply_nlink_bounds(&self, disk_ino: u32, raw_nlink: u32) -> u32 {
        self.nlink.apply(disk_ino, raw_nlink)
    }

    /// The on-disk `links_count` of `disk_ino`, if it can be read.
    fn disk_links_count(&self, disk_ino: u32) -> Option<u32> {
        read_disk_nlink(&self.ext4, NonZeroU32::new(disk_ino)?)
    }

    fn log_kept_bound(&self, disk_ino: u32, disk: Option<u32>, kept: &str) {
        let disk = disk.map_or_else(|| String::from("unreadable"), |n| alloc::format!("{n}"));
        // On a volume a failed write made read-only (#349) no write lands
        // again: the bound stays until reboot.
        let until = if self.bcache.healthy() {
            "until a write lands; run e2fsck if the volume is unmounted first"
        } else {
            "until reboot (the volume is read-only); run e2fsck"
        };
        error!(
            target: "vfs",
            "ext4 {:?} inode {disk_ino}: links_count on disk is {disk}, keeping {kept} in memory {until}",
            self.dev
        );
    }

    /// Require at least `min_nlink` links for `disk_ino` (a count that a
    /// failed write may have left too low on disk). Nothing is kept when the
    /// disk count is already at least that.
    fn record_nlink_floor(&mut self, disk_ino: u32, min_nlink: u32) {
        if min_nlink == 0 {
            return;
        }
        let disk = self.disk_links_count(disk_ino);
        if self.nlink.raise_floor(disk_ino, disk, min_nlink) {
            self.log_kept_floor(disk_ino, disk);
        }
    }

    /// Log the floor `disk_ino` now keeps ([`Self::log_kept_bound`]).
    fn log_kept_floor(&self, disk_ino: u32, disk: Option<u32>) {
        let floor = self.nlink.floor(disk_ino);
        self.log_kept_bound(disk_ino, disk, &alloc::format!("at least {floor}"));
    }

    /// Pin `disk_ino`'s link count to `exact` (the entries that really
    /// exist) when a write of that count failed. Nothing is kept when the disk
    /// already holds `exact`.
    fn set_nlink_exact(&mut self, disk_ino: u32, exact: u32) {
        let disk = self.disk_links_count(disk_ino);
        if self.nlink.reconcile(disk_ino, disk, exact) {
            self.log_kept_bound(disk_ino, disk, &alloc::format!("{exact}"));
        }
    }

    fn clear_nlink_bounds(&mut self, disk_ino: u32) {
        self.nlink.clear(disk_ino);
    }

    /// `disk`'s count with its bounds applied, as ext4 stores it
    /// ([`links_u16`]).
    fn bounded_links(&self, disk: &Inode) -> u16 {
        links_u16(self.apply_nlink_bounds(disk.index.get(), u32::from(disk.links_count())))
    }

    /// Put `links`, `disk`'s count with its bounds applied, on disk before
    /// an operation changes it, if the disk holds another; its bounds are
    /// cleared once that lands.
    fn store_bounded_links(&mut self, disk: &mut Inode, links: u16) -> Result<(), VfsError> {
        if disk.links_count() != links {
            disk.set_links_count(links);
            disk.write(&self.ext4).map_err(map_ext4_err)?;
            self.clear_nlink_bounds(disk.index.get());
        }
        Ok(())
    }

    /// A `Dir::link` of `dname` into `dir` failed, after raising `ino`'s
    /// count from `before` maybe: if the entry isn't there, that count goes
    /// back ([`Self::write_links_or_pin`]); if it is, the link landed and the
    /// count stands; if the directory can't be read back, at least `before`
    /// is kept ([`Self::record_nlink_floor`]).
    fn undo_failed_link(&mut self, dir: NonZeroU32, dname: DirEntryName<'_>, ino: NonZeroU32, before: u32) {
        match dir_entry_absent(&self.ext4, dir, dname) {
            Ok(true) => {
                let _ = self.write_links_or_pin(ino, links_u16(before));
            }
            Ok(false) => {}
            Err(_) => self.record_nlink_floor(ino.get(), before),
        }
    }

    /// Take the `..` link of a directory that left `parent_ino` (removed,
    /// replaced by a rename, or moved to another parent) off its count on
    /// disk (its bounds applied first): cleared once written, pinned in
    /// memory when the write fails. When the parent can't be read,
    /// `if_unread` (its count in memory less that link) is pinned instead.
    /// Returns the count for memory and the error.
    fn remove_dotdot_link(&mut self, parent_ino: NonZeroU32, if_unread: u32) -> (u32, Option<VfsError>) {
        let mut parent = match Inode::read(&self.ext4, parent_ino) {
            Ok(p) => p,
            Err(e) => {
                self.set_nlink_exact(parent_ino.get(), if_unread);
                return (if_unread, Some(map_ext4_err(e)));
            }
        };
        let p_new = self.apply_nlink_bounds(parent_ino.get(), u32::from(parent.links_count())).saturating_sub(1);
        parent.set_links_count(links_u16(p_new));
        if let Err(e) = parent.write(&self.ext4) {
            self.set_nlink_exact(parent_ino.get(), p_new);
            return (p_new, Some(map_ext4_err(e)));
        }
        self.clear_nlink_bounds(parent_ino.get());
        (p_new, None)
    }

    /// A directory `dir_ino` moved from `old_parent` to `new_parent`: point
    /// its `..` at the new one ([`update_dir_dotdot`]). A failure is logged,
    /// since nothing in memory records it: the disk's `..` then still names
    /// the old parent, and lookups of `..` read it from there, until e2fsck.
    fn rewrite_dotdot_or_log(
        &self,
        dir_ino: NonZeroU32,
        old_parent: NonZeroU32,
        new_parent: NonZeroU32,
    ) -> Result<(), VfsError> {
        let res = update_dir_dotdot(&self.ext4, dir_ino.get(), new_parent.get());
        if let Err(e) = &res {
            error!(
                target: "vfs",
                "ext4 {:?} directory inode {dir_ino}: moved from directory {old_parent} to {new_parent}, but \
                 rewriting its .. failed: {e:?}; it may still name {old_parent}; run e2fsck",
                self.dev
            );
        }
        res
    }

    /// An unlink or rmdir took `disk_ino`'s last entry out of `parent_ino`
    /// and then failed freeing it (`delete_file`): it may be left
    /// half-freed (zeroed but allocated, or its group's counts stale).
    fn log_failed_free(&self, parent_ino: NonZeroU32, disk_ino: u32, err: &VfsError) {
        error!(
            target: "vfs",
            "ext4 {:?} directory {parent_ino}: freeing inode {disk_ino}, whose last entry went, failed: {err:?}; \
             run e2fsck",
            self.dev
        );
    }

    /// An unlink or rmdir failed and `parent_ino` can't be read back, but
    /// `delete_file` had begun freeing `disk_ino`'s blocks (`block`, the
    /// first it frees, is free) without zeroing it: it is forgotten, not
    /// kept live with blocks a new file may get (#330). Some or all of its
    /// blocks are free; the rest, and the inode itself, stay allocated for
    /// `e2fsck`.
    fn log_forgot_freed_blocks(&self, op: &str, parent_ino: NonZeroU32, disk_ino: u32, block: u64) {
        #[cfg(feature = "ktest")]
        ktest_util::FREED_BLOCKS_ARM.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        error!(
            target: "vfs",
            "ext4 {:?} directory {parent_ino}: inode {disk_ino} lost its entry and its blocks were being freed \
             (block {block} is free) when the {op} failed, the directory unreadable; forgetting it; run e2fsck",
            self.dev
        );
    }

    /// An unlink or rmdir failed, `parent_ino` can't be read back, and
    /// whether `disk_ino`'s entry went can't be told from the inode either
    /// (`why`): it is kept live as if its entry survived. If it didn't and
    /// `delete_file` had begun freeing its blocks, writes through it may
    /// reach a file given them, which the line says.
    fn log_undecided(&self, op: &str, parent_ino: NonZeroU32, disk_ino: u32, why: &Undecided) {
        #[cfg(feature = "ktest")]
        ktest_util::UNDECIDED_ARM.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        // On a volume a failed write made read-only (#349) no write through
        // it, nor any allocation, can happen.
        let risk = if self.bcache.healthy() {
            "so writes through it may reach another file if they were"
        } else {
            "the volume read-only, so nothing reaches another file"
        };
        error!(
            target: "vfs",
            "ext4 {:?} directory {parent_ino}: {op} of inode {disk_ino} failed, the directory unreadable, and \
             whether its entry went and its blocks were freed can't be told ({why}); keeping it live, {risk}; \
             run e2fsck",
            self.dev
        );
    }

    /// After an unlink (`op`, "unlink" or "rmdir") of `child` from
    /// `parent_ino` failed and the directory can't be read back: whether
    /// `child` lost its entry, from its inode ([`child_after_failed_unlink`],
    /// `last_link`: the unlink took its last link). Every verdict but
    /// `Allocated` is logged or counted here, so a new one can't go
    /// unhandled.
    fn child_lost_entry(&self, op: &str, parent_ino: NonZeroU32, child: &Ext4Inode, last_link: bool) -> bool {
        match child_after_failed_unlink(self, child.disk_inode_index(), last_link) {
            ChildReadBack::Zeroed => {
                #[cfg(feature = "ktest")]
                ktest_util::ZEROED_ARM.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                true
            }
            ChildReadBack::BlocksFreed(block) => {
                self.log_forgot_freed_blocks(op, parent_ino, child.disk_ino, block);
                true
            }
            ChildReadBack::Allocated => false,
            ChildReadBack::Unreadable(why) => {
                self.log_undecided(op, parent_ino, child.disk_ino, &why);
                false
            }
        }
    }

    /// `disk_ino`'s inode was freed on disk: forget it and its bounds.
    fn forget_freed(&mut self, disk_ino: u32) {
        self.live_inodes.remove(&disk_ino);
        self.clear_nlink_bounds(disk_ino);
    }

    /// An entry of `disk_ino`, which had `effective` links, is gone. With a
    /// link left (`remaining`: the inode as read back), its count on disk is
    /// checked against the one expected ([`Self::reconcile_disk_nlink`]) and
    /// comes back with its bounds applied; without, it was freed and is
    /// forgotten ([`Self::forget_freed`]).
    fn after_entry_gone(&mut self, disk_ino: u32, effective: u32, remaining: Option<&Inode>) -> Option<u32> {
        let Some(rem) = remaining else {
            self.forget_freed(disk_ino);
            return None;
        };
        let disk = u32::from(rem.links_count());
        self.reconcile_disk_nlink(disk_ino, disk, effective.saturating_sub(1));
        Some(self.apply_nlink_bounds(disk_ino, disk))
    }

    /// `disk_ino`'s count on disk was just read as `disk_nlink` and should be
    /// `expected`: nothing is kept when they agree, else the count is pinned
    /// ([`Self::set_nlink_exact`], which reads the disk again).
    fn reconcile_disk_nlink(&mut self, disk_ino: u32, disk_nlink: u32, expected: u32) {
        if disk_nlink == expected {
            self.clear_nlink_bounds(disk_ino);
        } else {
            self.set_nlink_exact(disk_ino, expected);
        }
    }

    /// Put `links` (the entries that really exist) back as `ino`'s count on
    /// disk ([`restore_disk_links_count`]): once that lands its bounds are
    /// cleared, and if it fails the count is pinned in memory
    /// ([`Self::set_nlink_exact`]). The write's error is handed back for the
    /// callers that report it.
    fn write_links_or_pin(&mut self, ino: NonZeroU32, links: u16) -> Result<(), VfsError> {
        let res = restore_disk_links_count(&self.ext4, ino, links);
        self.links_written_or_pinned(ino, links, res)
    }

    /// [`Self::write_links_or_pin`] with one more try before pinning (an
    /// undo's last chance to leave the disk right).
    fn write_links_or_pin_retrying(&mut self, ino: NonZeroU32, links: u16) -> Result<(), VfsError> {
        let res = restore_disk_links_count(&self.ext4, ino, links)
            .or_else(|_| restore_disk_links_count(&self.ext4, ino, links));
        self.links_written_or_pinned(ino, links, res)
    }

    fn links_written_or_pinned(
        &mut self,
        ino: NonZeroU32,
        links: u16,
        res: Result<(), VfsError>,
    ) -> Result<(), VfsError> {
        match res {
            Ok(()) => self.clear_nlink_bounds(ino.get()),
            Err(_) => self.set_nlink_exact(ino.get(), u32::from(links)),
        }
        res
    }

    /// Raise `ino`'s count on disk to at least `min`, for entries that may
    /// exist but can't be read back. The bounds follow
    /// [`NlinkBounds::raised_to`]: a ceiling below `min` goes either way
    /// (#322's raises are one past the count with the bounds applied, so a
    /// stale pin there would cap the count under a name that may exist); a
    /// landed raise drops a floor it covers (at most `min`; a higher one
    /// stays), a failed one keeps at least `min` (logged). Returns whether
    /// the write landed.
    fn raise_links_or_floor(&mut self, ino: NonZeroU32, min: u16) -> bool {
        let raise = ensure_min_disk_links_count(&self.ext4, ino, min).map_err(|_| self.disk_links_count(ino.get()));
        let landed = raise.is_ok();
        let disk = raise.err().flatten();
        if self.nlink.raised_to(ino.get(), u32::from(min), raise) {
            self.log_kept_floor(ino.get(), disk);
        }
        landed
    }

    fn live_inode(&self, disk_ino: u32) -> Option<Arc<Ext4Inode>> {
        self.live_inodes.get(&disk_ino).and_then(Weak::upgrade)
    }

    /// The live `Ext4Inode` for an inode found on disk, made if there is
    /// none. A character or block device's number is read from its `i_block`
    /// then, while the inode is surely linked: unlinking the last link zeroes
    /// it (`zero_inline_symlink_before_unlink`), and the inode can be reused.
    fn get_or_create_inode(&mut self, disk: Inode, shared: &Arc<Ext4Shared>) -> Result<Arc<Ext4Inode>, VfsError> {
        if let Some(existing) = self.live_inode(disk.index.get()) {
            if !existing.is_stale() && existing.matches_disk(&disk) {
                return Ok(existing);
            }
            existing.mark_stale_in_registry(self);
        }
        let rdev = self.read_rdev(&disk)?;
        Ok(self.insert_inode(disk, shared, rdev))
    }

    /// [`Self::get_or_create_inode`] for an inode this adapter just made and
    /// linked (a file, directory or symlink, never a device), past the point
    /// where the operation can fail.
    fn created_inode(&mut self, disk: Inode, shared: &Arc<Ext4Shared>) -> Arc<Ext4Inode> {
        debug_assert!(!matches!(disk.file_type(), FileType::CharacterDevice | FileType::BlockDevice));
        self.live_inode(disk.index.get()).unwrap_or_else(|| self.insert_inode(disk, shared, DevId::default()))
    }

    fn insert_inode(&mut self, disk: Inode, shared: &Arc<Ext4Shared>, rdev: DevId) -> Arc<Ext4Inode> {
        let disk_ino = disk.index.get();
        // Opportunistically prune dead weak entries when table grows.
        if self.live_inodes.len() > 256 {
            self.live_inodes.retain(|_, w| w.strong_count() > 0);
        }
        let effective_nlink = self.apply_nlink_bounds(disk_ino, u32::from(disk.links_count()));
        let arc = Ext4Inode::from_disk_inode(
            Arc::clone(shared),
            &disk,
            self.layout.block_size() as u32,
            effective_nlink,
            rdev,
        );
        self.live_inodes.insert(disk_ino, Arc::downgrade(&arc));
        arc
    }

    /// A character or block device's number (`st_rdev`), 0:0 for any other
    /// type. Linux keeps it in `i_block[0..2]`, which `ext4plus` doesn't
    /// expose, so the two words are read from the inode table directly.
    fn read_rdev(&self, disk: &Inode) -> Result<DevId, VfsError> {
        if !matches!(disk.file_type(), FileType::CharacterDevice | FileType::BlockDevice) {
            return Ok(DevId::default());
        }
        let mut i_block = [0u8; 8];
        self.layout.read_i_block(&self.bcache, disk.index.get(), &mut i_block)?;
        let word = |i: usize| u32::from_le_bytes(i_block[i * 4..i * 4 + 4].try_into().unwrap());
        Ok(rdev_from_i_block(word(0), word(1)))
    }

    fn snapshot_live(&mut self) -> Result<Vec<Arc<Ext4Inode>>, VfsError> {
        let mut out = Vec::new();
        super::page_cache::reclaim_reserve(&mut out, self.live_inodes.len())?;
        self.live_inodes.retain(|_, w| {
            if let Some(arc) = w.upgrade() {
                out.push(arc);
                true
            } else {
                false
            }
        });
        Ok(out)
    }
}

struct Ext4Shared {
    dev: DevId,
    /// Mounted read-only (the device, or a feature the adapter can't write).
    mounted_ro: bool,
    /// Per-volume snapshot admission gate (outside §9 lock order; #655).
    gate: Arc<SnapGate>,
    /// Optional snapshot device wrapping the volume's base block device (#655).
    snap: Option<Arc<SnapDevice>>,
    /// The seam every write goes through, and its `errors=remount-ro`
    /// state (#349).
    cache: Arc<LatchedCache>,
    /// How the volume's htree directories hash, by its superblock. On an
    /// `Unknown` one (the mount is then read-only) a non-ASCII lookup missing
    /// in an htree directory walks it (#308).
    dir_hash: DirHash,
    /// The largest file size the filesystem can map ([`max_file_size`]).
    max_file_size: u64,
    /// The errno of the last per-inode sync's (`fsync`/`fdatasync`) failed
    /// block-cache sync, 0 after one that worked: its warning is logged
    /// once per failing streak, as a page's writeback is.
    bcache_sync_errno: AtomicU32,
    /// Set when any inode on this volume transitions `LIVE -> STALE` so
    /// blocked `flock`/`F_SETLKW` waiters are woken via `process::locks_released()`
    /// once all inode/filesystem locks and the snap gate are released (#658).
    stale_lock_wake: AtomicBool,
    state: SleepMutex<Ext4FsInner>,
    /// The ktests' clock: when set, [`Ext4Shared::now`] reads it.
    #[cfg(feature = "ktest")]
    clock: SleepMutex<Option<Timespec>>,
    /// Whether the last write-type operation to end returned `Ok` of its
    /// own, turned into `EIO` by [`WriteOp::end`]: for the fault sweeps,
    /// which check each outcome's state ([`ktest_util::own_result`]).
    #[cfg(feature = "ktest")]
    ok_turned_eio: AtomicBool,
    /// One-shot audit I/O failure at a deterministic live-undo boundary.
    #[cfg(feature = "ktest")]
    undo_audit_fault: SleepMutex<Option<(UndoAuditPoint, Arc<lumen_bcache::MemBlockDevice>)>>,
}

/// A write-type operation on the volume, from its start to its end (the
/// guard's drop, after every lock the operation took): when the last one
/// running after a failed device write or detected allocation corruption (#350)
/// ends, the volume settles
/// ([`LatchedCache::settle`]); the one whose thread met the failure is the
/// one the log line names.
struct WriteOp<'a> {
    shared: &'a Ext4Shared,
    op: &'static str,
    /// The thread running it.
    thread: u64,
    /// It began on a healthy volume and reaches the block cache: it may be
    /// the one that met the failure, and if the volume errors before it
    /// ends, what it did there never lands ([`Self::end`]). A detached
    /// inode's operation (all in memory) never is.
    began_healthy: bool,
    /// The ktests' guard on [`Self::end`]: a write-type operation (one
    /// [`Ext4Shared::writable_op`] or [`Ext4Shared::memory_op`] began) must
    /// return through it, checked when it drops.
    #[cfg(feature = "ktest")]
    must_end: bool,
    #[cfg(feature = "ktest")]
    ended: bool,
}

impl WriteOp<'_> {
    /// A write-type operation: it returns through [`Self::end`] (checked in
    /// the ktests).
    #[cfg_attr(not(feature = "ktest"), allow(unused_mut))]
    fn must_end(mut self) -> Self {
        #[cfg(feature = "ktest")]
        {
            self.must_end = true;
        }
        self
    }

    /// The operation's result, `EIO` in place of `Ok` when the volume
    /// errored while it ran (#349): its writes went into a block cache that
    /// never writes back again, so it didn't happen on the disk, whatever
    /// it returned (a read whose eviction met the failure is served, so
    /// the operation may not see the failure itself). Its own error, if it
    /// has one, stands.
    #[cfg_attr(not(feature = "ktest"), allow(unused_mut))]
    fn end<T>(mut self, res: Result<T, VfsError>) -> Result<T, VfsError> {
        let turned = self.began_healthy && !self.shared.cache.healthy() && res.is_ok();
        #[cfg(feature = "ktest")]
        {
            self.shared.ok_turned_eio.store(turned, Ordering::SeqCst);
            self.ended = true;
        }
        if turned { Err(VfsError::Io) } else { res }
    }
}

impl Drop for WriteOp<'_> {
    fn drop(&mut self) {
        #[cfg(feature = "ktest")]
        debug_assert!(!self.must_end || self.ended, "write-type operation {} ended without WriteOp::end", self.op);
        let cache = &self.shared.cache;
        if self.began_healthy && !cache.healthy() && cache.tripper.load(Ordering::SeqCst) == self.thread {
            cache.name_failed_op(self.op);
        }
        if cache.ops.fetch_sub(1, Ordering::SeqCst) == 1 {
            cache.settle();
        }
    }
}

/// Flushes any deferred advisory-lock wake recorded when an inode on this
/// volume transitioned `LIVE -> STALE` once all inode/filesystem locks and
/// the snap gate have been released (M11 N2, #658).
struct FlushStaleLockWake<'a>(&'a Ext4Shared);

impl Drop for FlushStaleLockWake<'_> {
    fn drop(&mut self) {
        self.0.flush_stale_lock_wake();
    }
}

/// Per-volume snap gate guard whose drop releases the gate first and then
/// flushes any deferred stale-inode advisory-lock wake with no locks held (#658).
struct Ext4GateGuard<'a> {
    _gate: GateGuard,
    _wake: FlushStaleLockWake<'a>,
}

impl Ext4Shared {
    /// Wake blocked `flock`/`F_SETLKW` waiters if any inode on this volume
    /// became stale since the last flush. Call only with no Lock 4–8 or
    /// spinlock held (and outside `live_undo`'s post-commit no-alloc window).
    fn flush_stale_lock_wake(&self) {
        if self.stale_lock_wake.swap(false, Ordering::AcqRel) {
            crate::linux::process::locks_released();
        }
    }

    /// Enter the per-volume snap gate, flushing any stale-inode advisory-lock
    /// wake after the operation's locks and gate guard drop.
    fn enter_gate(&self) -> Result<Ext4GateGuard<'_>, VfsError> {
        let gate = self.gate.enter()?;
        Ok(Ext4GateGuard { _gate: gate, _wake: FlushStaleLockWake(self) })
    }
    /// Read-only: mounted so, or errored since (`errors=remount-ro`, #349),
    /// from a failed write, full snapshot store (#655), or detected allocation
    /// corruption (#350).
    fn read_only(&self) -> bool {
        self.mounted_ro || self.errored()
    }

    /// Gone read-only after a failed write (`errors=remount-ro`, #349)
    /// or detected allocation corruption (#350).
    fn errored(&self) -> bool {
        !self.cache.healthy()
    }

    /// Operation `op` begins, on a volume that must be writable (else
    /// `EROFS`).
    fn writable_op(&self, op: &'static str) -> Result<WriteOp<'_>, VfsError> {
        if self.read_only() {
            return Err(VfsError::RoFs);
        }
        let op = self.op(op);
        // Counted first, then checked again: a failure before the count
        // refuses it here (the latch may have settled without it), one
        // after waits for it to end ([`WriteOp::end`]).
        if !op.began_healthy {
            return Err(VfsError::RoFs);
        }
        Ok(op.must_end())
    }

    /// Operation `op` begins, its writability checked by the caller.
    fn op(&self, op: &'static str) -> WriteOp<'_> {
        self.cache.ops.fetch_add(1, Ordering::SeqCst);
        WriteOp {
            shared: self,
            op,
            thread: thread_id(),
            began_healthy: self.cache.healthy(),
            #[cfg(feature = "ktest")]
            must_end: false,
            #[cfg(feature = "ktest")]
            ended: false,
        }
    }

    /// A detached inode's operation `op` begins: all in memory, never
    /// reaching the block cache, so neither refused nor failed by the
    /// volume's errors.
    fn memory_op(&self, op: &'static str) -> WriteOp<'_> {
        let mut w = self.op(op);
        w.began_healthy = false;
        w.must_end()
    }

    /// The wall clock, for times this filesystem sets.
    fn now(&self) -> Timespec {
        #[cfg(feature = "ktest")]
        if let Some(now) = *self.clock.lock() {
            return now;
        }
        let (sec, nsec) = time::realtime_sec_nsec();
        Timespec { sec: sec as i64, nsec: nsec.min(999_999_999) as i64 }
    }

    /// Write the block cache back to the device and flush it (outside Lock 6:
    /// the block cache has its own lock, 7). A failure comes back as the
    /// errno to report and its cause, for the caller to log once.
    fn sync_bcache(&self) -> Result<(), (VfsError, BlockError)> {
        self.cache.sync().map_err(|e| (map_block_error(&e), e))
    }
}

/// Why [`Ext4FileSystem::close_gate_and_sync_writable`] refused or failed (#655).
#[derive(Debug)]
pub enum CloseWritableError {
    ReadOnly,
    GateOrSync(VfsError),
    ErroredDuringSync,
}

/// Outcome of a completed live `undo` on an `ext4` volume (M11 N2, #658).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveUndoReport {
    /// Snapshot-engine rollback summary (`target_id`, `dropped_layers`, `freed_blocks`).
    pub snap: lumen_snap::UndoReport,
    /// Number of still-referenced in-memory inodes marked stale during step 7.
    pub stale_inodes: usize,
    /// Number of non-root mounts detached across all mount namespaces during step 7.
    pub detached_mounts: usize,
}

/// Admission refusal reasons for [`Ext4FileSystem::live_undo`] (M11 N2, #658).
///
/// No undo writes are issued. Ordinary admission failures precede cache discard;
/// an audit failure detected at the final engine check can follow discard on a
/// volume that the failed audit I/O has already Device-latched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefuseReason {
    /// Volume is mounted read-only, already frozen (`Device`/`Corrupt`), has a
    /// pending undo/commit, or has a read-only base.
    ReadOnly,
    /// Pre-commit buffer allocation failed (`ENOMEM`).
    NoMem,
    /// A `BlockCache` slot is pinned (`EBUSY`), so dirty caches were not discarded.
    Busy,
    /// Requested snapshot id does not exist.
    NotFound,
    /// No snapshots exist on the store.
    NoSnapshots,
    /// Volume carries an active recovery journal (`HAS_JOURNAL` + `RECOVERY`).
    RecoveryJournal,
    /// Closing the per-volume snap gate failed (e.g. drain timed out `EBUSY` or killed `EINTR`).
    Gate(VfsError),
    /// Another snapshot-engine error during preparation before step 3.
    Snap(lumen_snap::SnapError),
}

/// Step of [`Ext4FileSystem::live_undo`] that failed after step 3's cache
/// discard (M11 N2, #658).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoStep {
    /// Failed after step 3's discard before writing step 4's commit table.
    Step3Precheck,
    /// Step 4 (commit table write/flush): write may have reached disk before
    /// flush failed, so boot recovery may complete the undo.
    Step4Commit,
    /// Step 5 (final table write/flush): step 4's `undo_target` is durable and
    /// boot recovery completes the undo.
    Step5Finalize,
    /// Step 6a (`BlockCache::invalidate_all`) after step 5's final table flush.
    Step6aCacheInvalidate,
    /// Step 6b (`ext4plus::Ext4::reload_in_place`) after step 5's final table flush.
    Step6bReload,
    /// Step 7 (inode revalidation) after step 5's final table flush.
    Step7Revalidate,
    /// Step 8 (`StoreFull` latch reset) after step 5's final table flush.
    Step8LatchReset,
}

impl UndoStep {
    /// Whether the on-disk undo is known durable:
    /// - `Some(true)`: step 5's final table flush completed; the volume is at
    ///   the target snapshot on disk and only in-memory refresh failed.
    /// - `None`: step 4's table write was issued (or step 5 failed after step 4);
    ///   the undo may complete (or will complete if `undo_pending().is_some()`)
    ///   at the next boot.
    /// - `Some(false)`: failed before step 4 was written.
    pub const fn durable(self) -> Option<bool> {
        match self {
            Self::Step3Precheck => Some(false),
            Self::Step4Commit | Self::Step5Finalize => None,
            Self::Step6aCacheInvalidate | Self::Step6bReload | Self::Step7Revalidate | Self::Step8LatchReset => {
                Some(true)
            }
        }
    }
}

impl fmt::Display for UndoStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Step3Precheck => "step 3/4",
            Self::Step4Commit => "step 4",
            Self::Step5Finalize => "step 5",
            Self::Step6aCacheInvalidate => "step 6a",
            Self::Step6bReload => "step 6b",
            Self::Step7Revalidate => "step 7",
            Self::Step8LatchReset => "step 8",
        })
    }
}

/// Why [`Ext4FileSystem::live_undo`] refused or failed (M11 N2, #658).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveUndoError {
    /// Refused before any undo write. A concurrent audit failure can already
    /// have Device-latched the volume; see [`RefuseReason`].
    Refused(RefuseReason),
    /// Failed from step 3's discard on; the volume latch is now `FROZEN`
    /// (`Device`), and unconfirmed inodes were failed closed if the commit
    /// point was reached.
    Frozen {
        /// Which step failed (call [`UndoStep::durable`] for on-disk status).
        step: UndoStep,
        /// Target snapshot id the undo aimed for.
        target: u32,
        /// Underlying filesystem error.
        cause: VfsError,
    },
}

/// Pre-allocated scratch buffers carried through steps 4–8 of live `undo` so
/// nothing allocates after step 4, and dropped strictly after step 8 once the
/// gate has reopened (#658).
struct UndoScratch {
    reload: ext4plus::ReloadScratch,
    cache: lumen_vfs::FsInvalidationScratch,
    detach: super::namespace::StaleDetachPlan,
}

/// Pure non-zero 32-bit `i_generation` seed from RNG output and fallback clock
/// nanoseconds (M11 N2, #658). Mixes both halves of `rng` and guarantees `!= 0`.
fn generation_seed_from(rng_val: Result<u64, ()>, now_ns: u64) -> u32 {
    let raw = match rng_val {
        Ok(v) => (v as u32) ^ ((v >> 32) as u32),
        Err(()) => (now_ns as u32) ^ ((now_ns >> 32) as u32),
    };
    if raw == 0 { 1 } else { raw }
}

/// Draw a per-volume `i_generation` seed from the kernel RNG, logging a `WARN`
/// before falling back to the monotonic clock if the RNG has no source (#658).
fn generation_seed() -> u32 {
    let rng_res = crate::rng::u64().map_err(|_| {
        warn!(target: "vfs", "ext4: RNG unavailable for inode generation seed; falling back to clock");
    });
    generation_seed_from(rng_res, time::now_ns())
}

#[cfg(feature = "ktest")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum UndoAuditPoint {
    Precheck,
    Commit,
    LatchReset,
}

#[cfg(feature = "ktest")]
static KTEST_NO_ALLOC_AFTER_COMMIT: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "ktest")]
struct RestoreHeapGuard(bool);

#[cfg(feature = "ktest")]
impl Drop for RestoreHeapGuard {
    fn drop(&mut self) {
        if self.0 {
            crate::mm::heap::refuse_from(usize::MAX);
            crate::mm::heap::refuse_after(usize::MAX);
        }
    }
}

/// Mounted writable (or read-only) `ext4` filesystem over a [`BlockCache`].
pub struct Ext4FileSystem {
    shared: Arc<Ext4Shared>,
    rename_lock: SleepMutex<()>,
    root: Arc<Ext4Inode>,
}

impl Ext4FileSystem {
    /// Probe and mount an `ext4` filesystem on `bcache` as `dev`.
    #[cfg(feature = "ktest")]
    pub fn mount(bcache: Arc<dyn LatchableCache>, dev: DevId, hw_read_only: bool) -> Result<Arc<Self>, VfsError> {
        Self::mount_with_snap(bcache, dev, hw_read_only, None)
    }

    /// Probe and mount an `ext4` filesystem on `bcache` as `dev`, optionally
    /// paired with a [`SnapDevice`] (#655).
    pub fn mount_with_snap(
        bcache: Arc<dyn LatchableCache>,
        dev: DevId,
        hw_read_only: bool,
        snap: Option<Arc<SnapDevice>>,
    ) -> Result<Arc<Self>, VfsError> {
        let mut raw_sb = [0u8; 1024];
        bcache.read_at(1024, &mut raw_sb).map_err(|e| map_block_error(&e))?;
        let magic = u16::from_le_bytes(raw_sb[0x38..0x3a].try_into().unwrap());
        if magic != 0xef53 {
            return Err(VfsError::Inval);
        }
        let layout = Ext4DiskLayout::from_superblock_bytes(&raw_sb, dev)?;
        let s_flags = u32::from_le_bytes(raw_sb[S_FLAGS_OFFSET..S_FLAGS_OFFSET + 4].try_into().unwrap());
        let compat = u32::from_le_bytes(raw_sb[COMPAT_OFFSET..COMPAT_OFFSET + 4].try_into().unwrap());
        let hash = DirHash::from_superblock(s_flags, compat);
        debug!(target: "vfs", "ext4 on {dev:?}: htree directories hash names {hash:?} (s_flags {s_flags:#x})");

        // Every write from here on goes through the latch (#349).
        let cache = Arc::new(LatchedCache::new(bcache, dev, snap.clone()));
        let bcache: SharedBlockCache = Arc::clone(&cache);
        let io = BcacheIo(Arc::clone(&bcache));
        // Probe read-only first to inspect superblock feature flags safely.
        let probe_fs = Ext4::load_with_writer(Box::new(io.clone()), None).map_err(map_ext4_err)?;
        let feats = probe_fs.superblock().features();
        let ro_compat_bits = feats.read_only_compatible().bits();
        let forced = forced_read_only_reason(
            feats.incompatible().contains(IncompatibleFeatures::RECOVERY),
            ro_compat_bits,
            hash,
        );
        if let Some(why) = forced
            && !hw_read_only
        {
            // `s_flags` only beside the reason it gives (not, say, beside a
            // journal needing recovery on a volume with neither hash flag).
            if forced == hash.read_only_reason() {
                warn!(
                    target: "vfs",
                    "ext4 on {dev:?}: mounting read-only: {why} (ro_compat {ro_compat_bits:#x}, s_flags {s_flags:#x})"
                );
            } else {
                warn!(target: "vfs", "ext4 on {dev:?}: mounting read-only: {why} (ro_compat {ro_compat_bits:#x})");
            }
        }
        // Check the device's allocation state before constructing any writer.
        // This also catches a previous boot's failed truncate/count write,
        // which errors=remount-ro could not mark durably (#355, #350).
        let mut read_only = hw_read_only || forced.is_some();
        if !read_only {
            let started = time::now_ns();
            match lumen_vfs::ext4::check_allocation(&raw_sb, bcache.total_bytes(), |off, buf| bcache.read_at(off, buf))
            {
                Ok(report) => {
                    debug!(target: "vfs", "ext4 on {dev:?}: allocation check: {} us, {} leaked blocks",
                        time::now_ns().saturating_sub(started) / 1000, report.leaked_blocks);
                }
                Err(why) => {
                    if matches!(why, lumen_vfs::ext4::AllocationError::Inconsistent(_)) {
                        warn!(target: "vfs", "ext4 on {dev:?}: mounting read-only: {why}; run e2fsck -f");
                    } else {
                        warn!(target: "vfs", "ext4 on {dev:?}: cannot check allocation: {why}; mounting read-only");
                    }
                    read_only = true;
                }
            }
        }
        // Read-only: `ext4plus` would file a new or renamed entry by the
        // signed hash, and every by-hash read but `lookup`'s (which walks
        // after a miss) sits behind a read-only check.
        debug_assert!(hash != DirHash::Unknown || read_only);
        // `ext4plus` reads the flag for itself (#313): the two agree.
        debug_assert_eq!(probe_fs.superblock().htree_hash_unsigned(), hash == DirHash::Unsigned);

        let ext4 = if read_only {
            probe_fs
        } else {
            drop(probe_fs);
            let rw = Ext4::load_with_writer(Box::new(io.clone()), Some(Box::new(io))).map_err(map_ext4_err)?;
            // Seed the per-volume `i_generation` counter from the kernel RNG at mount (#658).
            rw.seed_generation(generation_seed());
            rw
        };

        let root_disk = ext4.read_root_inode().map_err(map_ext4_err)?;
        let extents = ext4.superblock().features().incompatible().contains(IncompatibleFeatures::EXTENTS);
        let shared = Arc::new(Ext4Shared {
            dev,
            mounted_ro: read_only,
            gate: SnapGate::new(),
            snap,
            cache,
            dir_hash: hash,
            max_file_size: max_file_size(layout.block_size(), extents),
            bcache_sync_errno: AtomicU32::new(0),
            stale_lock_wake: AtomicBool::new(false),
            state: SleepMutex::new(Ext4FsInner {
                dev,
                ext4,
                bcache,
                layout,
                live_inodes: BTreeMap::new(),
                nlink: NlinkBounds::new(),
            }),
            #[cfg(feature = "ktest")]
            clock: SleepMutex::new(None),
            #[cfg(feature = "ktest")]
            ok_turned_eio: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            undo_audit_fault: SleepMutex::new(None),
        });

        let root = {
            let mut inner = shared.state.lock();
            inner.get_or_create_inode(root_disk, &shared)?
        };

        let fs = Arc::new(Self { shared, rename_lock: SleepMutex::new(()), root });
        if let Some(snap) = fs.snap_device() {
            snap.bind_volume(&fs);
        }
        Ok(fs)
    }

    /// Every live inode (dead entries pruned), for reclaim and `sync`; Lock 6
    /// is held only while copying; allocation failure is reported as `NoMem`.
    pub fn snapshot_live(&self) -> Result<Vec<Arc<Ext4Inode>>, VfsError> {
        self.shared.state.lock().snapshot_live()
    }

    /// Per-volume snap gate (#655).
    #[cfg(feature = "ktest")]
    pub(crate) fn gate(&self) -> &Arc<SnapGate> {
        &self.shared.gate
    }

    /// Attached snapshot device, if this volume is paired with a snapshot store (#655).
    pub fn snap_device(&self) -> Option<&Arc<SnapDevice>> {
        self.shared.snap.as_ref()
    }

    /// Winning trip cause if the latch has tripped (#655).
    pub fn trip_cause(&self) -> Option<TripCause> {
        self.shared.cache.cause()
    }

    /// Trip the volume's `errors=remount-ro` latch with [`TripCause::Device`]
    /// when a direct snapshot-engine store or base I/O operation fails (#655).
    pub fn trip_device(&self, op: &'static str) {
        self.shared.cache.trip_device(op);
    }

    /// Trip the volume latch with [`TripCause::Device`] if `err` is an I/O error (#655).
    pub fn trip_if_snap_io(&self, op: &'static str, err: &lumen_snap::SnapError) {
        if matches!(err, lumen_snap::SnapError::Io(_)) {
            self.trip_device(op);
        }
    }

    #[cfg(feature = "ktest")]
    fn inject_undo_audit_fault(&self, snap: &SnapDevice, point: UndoAuditPoint) {
        let store = {
            let mut fault = self.shared.undo_audit_fault.lock();
            if fault.as_ref().is_some_and(|(at, _)| *at == point) { fault.take().map(|(_, store)| store) } else { None }
        };
        if let Some(store) = store {
            store.inject_write_error(BlockError::Io);
            assert_eq!(snap.write_audit_sector(0, &[1; 512]), Err(BlockError::Io));
        }
    }

    /// Execute live `undo` on this volume against `snap` (M11 N2, #658,
    /// `ARCHITECTURE.md` section 8):
    ///
    /// Before step 2: pre-validate `target`, check for pinned `BlockCache`
    /// slots, and pre-allocate every buffer needed after step 4 (failing with
    /// [`LiveUndoError::Refused`] before mutating on-disk state or caches).
    ///
    /// 1. Close the snap gate (drain only; no sync).
    /// 2. Unmap page-cache leaves across all address spaces (CoW'd private
    ///    copies stay mapped).
    /// 3. Discard dirty/clean `BlockCache` blocks (without writeback) and then
    ///    discard dirty page-cache pages of every non-detached file inode.
    /// 4. Commit point: write `Dropping` + `undo_target: N` table and flush.
    /// 5. Free: write final table (`undo_target` cleared, layers above `N`
    ///    dropped), flush, free store blocks, and swap rebuilt merged index.
    /// 6. Invalidate in lock order (all allocation-free): `BlockCache`,
    ///    in-place `ext4plus::Ext4` reload (preserving the generation counter),
    /// 6. Allocation-free invalidation: `BlockCache`, in-place `ext4plus`
    ///    reload, and `DentryCache` + `InodeCache` (`PageCache` was already
    ///    emptied in step 3 and nothing repopulates pages under `GateClosed`).
    /// 7. Revalidate live inodes by inode bitmap, `links_count() > 0`,
    ///    `i_generation`, and file type (using a single pre-allocated inode
    ///    buffer); refresh unchanged metadata or mark stale (removing from
    ///    `live_inodes`), and detach stale non-root mounts across every mount
    ///    namespace (retaining retired mount references until step 8 reopens
    ///    the gate). On any I/O failure from step 3's discard on, freeze the latch
    ///    as `Device` (and if the commit point was reached, fail closed every
    ///    unconfirmed non-detached inode, keeping root if its generation matches).
    /// 8. Reset a `StoreFull` latch if set, drop `GateClosed`, and only then
    ///    drop retired mount and namespace references from `UndoScratch`.
    pub fn live_undo(
        &self,
        snap: &SnapDevice,
        target: lumen_snap::UndoTarget,
    ) -> Result<LiveUndoReport, LiveUndoError> {
        let fs_allows_undo =
            || !self.shared.mounted_ro && (!self.shared.errored() || self.trip_cause() == Some(TripCause::StoreFull));
        if !fs_allows_undo() {
            return Err(LiveUndoError::Refused(RefuseReason::ReadOnly));
        }

        // Declared BEFORE `scratch`, `closed`, and `no_alloc_guard` so on every
        // exit path — normal or early `Frozen` — `no_alloc_guard` disarms first,
        // `closed` drops next (reopening the gate), `scratch` drops detached
        // mounts (`mount_dropped -> evict_fs`) and namespace Arcs, and finally
        // `_wake_locks` calls `process::locks_released()` once outside all locks
        // and outside the step-4..step-8 no-alloc window if any inode became stale.
        let _wake_locks = FlushStaleLockWake(&self.shared);
        let mut scratch: Option<UndoScratch> = None;

        // Step 1: close the gate (drain only; no sync).
        let closed = self.shared.gate.close().map_err(|e| LiveUndoError::Refused(RefuseReason::Gate(e)))?;
        if !fs_allows_undo() {
            return Err(LiveUndoError::Refused(RefuseReason::ReadOnly));
        }
        if self.shared.cache.has_pinned_slots() {
            return Err(LiveUndoError::Refused(RefuseReason::Busy));
        }

        // Pre-step-3 validation & allocation: failures return `Refused` cleanly
        // before any mappings, caches, or store state are mutated.
        let prepared_snap = snap.prepare_live_undo(target).map_err(|e| {
            LiveUndoError::Refused(match e {
                lumen_snap::SnapError::NoMem => RefuseReason::NoMem,
                lumen_snap::SnapError::ReadOnly => RefuseReason::ReadOnly,
                lumen_snap::SnapError::NotFound => RefuseReason::NotFound,
                lumen_snap::SnapError::NoSnapshots => RefuseReason::NoSnapshots,
                other => RefuseReason::Snap(other),
            })
        })?;
        let target_id = prepared_snap.target_id();
        let live = self.snapshot_live().map_err(|_| LiveUndoError::Refused(RefuseReason::NoMem))?;
        let reload = self.shared.state.lock().ext4.prepare_reload().map_err(|e| {
            LiveUndoError::Refused(match e {
                ext4plus::ReloadPrepareError::NoMem => RefuseReason::NoMem,
                ext4plus::ReloadPrepareError::RecoveryJournal => RefuseReason::RecoveryJournal,
            })
        })?;
        let cache = super::tables()
            .prepare_fs_invalidation(self.shared.dev)
            .map_err(|_| LiveUndoError::Refused(RefuseReason::NoMem))?;
        let detach =
            super::namespace::prepare_stale_detach().map_err(|_| LiveUndoError::Refused(RefuseReason::NoMem))?;
        let s = scratch.insert(UndoScratch { reload, cache, detach });

        // Re-check undo preconditions and prepared-table binding under the
        // closed gate before step 2/3 mutates mappings or discards caches.
        #[cfg(feature = "ktest")]
        self.inject_undo_audit_fault(snap, UndoAuditPoint::Precheck);
        snap.check_prepared_undo(&prepared_snap).map_err(|_| LiveUndoError::Refused(RefuseReason::ReadOnly))?;

        // Step 2: unmap page-cache-backed leaves across all address spaces,
        // preserving CoW'd private copies. Runs with no VFS/VM lock held.
        // (`snapshot_live` never yields detached inodes, so every entry is live.)
        for inode in &live {
            debug_assert!(!inode.is_detached());
            if inode.inode_type == InodeType::File {
                crate::mm::user_vm::invalidate_file_cache_mappings(&**inode)
                    .map_err(|_| LiveUndoError::Refused(RefuseReason::NoMem))?;
            }
        }

        // Step 3: invalidate BlockCache first (a pin refuses with `Busy` before
        // any dirty page-cache pages are discarded), then discard all live pages.
        if self.shared.cache.invalidate_all().is_err() {
            return Err(LiveUndoError::Refused(RefuseReason::Busy));
        }
        Self::discard_live_pages(&live);

        // I/O failures from here freeze the volume. A ReadOnly admission
        // refusal from execute_live_undo guarantees no undo write was issued.
        // Steps 4 & 5: commit point (`Dropping` + `undo_target: N`, flush),
        // then free store blocks, publish final table, and swap merged index.
        #[cfg(feature = "ktest")]
        let no_alloc_guard = {
            let armed = KTEST_NO_ALLOC_AFTER_COMMIT.load(Ordering::Acquire);
            if armed {
                crate::mm::heap::refuse_from(1);
            }
            RestoreHeapGuard(armed)
        };

        #[cfg(feature = "ktest")]
        self.inject_undo_audit_fault(snap, UndoAuditPoint::Commit);
        let snap_report = match snap.execute_live_undo(prepared_snap) {
            Ok(report) => report,
            Err(lumen_snap::SnapError::ReadOnly) => {
                return Err(LiveUndoError::Refused(RefuseReason::ReadOnly));
            }
            Err(err) => {
                let cause = match err {
                    lumen_snap::SnapError::Io(b) => map_block_error(&b),
                    lumen_snap::SnapError::ReadOnly => VfsError::RoFs,
                    _ => VfsError::Io,
                };
                if snap.undo_pending().is_some() {
                    return Err(self.fail_post_commit(&live, UndoStep::Step5Finalize, target_id, cause, 0, false, s));
                }
                let step = if matches!(err, lumen_snap::SnapError::ReadOnly) {
                    UndoStep::Step3Precheck
                } else {
                    UndoStep::Step4Commit
                };
                self.shared.cache.force_trip_device("undo", format_args!("{step}: {err}"));
                return Err(LiveUndoError::Frozen { step, target: target_id, cause });
            }
        };

        // Step 6: invalidate in lock order (all allocation-free).
        // 6a. BlockCache.
        if let Err(err) = self.shared.cache.invalidate_all() {
            return Err(self.fail_post_commit(
                &live,
                UndoStep::Step6aCacheInvalidate,
                target_id,
                map_block_error(&err),
                0,
                false,
                s,
            ));
        }
        // 6b. In-place ext4plus reload over the same LatchedCache.
        if let Err(err) = self.remount_fresh(&mut s.reload) {
            return Err(self.fail_post_commit(&live, UndoStep::Step6bReload, target_id, err, 0, false, s));
        }
        // Step 3 already ran `discard_all()` on every live file inode's PageCache,
        // and no thread can fault or read pages while `GateClosed` is held.
        // 6d. DentryCache and InodeCache entries for this device (Lock 9 alone;
        //     retired Arcs drop strictly after releasing Lock 9).
        let cache_overflow = super::tables().invalidate_fs_caches_with(self.shared.dev, &mut s.cache);
        self.warn_cache_overflow(cache_overflow);

        // Step 7: revalidate still-referenced live inodes by inode bitmap,
        // `links_count > 0`, `i_generation`, and file type (Lock 4 -> Lock 6 -> Lock 7 -> Lock 8).
        let mut stale_inodes = 0usize;
        for (idx, inode) in live.iter().enumerate() {
            debug_assert!(!inode.is_detached());
            // Unreferenced inodes (only our `live` snapshot holds them): mark
            // stale and remove from `live_inodes` immediately so a concurrent
            // ungated reclaim snapshot cannot keep them in the registry.
            if Arc::strong_count(inode) == 1 {
                let mut meta = inode.meta.lock();
                let mut inner = self.shared.state.lock();
                inode.retire_stale_locked(&mut meta, &mut inner);
                continue;
            }
            match self.revalidate_locked(inode, &mut s.reload) {
                Ok(true) => {}
                Ok(false) => stale_inodes += 1,
                Err(err) => {
                    return Err(self.fail_post_commit(&live, UndoStep::Step7Revalidate, target_id, err, idx, true, s));
                }
            }
        }
        drop(live);
        self.shared.state.lock().live_inodes.retain(|_, w| w.strong_count() > 0);

        // Detach non-root mounts whose mountpoint or bind root became stale,
        // across every namespace. Retired mounts stay inside `s.detach` until
        // dropped after step 8 once the gate has reopened.
        let mut detached_mounts = 0usize;
        if stale_inodes > 0 {
            let stats = super::namespace::detach_stale_mounts_with(&mut s.detach);
            detached_mounts = stats.detached;
            if stats.detached > 0 {
                debug!(target: "snap", "undo: detached {} stale mount(s)", stats.detached);
            }
            self.warn_detach_overflow(stats);
        }

        // Step 8: reset a StoreFull latch if set, reopen the gate, and only
        // then drop retired mounts/namespaces in `scratch`.
        #[cfg(feature = "ktest")]
        self.inject_undo_audit_fault(snap, UndoAuditPoint::LatchReset);
        if let Err(err) = self.shared.cache.reset_store_full() {
            return Err(LiveUndoError::Frozen {
                step: UndoStep::Step8LatchReset,
                target: target_id,
                cause: map_block_error(&err),
            });
        }
        #[cfg(feature = "ktest")]
        drop(no_alloc_guard);
        drop(closed);
        drop(scratch);

        Ok(LiveUndoReport { snap: snap_report, stale_inodes, detached_mounts })
    }

    fn warn_cache_overflow(&self, overflow: usize) {
        if overflow > 0 {
            warn!(
                target: "vfs",
                "ext4 {:?}: undo deferred {} cached inode(s) (pre-allocated scratch full; stale by fs_evict_gen)",
                self.shared.dev,
                overflow
            );
        }
    }

    fn warn_detach_overflow(&self, stats: super::namespace::StaleDetachStats) {
        if stats.overflow_mounts > 0 {
            warn!(
                target: "vfs",
                "ext4 {:?}: undo left {} stale mount(s) attached (pre-allocated scratch full)",
                self.shared.dev,
                stats.overflow_mounts
            );
        }
        if stats.overflow_namespaces > 0 {
            warn!(
                target: "vfs",
                "ext4 {:?}: undo skipped {} mount namespace(s) (pre-allocated scratch full)",
                self.shared.dev,
                stats.overflow_namespaces
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fail_post_commit(
        &self,
        live: &[Arc<Ext4Inode>],
        step: UndoStep,
        target: u32,
        cause: VfsError,
        start_idx: usize,
        caches_done: bool,
        scratch: &mut UndoScratch,
    ) -> LiveUndoError {
        self.shared.cache.force_trip_device("undo", format_args!("{step}: {cause:?}"));
        self.fail_closed_inodes(live, start_idx, &mut scratch.reload);
        if !caches_done {
            let cache_ov = super::tables().invalidate_fs_caches_with(self.shared.dev, &mut scratch.cache);
            self.warn_cache_overflow(cache_ov);
        }
        let detach_stats = super::namespace::detach_stale_mounts_with(&mut scratch.detach);
        self.warn_detach_overflow(detach_stats);
        LiveUndoError::Frozen { step, target, cause }
    }

    fn discard_live_pages(live: &[Arc<Ext4Inode>]) {
        for inode in live {
            if !inode.is_detached() && inode.inode_type == InodeType::File {
                let _meta = inode.meta.lock();
                inode.pages.lock().discard_all();
            }
        }
    }

    fn remount_fresh(&self, scratch: &mut ext4plus::ReloadScratch) -> Result<(), VfsError> {
        let mut inner = self.shared.state.lock();
        let mut raw_sb = [0u8; 1024];
        inner.ext4.reload_in_place_with_sb(scratch, &mut raw_sb).map_err(map_ext4_err)?;
        let layout = Ext4DiskLayout::from_superblock_bytes(&raw_sb, self.shared.dev)?;
        inner.layout = layout;
        inner.nlink = NlinkBounds::new();
        Ok(())
    }

    /// Revalidate `inode` against the restored disk using the pre-allocated
    /// inode buffer inside `scratch`. Returns `Ok(true)` if unchanged and
    /// refreshed, `Ok(false)` if marked stale and removed from `live_inodes`,
    /// or `Err(io_err)` on a device read error.
    fn revalidate_locked(
        &self,
        inode: &Arc<Ext4Inode>,
        scratch: &mut ext4plus::ReloadScratch,
    ) -> Result<bool, VfsError> {
        let mut meta = inode.meta.lock();
        let mut inner = self.shared.state.lock();
        let allocated = inner.layout.inode_bit_is_set(&inner.bcache, inode.disk_ino)?;
        if allocated {
            let inode_buf = scratch.take_inode_buf();
            match Inode::read_into(&inner.ext4, inode.disk_inode_index(), inode_buf) {
                Ok(disk) => {
                    let unchanged = disk.links_count() > 0 && inode.matches_disk(&disk);
                    if unchanged {
                        meta.mode = disk.mode().bits() & 0o7777;
                        meta.nlink = u32::from(disk.links_count());
                        meta.uid = disk.uid();
                        meta.gid = disk.gid();
                        meta.size = disk.size_in_bytes();
                        meta.blocks_512 = disk.blocks();
                        meta.times = InodeTimes::from_disk(&disk);
                        meta.meta_dirty = false;
                        scratch.put_inode_buf(disk.into_raw_buf());
                        return Ok(true);
                    }
                    scratch.put_inode_buf(disk.into_raw_buf());
                }
                Err((Ext4Error::Io(io_err), buf)) => {
                    scratch.put_inode_buf(buf);
                    return Err(map_ext4_err(Ext4Error::Io(io_err)));
                }
                Err((_, buf)) => {
                    scratch.put_inode_buf(buf);
                }
            }
        }
        inode.retire_stale_locked(&mut meta, &mut inner);
        Ok(false)
    }

    /// Allocation-free fail-closed pass run on any post-commit failure before
    /// reopening the gate (M11 N2, #658): marks every unconfirmed non-detached
    /// inode in `&live[start_idx..]` stale and removes it from `live_inodes`,
    /// except the volume root (inode 2), which is re-read and kept if its
    /// generation and type still match.
    fn fail_closed_inodes(&self, live: &[Arc<Ext4Inode>], start_idx: usize, scratch: &mut ext4plus::ReloadScratch) {
        for inode in &live[start_idx..] {
            if inode.is_detached() {
                continue;
            }
            if inode.disk_ino == 2 && matches!(self.revalidate_locked(inode, scratch), Ok(true)) {
                continue;
            }
            let mut meta = inode.meta.lock();
            let mut inner = self.shared.state.lock();
            inode.retire_stale_locked(&mut meta, &mut inner);
        }
    }

    /// Write-protect every shared writable PTE of this volume's live inodes
    /// across all address spaces, shooting down TLBs and releasing `WritableMap`
    /// guards (marking modified pages dirty before `sync`; #655).
    ///
    /// Called by the gate closer after draining, with no VFS or VM lock held.
    pub fn write_protect_shared_mappings(&self) -> Result<usize, VfsError> {
        let live = self.snapshot_live()?;
        let mut count = 0usize;
        for inode in live {
            if !inode.is_detached() && inode.inode_type == InodeType::File {
                count += crate::mm::user_vm::write_protect_file_mappings(&*inode);
            }
        }
        Ok(count)
    }

    /// Close this volume's snap gate (drain, write-protect shared mappings,
    /// then sync this volume's ext4 dirty pages, inode metadata, block cache,
    /// and underlying device; #655).
    pub fn close_gate_and_sync(&self) -> Result<GateClosed, VfsError> {
        let closed = self.shared.gate.close()?;
        self.write_protect_shared_mappings()?;
        // We hold `closed` (the exclusive closer): sync without re-entering
        // the gate, which would deadlock against our own close.
        self.sync_inner()?;
        Ok(closed)
    }

    /// Close the snap gate and sync, refusing a volume that is already
    /// read-only/errored or becomes so during sync (#655).
    pub fn close_gate_and_sync_writable(&self) -> Result<GateClosed, CloseWritableError> {
        if self.read_only() {
            return Err(CloseWritableError::ReadOnly);
        }
        let closed = self.close_gate_and_sync().map_err(CloseWritableError::GateOrSync)?;
        if self.read_only() {
            return Err(CloseWritableError::ErroredDuringSync);
        }
        Ok(closed)
    }

    /// Sync every dirty ext4 page, inode, and block cache entry to the backing
    /// device. Callers either hold a `GateGuard` (`FileSystem::sync`) or hold
    /// `GateClosed` (`close_gate_and_sync`).
    fn sync_inner(&self) -> Result<(), VfsError> {
        let _wake_locks = FlushStaleLockWake(&self.shared);
        if self.shared.mounted_ro {
            return Ok(());
        }
        // Errored (#349): nothing will be written again, and the volume's
        // one line says so (when the operations running then end).
        if self.shared.errored() {
            return Err(VfsError::Io);
        }
        let _op = self.shared.op("sync");
        let live = self.snapshot_live().inspect_err(|e| {
            warn!(target: "vfs", "sync: ext4 {:?} live-inode snapshot: {e:?}", self.shared.dev);
        })?;
        let mut first_err: Option<VfsError> = None;
        for inode in live {
            // A detached inode returns before it locks or reads anything.
            if let Err(e) = inode.flush_to_ext4(false) {
                warn!(target: "vfs", "sync: ext4 {:?} inode {}: {e:?}", self.shared.dev, inode.disk_ino);
                first_err.get_or_insert(e);
            }
            if self.shared.errored() {
                break;
            }
        }
        // A failed write during the flushes stopped writeback (#349).
        if self.shared.errored() {
            return Err(first_err.unwrap_or(VfsError::Io));
        }
        match self.shared.sync_bcache() {
            Ok(()) => {}
            // A failed write (#349) or detected allocation corruption (#350)
            // stopped this writable mount's cache. The stop may precede the
            // latch's trip: return EIO without another warning either way.
            Err((_, BlockError::ReadOnly)) => {
                first_err.get_or_insert(VfsError::Io);
            }
            Err((e, cause)) => {
                warn!(target: "vfs", "sync: ext4 {:?} block cache: {cause}", self.shared.dev);
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Update or clear the 32-byte snapshot base marker in the ext4 superblock
    /// through both `ext4plus::Superblock` and `BlockCache`, then flush (#655).
    ///
    /// Caller must hold `GateClosed` while the store has no layers (passthrough
    /// mode: before the first snapshot freezes the base, or at commit step 5b
    /// after clearing the store table).
    pub fn update_base_marker(&self, store_id: Option<[u8; 16]>) -> Result<(), VfsError> {
        let marker = store_id.map_or([0u8; lumen_snap::BASE_MARKER_LEN], lumen_snap::encode_base_marker);
        {
            let inner = self.shared.state.lock();
            inner.ext4.superblock().set_lumen_snap_marker(marker);
            let mut sb = [0u8; lumen_snap::EXT4_SB_SIZE];
            inner.bcache.read_at(lumen_snap::EXT4_SB_OFFSET, &mut sb).map_err(|e| map_block_error(&e))?;
            lumen_snap::apply_base_marker_to_sb(&mut sb, store_id).map_err(|_| VfsError::Io)?;
            inner.bcache.write_at(lumen_snap::EXT4_SB_OFFSET, &sb).map_err(|e| map_block_error(&e))?;
        }
        self.shared.sync_bcache().map_err(|(e, _)| e)?;
        if let Some(snap) = &self.shared.snap {
            snap.set_base_marked(store_id.is_some());
        }
        Ok(())
    }

    /// The live inode whose `lock_id` is `lock_id`, for the ktests: a scan
    /// of every live inode.
    #[cfg(feature = "ktest")]
    pub fn lookup_live_by_lock_id(&self, lock_id: u64) -> Option<Arc<Ext4Inode>> {
        let inner = self.shared.state.lock();
        inner.live_inodes.values().filter_map(Weak::upgrade).find(|n| n.lock_id == lock_id)
    }
}

impl FileSystem for Ext4FileSystem {
    fn statfs(&self) -> Result<lumen_vfs::fs::StatFs, VfsError> {
        let _gate = self.shared.enter_gate()?;
        let state = self.shared.state.lock();
        let sb = state.ext4.superblock();
        let units = |blocks: u64| blocks.saturating_mul(state.layout.block_size()) / 4096;
        let free = sb.free_blocks_count();
        Ok(lumen_vfs::fs::StatFs {
            magic: lumen_vfs::fs::StatFs::EXT4,
            blocks: units(sb.blocks_count()),
            free_blocks: units(free),
            available_blocks: units(free.saturating_sub(state.layout.reserved_blocks)),
            files: state.layout.inode_count,
            free_files: u64::from(sb.free_inodes_count()),
        })
    }

    fn dev_id(&self) -> DevId {
        self.shared.dev
    }

    fn name(&self) -> &'static str {
        "ext4"
    }

    fn root_inode(&self) -> Arc<dyn VfsInode> {
        Arc::clone(&self.root) as Arc<dyn VfsInode>
    }

    /// Flush every live inode, then the block cache, going on past an
    /// inode whose failure isn't a device write's (`ENOSPC` with nothing
    /// written, a read): one inode that can't be written mustn't keep the
    /// others (and the metadata in the block cache) off the disk. Each
    /// failure is logged; the first is returned. A failed device write
    /// stops it there (#349): nothing more is written, into the cache
    /// either (the cache below can evict only clean blocks from then on).
    fn sync(&self) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.sync_inner()
    }

    fn read_only(&self) -> bool {
        self.shared.read_only()
    }

    fn errored(&self) -> bool {
        self.shared.errored()
    }

    fn with_rename_lock(&self, f: &mut dyn FnMut() -> Result<(), VfsError>) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        let _guard = self.rename_lock.lock();
        f()
    }
}

struct Ext4InodeMeta {
    mode: u16,
    nlink: u32,
    uid: u32,
    gid: u32,
    /// A directory's, like its `blocks_512`, are `ext4plus`'s, which grows
    /// it inside `Dir::link`: refreshed by [`Self::take_dir_geometry`] after
    /// every create, mkdir, link, symlink and rename into it, failed ones
    /// too (best effort, [`Ext4Inode::retake_dir_geometry`]; #357).
    size: u64,
    blksize: u32,
    blocks_512: u64,
    /// The times, as the inode holds them.
    times: InodeTimes,
    meta_dirty: bool,
    detached_symlink_target: Vec<u8>,
    locks: AdvisoryLocks,
}

impl Ext4InodeMeta {
    /// A directory's size and blocks as `disk`, its inode as `ext4plus` left
    /// it, has them: `ext4plus` grows a directory by a block inside
    /// `Dir::link` (an entry that doesn't fit a linear directory, an htree
    /// leaf split) and writes its inode itself, and nothing here writes them
    /// back (#357). A create, mkdir, link or symlink that worked hands over
    /// its `Dir`'s inode; a failed one, and a rename (both parents), re-read
    /// it ([`Ext4Inode::retake_dir_geometry`]).
    fn take_dir_geometry(&mut self, disk: &Inode) {
        self.size = disk.size_in_bytes();
        self.blocks_512 = disk.blocks();
    }
}

/// Lifecycle states for [`Ext4Inode::lifecycle`]: `Live` transitions at most
/// once to either `Detached` (unlinked while open) or `Stale` (freed or reused
/// across live `undo`), never between the two.
const INODE_LIVE: u8 = 0;
const INODE_DETACHED: u8 = 1;
const INODE_STALE: u8 = 2;

/// VFS inode backed by `ext4` + unified `PageCache`.
///
/// `Drop` NEVER acquires any sleeping lock.
pub struct Ext4Inode {
    lock_id: u64,
    shared: Arc<Ext4Shared>,
    disk_ino: u32,
    /// On-disk `i_generation` captured when this inode was loaded (#658).
    generation: u32,
    ino: AtomicU64,
    inode_type: InodeType,
    /// A character or block device's number, read once when the inode was
    /// first loaded (`Ext4FsInner::read_rdev`); 0:0 for other types.
    rdev: DevId,
    open_count: AtomicU32,
    watch_count: AtomicU32,
    /// [`INODE_LIVE`], [`INODE_DETACHED`], or [`INODE_STALE`] (#658).
    lifecycle: AtomicU8,
    /// The errno of the writeback failure last logged, 0 once a writeback
    /// fully succeeds: one warning per failing streak and kind of error, not
    /// one per page or reclaim pass.
    writeback_errno: AtomicU32,
    /// The errno of the page-fill read failure last logged, 0 once a fill
    /// succeeds: one warning per failing streak and kind of error.
    read_errno: AtomicU32,
    /// A listing found the directory's records and `ReadDir` disagreeing,
    /// or a malformed record, and said so (once).
    warned_bad_listing: AtomicBool,
    /// FIFO pipe attachment slot (present iff `inode_type == InodeType::Fifo`).
    fifo: Option<alloc::boxed::Box<crate::linux::pipe::FifoSlot>>,
    meta: SleepMutex<Ext4InodeMeta>,
    pages: SleepMutex<PageCache>,
    mappers: Mappers,
}

impl Ext4Inode {
    /// Reject operations on an inode invalidated by live `undo` (#658).
    /// Methods holding a [`SnapGate`] guard only need this check once on entry:
    /// `live_undo` drains the gate before marking any inode stale, so normal
    /// staleness cannot change while a gate guard is held (the sole exception
    /// is [`Self::read_checked_disk_inode`], which can still mark an inode
    /// stale on an on-disk generation/type mismatch after a failed undo).
    /// `stat`, `mmap_page`, and `with_locks_mut` do not enter the gate and
    /// check under `meta` (Lock 4).
    fn ensure_fresh(&self) -> Result<(), VfsError> {
        if self.is_stale() { Err(VfsError::Stale) } else { Ok(()) }
    }

    /// Whether on-disk `disk` still matches this in-memory inode's identity
    /// (`i_generation` and file type).
    fn matches_disk(&self, disk: &Inode) -> bool {
        self.generation == disk.generation() && self.inode_type == map_file_type(disk.file_type())
    }

    fn mark_detached(&self) {
        let prev = self.lifecycle.compare_exchange(INODE_LIVE, INODE_DETACHED, Ordering::AcqRel, Ordering::Acquire);
        debug_assert!(prev.is_ok(), "Ext4Inode::mark_detached from non-live state: {prev:?}");
    }

    fn mark_stale(&self) -> bool {
        self.lifecycle.compare_exchange(INODE_LIVE, INODE_STALE, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// Mark this inode stale, remove its `live_inodes` entry if it still
    /// points at `self`, and record a deferred advisory-lock wake on the
    /// volume. Allocation-free (safe after the live `undo` commit point).
    fn mark_stale_in_registry(&self, inner: &mut Ext4FsInner) {
        if self.mark_stale() {
            self.shared.stale_lock_wake.store(true, Ordering::Release);
        }
        if inner.live_inodes.get(&self.disk_ino).is_some_and(|w| core::ptr::eq(w.as_ptr(), self)) {
            inner.live_inodes.remove(&self.disk_ino);
        }
    }

    /// Mark this inode stale, remove it from `live_inodes`, and drop its
    /// advisory locks and dirty metadata under `(meta, inner)`. Allocation-free.
    fn retire_stale_locked(&self, meta: &mut Ext4InodeMeta, inner: &mut Ext4FsInner) {
        self.mark_stale_in_registry(inner);
        meta.nlink = 0;
        meta.meta_dirty = false;
        meta.locks = AdvisoryLocks::new();
    }

    /// Re-read this inode from disk and verify its `i_generation` and file type
    /// still match the in-memory object (#658). A mismatch marks the inode
    /// stale, removes it from `live_inodes`, and answers `ESTALE`.
    fn read_checked_disk_inode(&self, inner: &mut Ext4FsInner) -> Result<Inode, VfsError> {
        let disk = Inode::read(&inner.ext4, self.disk_inode_index()).map_err(map_ext4_err)?;
        if !self.matches_disk(&disk) {
            self.mark_stale_in_registry(inner);
            return Err(VfsError::Stale);
        }
        Ok(disk)
    }

    /// Borrow the FIFO attachment slot when this inode is a named pipe.
    pub(crate) fn fifo_slot(&self) -> Option<&crate::linux::pipe::FifoSlot> {
        self.fifo.as_deref()
    }
    /// Extend by at most one zero-filled page toward `end`, preserving all
    /// existing bytes even when another description writes concurrently.
    pub(crate) fn extend_zeroed_chunk(&self, start: u64, end: u64) -> Result<u64, VfsError> {
        // Linux v6.12 ext4_alloc_file_blocks advances i_size after each successful
        // allocation and retains that progress on error. Keep the same size rule.
        // Cached zeros do not reserve disk blocks; writeback allocates them.
        // Reject the whole range before making any cached or size change.
        if end > self.shared.max_file_size {
            return Err(VfsError::FBig);
        }
        let (offset, n) = self.write_locked(super::WritePos::Extend { start, end }, &[0; 4096])?;
        if n == 0 && offset < end {
            return Err(VfsError::Io);
        }
        Ok(offset + n as u64)
    }

    fn set_mode_locked(&self, meta: &mut Ext4InodeMeta, mode: u16) -> Result<(), VfsError> {
        if !self.is_detached() && meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        let mut times = meta.times;
        times.set_ctime(self.shared.now());
        let perm = mode & 0o7777;
        if !self.is_detached() {
            let mut inner = self.shared.state.lock();
            let mut disk = self.read_checked_disk_inode(&mut inner)?;
            disk.set_mode(InodeMode::from_bits_retain((self.inode_type.to_mode_bits() as u16) | perm))
                .map_err(map_ext4_err)?;
            times.store_ctime(&mut disk);
            disk.write(&inner.ext4).map_err(map_ext4_err)?;
        }
        meta.mode = perm;
        meta.times = times;
        Ok(())
    }

    fn remove_privs_locked(&self, meta: &mut Ext4InodeMeta) -> Result<(), VfsError> {
        let mode = super::cred::current().mode_after_write(lumen_cred::File {
            uid: meta.uid,
            gid: meta.gid,
            mode: meta.mode,
            directory: false,
        });
        if mode != meta.mode {
            self.set_mode_locked(meta, mode)?;
        }
        Ok(())
    }

    fn store_charge(
        &self,
    ) -> Option<(Arc<crate::linux::process::store_quota::StoreQuota>, [u8; 16], lumen_proc::store_quota::Epoch, u64)>
    {
        if self.is_detached() {
            return None;
        }
        let snap = self.shared.cache.snap.as_ref()?;
        let thread = crate::linux::process::try_current_thread()?;
        let quota = thread.process().store_quota()?;
        let inode = (u64::from(self.generation) << 32) | u64::from(self.disk_ino);
        Some((quota, snap.store_id(), snap.quota_epoch(), inode))
    }

    /// Charge linked snapshot-backed data on the calling process's quota.
    /// The gate is held by the caller; admission never acquires the store lock.
    fn with_store_charge<T>(
        &self,
        range: core::ops::Range<u64>,
        tail: Option<u64>,
        write: impl FnOnce() -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        match self.store_charge() {
            Some((quota, volume, epoch, inode)) => quota.write(volume, epoch, inode, range, tail, write),
            None => write(),
        }
    }

    /// Charge before writable PTE publication. The fault path has entered
    /// the snap gate and holds Lock 1, with no page-cache or filesystem lock.
    pub(super) fn with_store_fault(
        &self,
        index: u64,
        install: impl FnOnce() -> crate::mm::user_vm::FaultResult,
    ) -> crate::mm::user_vm::FaultResult {
        match self.store_charge() {
            Some((quota, volume, epoch, inode)) => quota.fault(volume, epoch, inode, index, install),
            None => install(),
        }
    }

    /// WritePos::At uses its offset; Append selects EOF under meta (Lock 4).
    /// Extend selects max(EOF, start) and clips to end under the same lock.
    /// Returns where the write began and how much was written.
    fn write_locked(&self, position: super::WritePos, buf: &[u8]) -> Result<(u64, usize), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.inode_type == InodeType::Dir {
            return Err(VfsError::IsDir);
        }
        if self.inode_type != InodeType::File {
            return Err(VfsError::Inval);
        }
        if self.shared.read_only() && !self.is_detached() {
            return Err(VfsError::RoFs);
        }
        if let super::WritePos::At(at) = position
            && buf.is_empty()
        {
            return Ok((at, 0));
        }
        if !self.is_detached() {
            page_cache::maybe_reclaim_ext4_pages();
        }

        let mut meta = self.meta.lock();
        let detached = self.is_detached();
        if !detached && meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        // Again: the reclaim just run may have met a failed write (#349).
        if !detached && self.shared.read_only() {
            return Err(VfsError::RoFs);
        }
        let offset = match position {
            super::WritePos::At(at) => at,
            super::WritePos::Append => meta.size,
            super::WritePos::Extend { start, .. } => meta.size.max(start),
        };
        // A fallocate extension chooses EOF and clips its chunk under the
        // same inode lock as ordinary writes, never zeroing concurrent data.
        let buf = match position {
            super::WritePos::Extend { end, .. } => &buf[..buf.len().min(end.saturating_sub(offset) as usize)],
            _ => buf,
        };
        if buf.is_empty() {
            return Ok((offset, 0));
        }
        let old_size = meta.size;

        // Past the largest file the filesystem can map, write what fits (a
        // short write) and `EFBIG` once nothing does, as POSIX asks.
        let max = self.shared.max_file_size;
        if offset >= max {
            return Err(VfsError::FBig);
        }
        self.remove_privs_locked(&mut meta)?;
        let mut pages = self.pages.lock();
        let buf = &buf[..buf.len().min(usize::try_from(max - offset).unwrap_or(usize::MAX))];
        // A new page a write covers only part of starts as the disk's bytes
        // (below the old size) of a linked file, else as zeros. (A write
        // never dirties a detached file's page, and nothing writes one
        // back: `PageCache::writes_back`.) A failed disk read is logged by
        // `load_page`, on the first page (whose error is also returned) as
        // on a later one, where the write returns short and the error goes
        // nowhere else (#321).
        //
        // A partial page's read may meet a failed device write (its
        // eviction's, #349): the volume is then read-only, and nothing of
        // the write lands in that page, so the page cache holds no byte that
        // the disk never will from this write. Only the first and the last
        // page can be partial: on the first the write is refused (`EROFS`,
        // nothing written, the size and times as they were); on the last it
        // returns short, the pages before it taken while the volume was
        // healthy, as any write's bytes are until a sync (and those, like
        // every unsynced byte, now never reach the disk).
        // The entered gate and Lock 4 keep the volume epoch and inode
        // identity stable across every span in this write.
        let store_charge = self.store_charge();
        let done = pages.write_from_checked(
            offset,
            buf,
            old_size,
            |span| {
                if !detached && !span.whole_page() && span.page_start() < old_size {
                    let page = self.load_page(span.index(), old_size)?;
                    if self.shared.read_only() {
                        return Err(VfsError::RoFs);
                    }
                    Ok(page)
                } else {
                    CachePage::new_zeroed()
                }
            },
            |index, tail, write| match &store_charge {
                Some((quota, volume, epoch, inode)) => {
                    quota.write(*volume, *epoch, *inode, index..index + 1, tail, write)
                }
                None => write(),
            },
        )?;

        let written_end = offset + done as u64;
        let now_ts = self.shared.now();
        if written_end > meta.size {
            meta.size = written_end;
        }
        meta.times.modified(now_ts);
        if !detached {
            meta.meta_dirty = true;
        }
        Ok((offset, done))
    }

    fn from_disk_inode(
        shared: Arc<Ext4Shared>,
        disk: &Inode,
        blksize: u32,
        effective_nlink: u32,
        rdev: DevId,
    ) -> Arc<Self> {
        let disk_ino = disk.index.get();
        let meta = Ext4InodeMeta {
            mode: disk.mode().bits() & 0o7777,
            nlink: effective_nlink,
            uid: disk.uid(),
            gid: disk.gid(),
            size: disk.size_in_bytes(),
            blksize,
            blocks_512: disk.blocks(),
            times: InodeTimes::from_disk(disk),
            meta_dirty: false,
            detached_symlink_target: Vec::new(),
            locks: AdvisoryLocks::new(),
        };
        let inode_type = map_file_type(disk.file_type());
        let fifo = (inode_type == InodeType::Fifo).then(|| alloc::boxed::Box::new(crate::linux::pipe::FifoSlot::new()));
        Arc::new(Self {
            lock_id: next_lock_id(),
            shared,
            disk_ino,
            generation: disk.generation(),
            ino: AtomicU64::new(u64::from(disk_ino)),
            inode_type,
            rdev,
            open_count: AtomicU32::new(0),
            watch_count: AtomicU32::new(0),
            lifecycle: AtomicU8::new(INODE_LIVE),
            writeback_errno: AtomicU32::new(0),
            read_errno: AtomicU32::new(0),
            warned_bad_listing: AtomicBool::new(false),
            fifo,
            meta: SleepMutex::new(meta),
            pages: SleepMutex::new(PageCache::new_ext4()),
            mappers: Mappers::new(),
        })
    }

    /// `EIO` for a listing of this directory that can't be trusted, said
    /// once per directory: its records and `ReadDir` disagree, or one is
    /// malformed.
    fn bad_listing(&self, what: core::fmt::Arguments<'_>) -> VfsError {
        if !self.warned_bad_listing.swap(true, Ordering::AcqRel) {
            warn!(target: "vfs", "ext4 {:?} directory {}: can't list it: {what}", self.shared.dev, self.disk_ino);
        }
        VfsError::Io
    }

    /// [`LiveDirents`]'s error as `readdir`'s: a failed read as it is, a
    /// malformed record a [`bad_listing`](Self::bad_listing).
    fn walk_failed(&self, e: WalkError) -> VfsError {
        match e {
            WalkError::Read(e) => e,
            WalkError::Record(pos, why) => self.bad_listing(format_args!("a malformed record at {pos}: {why:?}")),
        }
    }

    fn disk_inode_index(&self) -> NonZeroU32 {
        NonZeroU32::new(self.disk_ino).expect("ext4 inode index is non-zero")
    }

    /// Reclaim up to `max_evict` clean unpinned `PageCache` pages (Lock 4 -> Lock 5).
    pub fn reclaim_clean_pages(&self, max_evict: usize) -> usize {
        if self.is_detached() || self.is_stale() || self.inode_type != InodeType::File {
            return 0;
        }
        let meta = self.meta.lock();
        if self.is_detached() || self.is_stale() || meta.nlink == 0 {
            return 0;
        }
        let mut pages = self.pages.lock();
        pages.evict_clean_oldest(max_evict)
    }

    /// The file's bytes of page `page_idx` below `file_size`, read from disk
    /// (Locks 6–8): at most a page, fewer for the file's last page.
    /// The caller holds Lock 4 (`file_size` is its `meta.size`) and Lock 5,
    /// and the page starts below `file_size`. Reached only through
    /// [`Self::load_page`], which logs a failure: a page fill calls that, so
    /// that no failed read goes unlogged (#321).
    fn read_disk_page(&self, page_idx: u64, file_size: u64) -> Result<Vec<u8>, VfsError> {
        let page_base = page_idx * PAGE_SIZE as u64;
        let mut tmp = vec![0u8; page::valid_len(page_idx, file_size)];
        let mut inner = self.shared.state.lock();
        let disk = self.read_checked_disk_inode(&mut inner)?;
        ext4_read_full(&inner.ext4, &disk, &mut tmp, page_base).map_err(map_ext4_err)?;
        Ok(tmp)
    }

    /// A new page, not yet in the cache, holding page `page_idx` as on disk
    /// and zero past `file_size`: the fill of a missing page for `read_at`,
    /// `mmap_page` and `write_at`'s partial pages. Same locks as
    /// `read_disk_page`. A failed read is logged naming the device, inode
    /// and page ([`Self::note_read_error`]): a mapping's fault turns it into
    /// `SIGBUS`, and a read or write past its first page into a short count,
    /// neither of which says anything of the disk (#321).
    fn load_page(&self, page_idx: u64, file_size: u64) -> Result<CachePage, VfsError> {
        let tmp = match self.read_disk_page(page_idx, file_size) {
            Ok(tmp) => {
                self.read_errno.store(0, Ordering::Relaxed);
                tmp
            }
            Err(e) => {
                self.note_read_error(e, page_idx);
                return Err(e);
            }
        };
        let cp = CachePage::new_zeroed()?;
        cp.write_bytes(0, &tmp);
        Ok(cp)
    }

    /// Write-type operation `op` begins on this inode: `EROFS` on a
    /// read-only volume unless the inode is detached (its work is in memory).
    fn writable_op(&self, op: &'static str) -> Result<WriteOp<'_>, VfsError> {
        if self.is_detached() { Ok(self.shared.memory_op(op)) } else { self.shared.writable_op(op) }
    }

    /// The volume is read-only for this file's shared mappings: mounted so,
    /// or errored since (`errors=remount-ro`, #349), and the file linked (a
    /// detached one's pages, all in memory, are written as its `write`
    /// writes them), for `page_cache::mapped_read_only`.
    pub(super) fn volume_read_only(&self) -> bool {
        !self.is_detached() && self.shared.read_only()
    }

    /// This file's page-cache lock (Lock 5), for
    /// `page_cache::MappedPage::copy_to_frame`.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first user: file-backed MAP_PRIVATE CoW (#255)
    pub(super) fn page_cache_lock(&self) -> &SleepMutex<PageCache> {
        &self.pages
    }

    /// Address spaces currently mapping this file (level 10c leaf spinlock;
    /// never acquired under `pages`), for `page_cache::mappable_parts`.
    pub(super) fn mappers(&self) -> &Mappers {
        &self.mappers
    }

    /// Per-volume snap gate owning this inode (#655).
    pub(crate) fn snap_gate(&self) -> &Arc<SnapGate> {
        &self.shared.gate
    }

    /// This file's cached page `index`, filled when missing, and its size
    /// read with it: `ext4`'s side of [`page_cache::mmap_page`] (its
    /// contract), through `PageCache::map_page`. A missing page of a linked
    /// file is read from disk, once the hard cap lets it in; a hole in a
    /// detached file (every page holding data was read in when it was
    /// detached) gets a zero page, counted against the detached quota (not
    /// the hard limit).
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // first user: file-backed mmap (#255)
    pub(super) fn mmap_page(&self, index: u64) -> Result<(Arc<CachePage>, u64), VfsError> {
        let _wake_locks = FlushStaleLockWake(&self.shared);
        // Fast check before `maybe_reclaim_ext4_pages` so stale inodes skip reclaim.
        self.ensure_fresh()?;
        if self.inode_type != InodeType::File {
            return Err(VfsError::NoDev);
        }
        if !self.is_detached() {
            page_cache::maybe_reclaim_ext4_pages();
        }
        let meta = self.meta.lock();
        self.ensure_fresh()?;
        let detached = self.is_detached();
        if !detached && meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        let file_size = meta.size;
        let page = self.pages.lock().map_page(index, file_size, || {
            if detached { CachePage::new_zeroed() } else { self.load_page(index, file_size) }
        })?;
        Ok((page, file_size))
    }

    /// A failed truncate couldn't put back the tail bytes it zeroed on disk:
    /// the file reads zeros there once its cached page is evicted.
    fn log_tail_restore_failure(&self) {
        error!(
            target: "vfs",
            "ext4 {:?} inode {}: truncate failed and its tail bytes couldn't be restored on disk",
            self.shared.dev,
            self.disk_ino
        );
    }

    /// Log a writeback failure of `what` once per failing streak, and again
    /// whenever the kind of error changes.
    fn note_writeback_error(&self, err: VfsError, what: fmt::Arguments<'_>) {
        if self.writeback_errno.swap(err.to_errno(), Ordering::AcqRel) != err.to_errno() {
            warn!(target: "vfs", "ext4 {:?} inode {}: writeback of {what} failed: {err:?}", self.shared.dev, self.disk_ino);
        }
    }

    /// Log a page fill's failed disk read once per failing streak (until a
    /// fill succeeds), and again whenever the kind of error changes.
    fn note_read_error(&self, err: VfsError, page_idx: u64) {
        let errno = err.to_errno();
        if self.read_errno.swap(errno, Ordering::AcqRel) != errno {
            warn!(
                target: "vfs",
                "ext4 {:?} inode {}: reading page {page_idx} (offset {}) failed: {err:?}",
                self.shared.dev,
                self.disk_ino,
                page_idx * PAGE_SIZE as u64
            );
        }
    }

    /// Write one dirty page's bytes below `file_size` back to disk (Lock 6
    /// and below), clearing its dirty bit first and setting it again if the
    /// write fails, so a failed writeback is retried (unless it errored
    /// the volume, #349: then never) and the page is never evicted as
    /// clean. The caller holds the inode's Lock 4 and Lock 5 (the
    /// page's bytes are read under Lock 5). `Ok(None)` for a page wholly past
    /// `file_size` (nothing to write), else the new `i_blocks`.
    fn write_back_page(&self, page_idx: u64, page: &CachePage, file_size: u64) -> Result<Option<u64>, VfsError> {
        let valid = page::valid_len(page_idx, file_size);
        if valid == 0 {
            return Ok(None);
        }
        let page_off = page_idx * PAGE_SIZE as u64;
        let _writeback = page.begin_writeback();
        let mut bounce = [0u8; PAGE_SIZE];
        page.read_bytes(0, &mut bounce[..valid]);
        let res = {
            let mut inner = self.shared.state.lock();
            self.read_checked_disk_inode(&mut inner).and_then(|mut disk| {
                ext4_write_all(&inner.ext4, &mut disk, &bounce[..valid], page_off).map_err(map_ext4_err)?;
                Ok(disk.blocks())
            })
        };
        if let Err(e) = res {
            page.set_dirty();
            self.note_writeback_error(e, format_args!("page {page_idx} (offset {page_off})"));
        }
        res.map(Some)
    }

    /// Write back up to `max_evict` dirty pages (Lock 4 -> Lock 5 -> Lock 6 -> 7 -> 8),
    /// then evict every page it wrote that is still clean and unpinned, then
    /// up to `max_evict` minus those more clean pages, oldest within a bounded
    /// scan window first. Both snapshots resume from persistent cursors. A page
    /// whose write fails for another reason (`NoSpc`, a read) stays dirty
    /// (and is never evicted); the others are still written. A failed device
    /// write stops the writeback there, the rest left dirty, and on a volume
    /// errored so (#349) nothing is written back at all: only clean pages
    /// go. The number of pages evicted.
    pub fn reclaim_dirty_pages(&self, max_evict: usize) -> usize {
        let _wake_locks = FlushStaleLockWake(&self.shared);
        if self.is_detached() || self.is_stale() || self.inode_type != InodeType::File || self.shared.mounted_ro {
            return 0;
        }
        // While the snap gate is closed or errored (#349, #655), skip dirty
        // ext4 pages and evict only clean ones.
        let gate = self.shared.gate.try_enter();
        if gate.is_none() || self.shared.errored() {
            let _meta = self.meta.lock();
            return self.pages.lock().evict_clean_oldest(max_evict);
        }
        let _op = self.shared.op("writeback");
        let mut meta = self.meta.lock();
        if self.is_detached() || self.is_stale() || meta.nlink == 0 {
            return 0;
        }
        let file_size = meta.size;
        let mut pages = self.pages.lock();
        let Ok(dirty) = pages.collect_dirty_batch(max_evict) else {
            return 0;
        };
        let mut flushed_indices = Vec::new();
        if super::page_cache::reclaim_reserve(&mut flushed_indices, dirty.len().min(max_evict)).is_err() {
            return 0;
        }
        let mut failed = false;
        for (page_idx, page) in dirty.into_iter().take(max_evict) {
            if crate::mm::frame::free_frames() < super::page_cache::WRITEBACK_RESERVE_FRAMES {
                break;
            }
            match self.write_back_page(page_idx, &page, file_size) {
                Ok(Some(blocks_512)) => {
                    meta.blocks_512 = blocks_512;
                    flushed_indices.push(page_idx);
                }
                Ok(None) => {}
                Err(_) => failed = true,
            }
            if self.shared.errored() {
                break;
            }
        }
        if !failed {
            self.writeback_errno.store(0, Ordering::Release);
        }
        let mut evicted = pages.evict_if_clean_unpinned(&flushed_indices);
        if evicted < max_evict {
            evicted += pages.evict_clean_oldest(max_evict - evicted);
        }
        evicted
    }

    /// Flush all dirty `PageCache` pages and authoritative metadata to `ext4`
    /// under `Lock 4 -> Lock 5 -> Lock 6 -> Lock 7 -> Lock 8`. A page whose
    /// write fails for another reason (`NoSpc`, a read) stays dirty, and
    /// `meta_dirty` stays set if the metadata write fails, so a later sync
    /// retries both; every other page is still written, and the first error
    /// is returned. A failed device write stops it there (#349): the volume
    /// is read-only, the rest stays dirty in memory and is never written.
    fn flush_to_ext4(&self, data_only: bool) -> Result<(), VfsError> {
        if self.is_detached() || self.is_stale() || self.shared.mounted_ro {
            return Ok(());
        }
        // Errored (#349): what it would write will never land, and writing
        // it into the cache would only fill the slots reads need.
        if self.shared.errored() {
            return Err(VfsError::Io);
        }
        let mut meta = self.meta.lock();
        if self.is_detached() || self.is_stale() || meta.nlink == 0 {
            return Ok(());
        }
        let file_size = meta.size;
        let mut first_err: Option<VfsError> = None;
        if self.inode_type == InodeType::File {
            let pages = self.pages.lock();
            for (page_idx, page) in pages.collect_dirty()? {
                match self.write_back_page(page_idx, &page, file_size) {
                    Ok(Some(blocks_512)) => meta.blocks_512 = blocks_512,
                    Ok(None) => {}
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
                if self.shared.errored() {
                    break;
                }
            }
        }
        if self.shared.errored() {
            return Err(first_err.unwrap_or(VfsError::Io));
        }

        if meta.meta_dirty || !data_only {
            let res = (|| -> Result<(), VfsError> {
                let mut inner = self.shared.state.lock();
                let mut disk = self.read_checked_disk_inode(&mut inner)?;
                if self.inode_type == InodeType::File && disk.size_in_bytes() != meta.size {
                    ext4_truncate(&inner.ext4, &mut disk, meta.size).map_err(map_ext4_err)?;
                }
                if meta.meta_dirty {
                    let full_mode = (self.inode_type.to_mode_bits() as u16) | (meta.mode & 0o7777);
                    disk.set_mode(InodeMode::from_bits_retain(full_mode)).map_err(map_ext4_err)?;
                    disk.set_uid(meta.uid);
                    disk.set_gid(meta.gid);
                    meta.times.store(&mut disk);
                    disk.write(&inner.ext4).map_err(map_ext4_err)?;
                    meta.blocks_512 = disk.blocks();
                    meta.meta_dirty = false;
                }
                Ok(())
            })();
            if let Err(e) = res {
                self.note_writeback_error(e, format_args!("its metadata"));
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => {
                self.writeback_errno.store(0, Ordering::Release);
                Ok(())
            }
        }
    }

    /// Make the new symlink inode `sym` a fast symlink to `target` (at most 60
    /// bytes fit in `i_block`; `symlink` passes at most 59, the most
    /// `ext4plus` reads back inline): no `EXTENTS` flag, `i_size = target.len()`, the target in
    /// `i_block`. `ext4plus` keeps its inline-data setter private, so the
    /// bytes are written to the inode table directly (as
    /// `zero_inline_symlink_before_unlink` does), then the inode is re-read.
    fn write_inline_symlink_target(inner: &Ext4FsInner, mut sym: Inode, target: &[u8]) -> Result<Inode, VfsError> {
        debug_assert!(target.len() <= 60);
        sym.set_flags(sym.flags().difference(InodeFlags::EXTENTS));
        sym.set_size_in_bytes(target.len() as u64);
        sym.write(&inner.ext4).map_err(map_ext4_err)?;
        let off = inner.layout.inode_disk_offset(&inner.bcache, sym.index.get())?;
        let mut body = [0u8; 60];
        body[..target.len()].copy_from_slice(target);
        inner.bcache.write_at(off + I_BLOCK_OFFSET, &body).map_err(|e| map_block_error(&e))?;
        Inode::read(&inner.ext4, sym.index).map_err(map_ext4_err)
    }

    fn read_inline_symlink_unlocked(inner: &Ext4FsInner, disk: &Inode) -> Result<Vec<u8>, VfsError> {
        let len = disk.size_in_bytes() as usize;
        if len == 0 {
            return Ok(Vec::new());
        }
        if len > 60 {
            return Err(VfsError::Inval);
        }
        let mut buf = vec![0u8; len];
        inner.layout.read_i_block(&inner.bcache, disk.index.get(), &mut buf)?;
        Ok(buf)
    }

    /// Zero an inline (fast) symlink's or special inode's size and `i_block`
    /// (device, FIFO or socket) before the unlink that frees it. Return bytes to
    /// restore if the unlink fails. `ext4plus`'s `delete_file` reads `i_block`
    /// as block numbers (it has no fast-symlink or device case), so freeing an
    /// inode whose `i_block` holds target text or a device number would free
    /// someone else's blocks or panic on garbage ones. Only when this is the
    /// last link: other links keep the target or device number.
    fn zero_inline_symlink_before_unlink(
        inner: &Ext4FsInner,
        disk_ino: u32,
        disk: Inode,
        child_nlink: u32,
    ) -> Result<(Inode, Option<SavedInlineSymlink>), VfsError> {
        let idx = NonZeroU32::new(disk_ino).ok_or(VfsError::Inval)?;
        if child_nlink <= 1 && disk.links_count() <= 1 && i_block_holds_no_block_numbers(inner, &disk)? {
            let off = inner.layout.inode_disk_offset(&inner.bcache, disk_ino)?;
            // Read the contiguous inode span `[0x04..0x70)` covering `size_lo` (0x04..0x08),
            // `inline_60` (0x28..0x64), and `size_hi` (0x6c..0x70) so we can zero all three
            // fields in a single `bcache.write_at` call without ever splitting `inline_60`
            // from `size_lo` on a write-cutoff fault.
            let mut span = [0u8; 0x6c];
            inner.bcache.read_at(off + 0x04, &mut span).map_err(|e| map_block_error(&e))?;
            let saved = SavedInlineSymlink { off, span };

            let mut zeroed_span = span;
            zeroed_span[0x00..0x04].fill(0);
            zeroed_span[0x24..0x60].fill(0);
            zeroed_span[0x68..0x6c].fill(0);
            inner.bcache.write_at(off + 0x04, &zeroed_span).map_err(|e| map_block_error(&e))?;

            return match Inode::read(&inner.ext4, idx) {
                Ok(zeroed_disk) => Ok((zeroed_disk, Some(saved))),
                Err(e) => {
                    saved.restore(inner, disk_ino);
                    Err(map_ext4_err(e))
                }
            };
        }
        Ok((disk, None))
    }

    /// Phase 1 of Gate 6 detach-while-open: copy the file's on-disk data that
    /// isn't cached yet into new pages (or read the symlink target) and
    /// reserve `DETACHED_QUOTA` WITHOUT mutating `detached`, `nlink`,
    /// `meta_dirty`, `live_inodes`, or `PageCache` ownership yet. Pages that
    /// read back all zero are left out: once detached, a missing page reads as
    /// zeros anyway.
    ///
    /// The scan is bounded, since it runs under the namespace locks. It stops
    /// as soon as the non-zero blocks copied account for every block the
    /// inode has allocated (so a large sparse file with its data near the
    /// start is cheap), and gives up with `NoSpc` after
    /// [`DETACHED_SCAN_LIMIT_PAGES`] uncached pages. The trade-off: unlinking
    /// an open file fails whenever its allocated blocks aren't all accounted
    /// for by non-zero data within that scan (data lying further out in a
    /// sparse file, a long run of zero-filled blocks, or extent and
    /// indirect blocks counted in `i_blocks`), as one with more data than
    /// the detached quota already does.
    ///
    /// If the subsequent disk unlink/rmdir/rename fails, dropping the returned
    /// `PreparedDetach` automatically releases the `DETACHED_QUOTA` reservation.
    ///
    /// Caller holds Lock 3 and ordered Lock 4 on `target` (`meta_guard`).
    fn prepare_detach<'a>(
        target: &'a Arc<Ext4Inode>,
        meta_guard: &Ext4InodeMeta,
    ) -> Result<Option<PreparedDetach<'a>>, VfsError> {
        if target.is_detached() {
            return Ok(None);
        }
        let payload = match target.inode_type {
            InodeType::File => {
                let pages = target.pages.lock();
                let expected_existing_pages = pages.len();
                let mut quota_guard = DetachedQuotaGuard::new();
                quota_guard.try_reserve(expected_existing_pages)?;

                let file_size = meta_guard.size;
                let mut faulted: Vec<(u64, Arc<CachePage>)> = Vec::new();
                if file_size > 0 {
                    let (disk, allocated_blocks, block_size) = {
                        let inner = target.shared.state.lock();
                        let disk = Inode::read(&inner.ext4, target.disk_inode_index()).map_err(map_ext4_err)?;
                        let allocated = disk.fs_blocks(&inner.ext4).map_err(map_ext4_err)?;
                        (disk, allocated, inner.layout.block_size() as usize)
                    };
                    if allocated_blocks > 0 && disk.size_in_bytes() > 0 {
                        // Data on disk ends at its own size even if the cached
                        // size is larger.
                        let num_pages = file_size.min(disk.size_in_bytes()).div_ceil(PAGE_SIZE as u64);
                        let mut tmp = vec![0u8; PAGE_SIZE];
                        // Non-zero filesystem blocks copied so far: each was
                        // allocated, so once they reach `allocated_blocks` no
                        // data is left on disk to copy. (Metadata blocks and
                        // zero-filled data blocks only delay this; they never
                        // end the scan early.)
                        let mut data_blocks_seen = 0u64;
                        let mut last_counted_block: Option<u64> = None;
                        let mut scanned = 0usize;
                        let step = block_size.min(PAGE_SIZE);
                        for p in 0..num_pages {
                            if data_blocks_seen >= allocated_blocks {
                                break;
                            }
                            // A cached page is authoritative and isn't copied,
                            // but the disk blocks under it still count toward
                            // the allocated ones. Those reads are bounded by
                            // the cached page count, which the reservation
                            // above caps at the detached quota.
                            let cached = pages.get(p).is_some();
                            if !cached {
                                if scanned >= DETACHED_SCAN_LIMIT_PAGES {
                                    return Err(VfsError::NoSpc);
                                }
                                scanned += 1;
                            }
                            let page_off = p * PAGE_SIZE as u64;
                            let chunk = page::valid_len(p, file_size);
                            tmp[..chunk].fill(0);
                            {
                                let inner = target.shared.state.lock();
                                ext4_read_full(&inner.ext4, &disk, &mut tmp[..chunk], page_off)
                                    .map_err(map_ext4_err)?;
                            }
                            // Count each filesystem block with a non-zero byte
                            // once (a block may span several pages).
                            let mut any_nonzero = false;
                            for (i, sub) in tmp[..chunk].chunks(step).enumerate() {
                                if sub.iter().any(|&x| x != 0) {
                                    any_nonzero = true;
                                    let blk = (page_off + (i * step) as u64) / block_size as u64;
                                    if last_counted_block != Some(blk) {
                                        last_counted_block = Some(blk);
                                        data_blocks_seen += 1;
                                    }
                                }
                            }
                            if any_nonzero && !cached {
                                quota_guard.try_reserve(1)?;
                                let cp = Arc::new(CachePage::new_zeroed()?);
                                cp.write_bytes(0, &tmp[..chunk]);
                                faulted.push((p, cp));
                            }
                        }
                    }
                }
                PreparedDetachPayload::File { expected_existing_pages, faulted, quota_guard }
            }
            InodeType::Symlink => {
                let inner = target.shared.state.lock();
                let disk = Inode::read(&inner.ext4, target.disk_inode_index()).map_err(map_ext4_err)?;
                let target_bytes = if is_inline_symlink(&inner, &disk)? {
                    Self::read_inline_symlink_unlocked(&inner, &disk)?
                } else {
                    inner.ext4.read_inode_file(&disk).map_err(map_ext4_err)?
                };
                PreparedDetachPayload::Symlink { target_bytes }
            }
            _ => PreparedDetachPayload::Other,
        };
        Ok(Some(PreparedDetach { target, payload }))
    }

    /// Phase 3 (infallible) of Gate 6 detach-while-open: commit `PageCache`
    /// ownership, remove from `live_inodes`, assign synthetic high-bit `ino`,
    /// and mark `detached = true` (`nlink = 0`, `meta_dirty = false`) AFTER
    /// the disk unlink/rmdir/rename succeeds.
    ///
    /// Caller holds Lock 3 and ordered Lock 4 on `prepared.target` (`meta_guard`).
    fn commit_detach(prepared: PreparedDetach<'_>, meta_guard: &mut Ext4InodeMeta) {
        match prepared.payload {
            PreparedDetachPayload::File { expected_existing_pages, faulted, quota_guard } => {
                let mut pages = prepared.target.pages.lock();
                debug_assert_eq!(pages.len(), expected_existing_pages);
                pages.commit_detached(faulted);
                quota_guard.commit();
            }
            PreparedDetachPayload::Symlink { target_bytes } => {
                meta_guard.detached_symlink_target = target_bytes;
            }
            PreparedDetachPayload::Other => {}
        }

        {
            let mut inner = prepared.target.shared.state.lock();
            inner.live_inodes.remove(&prepared.target.disk_ino);
        }
        prepared.target.mark_detached();
        prepared.target.ino.store(next_detached_ino(), Ordering::Release);
        meta_guard.nlink = 0;
        meta_guard.meta_dirty = false;
    }

    fn unlink_nondir_with_recovery(
        inner: &mut Ext4FsInner,
        parent_ino: NonZeroU32,
        dname: DirEntryName<'_>,
        child_arc: &Arc<Ext4Inode>,
        child_nlink: u32,
    ) -> Result<UnlinkDiskOutcome, VfsError> {
        let parent_disk = Inode::read(&inner.ext4, parent_ino).map_err(map_ext4_err)?;
        let mut parent_dir = Dir::open_inode(&inner.ext4, parent_disk).map_err(map_ext4_err)?;
        let mut child_disk = Inode::read(&inner.ext4, child_arc.disk_inode_index()).map_err(map_ext4_err)?;
        let effective_nlink =
            inner.apply_nlink_bounds(child_arc.disk_ino, u32::from(child_disk.links_count()).max(child_nlink));
        let effective_u16 = links_u16(effective_nlink);
        inner.store_bounded_links(&mut child_disk, effective_u16)?;
        let (child_disk, saved_inline) =
            Self::zero_inline_symlink_before_unlink(inner, child_arc.disk_ino, child_disk, effective_nlink)?;
        match parent_dir.unlink(dname, child_disk) {
            Ok(rem) => {
                let remaining_nlink = inner.after_entry_gone(child_arc.disk_ino, effective_nlink, rem.as_ref());
                Ok(UnlinkDiskOutcome::Completed { remaining_nlink, post_err: None })
            }
            Err(e) => {
                let err = map_ext4_err(e);
                match entry_at(&inner.ext4, parent_ino, dname) {
                    Ok(entry) if entry.index.get() == child_arc.disk_ino => {
                        if let Some(saved) = saved_inline {
                            saved.restore(inner, child_arc.disk_ino);
                        }
                        let _ = inner.write_links_or_pin(child_arc.disk_inode_index(), effective_u16);
                        // Entry is still present on disk: keep meta.nlink aligned with bounds.
                        Ok(UnlinkDiskOutcome::Aborted { err, actual_nlink: u32::from(effective_u16) })
                    }
                    Err(Ext4Error::NotFound) => {
                        // The entry was removed on disk before `delete_file` /
                        // `free_inode` failed, so the inode may already be
                        // freed: don't restore `saved_inline` or write
                        // `effective_nlink` onto it unless a link survives.
                        let remaining =
                            surviving_inode(&inner.ext4, child_arc.disk_inode_index(), false, effective_nlink);
                        let remaining_nlink =
                            inner.after_entry_gone(child_arc.disk_ino, effective_nlink, remaining.as_ref());
                        // A last link's free failed. (A link left whose
                        // inode doesn't read back also comes out `None`:
                        // nothing was freed then, so nothing is logged.)
                        if is_last_link(false, effective_nlink) {
                            inner.log_failed_free(parent_ino, child_arc.disk_ino, &err);
                        }
                        Ok(UnlinkDiskOutcome::Completed { remaining_nlink, post_err: Some(err) })
                    }
                    Ok(_) => {
                        // The name now points at another inode: our child's
                        // entry is gone, so its zeroed inline target is not
                        // restored (the inode may be freed).
                        inner.set_nlink_exact(child_arc.disk_ino, effective_nlink);
                        Ok(UnlinkDiskOutcome::Aborted { err, actual_nlink: effective_nlink })
                    }
                    Err(_) => {
                        // The directory can't be read back, so decide from
                        // the child inode itself ([`child_after_failed_unlink`]):
                        // restoring onto a zeroed one would revive a number
                        // another create can reuse, and keeping one whose
                        // blocks were freed live would let writes through an
                        // open descriptor reach a new file given them (#330).
                        // Forgotten, an open one is detached (`settle_child`):
                        // its pages are never written back.
                        let last_link = is_last_link(false, effective_nlink);
                        if inner.child_lost_entry("unlink", parent_ino, child_arc, last_link) {
                            // Only a last link is ever judged lost.
                            inner.forget_freed(child_arc.disk_ino);
                            inner.log_failed_free(parent_ino, child_arc.disk_ino, &err);
                            return Ok(UnlinkDiskOutcome::Completed { remaining_nlink: None, post_err: Some(err) });
                        }
                        // Kept live: nothing of it was freed, or that can't
                        // be told (logged as such). Assume the entry survived
                        // and put the inline target back, or a surviving
                        // symlink would read as empty. If the entry was in
                        // fact removed, the restored inode is an orphan
                        // `e2fsck` reattaches, with its target.
                        if let Some(saved) = saved_inline {
                            saved.restore(inner, child_arc.disk_ino);
                        }
                        inner.set_nlink_exact(child_arc.disk_ino, effective_nlink);
                        Ok(UnlinkDiskOutcome::Aborted { err, actual_nlink: effective_nlink })
                    }
                }
            }
        }
    }

    fn unlink_dir_with_recovery(
        inner: &mut Ext4FsInner,
        parent_ino: NonZeroU32,
        dname: DirEntryName<'_>,
        child_arc: &Arc<Ext4Inode>,
        child_nlink: u32,
        parent_mem_nlink: u32,
    ) -> Result<RmdirDiskOutcome, VfsError> {
        let mut child_disk = Inode::read(&inner.ext4, child_arc.disk_inode_index()).map_err(map_ext4_err)?;
        let effective_links =
            inner.apply_nlink_bounds(child_arc.disk_ino, u32::from(child_disk.links_count()).max(child_nlink));
        let effective_links_u16 = links_u16(effective_links);
        let keeps_a_link = !is_last_link(true, effective_links);
        let pre_unlink_links = if keeps_a_link { effective_links_u16 } else { 1 };
        if child_disk.links_count() != pre_unlink_links {
            child_disk.set_links_count(pre_unlink_links);
            child_disk.write(&inner.ext4).map_err(map_ext4_err)?;
            if keeps_a_link {
                inner.clear_nlink_bounds(child_arc.disk_ino);
            }
        }

        let mut remaining = None;
        let unlink_res = (|| -> Result<(), Ext4Error> {
            let parent_disk = Inode::read(&inner.ext4, parent_ino)?;
            let mut parent_dir = Dir::open_inode(&inner.ext4, parent_disk)?;
            remaining = parent_dir.unlink(dname, child_disk.clone())?;
            Ok(())
        })();

        let unlink_err = match unlink_res {
            Ok(()) => None,
            Err(e) => {
                let err = map_ext4_err(e);
                match entry_at(&inner.ext4, parent_ino, dname) {
                    Ok(entry) if entry.index.get() == child_arc.disk_ino => {
                        let _ = inner.write_links_or_pin(child_arc.disk_inode_index(), effective_links_u16);
                        return Ok(RmdirDiskOutcome::StillPresent { err, actual_nlink: effective_links });
                    }
                    Err(Ext4Error::NotFound) => {
                        // The entry was removed on disk before `delete_file`
                        // / `free_inode` failed, so the inode may already be
                        // freed: don't write `effective_links` onto it unless
                        // a link survives.
                        remaining = surviving_inode(&inner.ext4, child_arc.disk_inode_index(), true, effective_links);
                        Some(err)
                    }
                    // The directory can't be read back: a child that
                    // `delete_file` already zeroed, or whose blocks it
                    // already freed, has lost its entry, as unlink decides
                    // ([`child_after_failed_unlink`]); keeping it live would
                    // let a new inode alias it, or a create in it write into
                    // blocks a new directory was given (#330).
                    Err(_) if inner.child_lost_entry("rmdir", parent_ino, child_arc, !keeps_a_link) => {
                        remaining = None;
                        Some(err)
                    }
                    // Kept live: nothing of it was freed, or that can't be
                    // told (logged as such), or the name is on another inode.
                    Ok(_) | Err(_) => {
                        inner.set_nlink_exact(child_arc.disk_ino, effective_links);
                        return Ok(RmdirDiskOutcome::StillPresent { err, actual_nlink: effective_links });
                    }
                }
            }
        };

        // The entry is gone. If the parent can't be read back to lower its
        // count, its count in memory less one is pinned (#325).
        let remaining_nlink = inner.after_entry_gone(child_arc.disk_ino, effective_links, remaining.as_ref());
        // A last link's free failed (only a last link reaches `delete_file`).
        if let (None, Some(err), true) = (remaining_nlink, &unlink_err, is_last_link(true, effective_links)) {
            inner.log_failed_free(parent_ino, child_arc.disk_ino, err);
        }
        let (parent_nlink, dotdot_err) = inner.remove_dotdot_link(parent_ino, parent_mem_nlink.saturating_sub(1));
        Ok(RmdirDiskOutcome::Removed { remaining_nlink, parent_nlink, post_err: unlink_err.or(dotdot_err) })
    }

    /// Take a rename target's entry `dname` out of `parent_ino` without
    /// lowering the target's link count, so its inode and data stay
    /// allocated until the source has landed at that name (see `rename`).
    /// `Dir::unlink` writes the count it is handed minus one, so it is handed
    /// one more than the target keeps. Returns the count the target keeps on
    /// disk. An error leaves the entry in place; the target's count is the
    /// same either way.
    fn take_out_target_entry(
        inner: &mut Ext4FsInner,
        parent_ino: NonZeroU32,
        dname: DirEntryName<'_>,
        target: &Arc<Ext4Inode>,
        target_nlink: u32,
    ) -> Result<u16, VfsError> {
        let mut disk = Inode::read(&inner.ext4, target.disk_inode_index()).map_err(map_ext4_err)?;
        let effective = inner.apply_nlink_bounds(target.disk_ino, u32::from(disk.links_count()).max(target_nlink));
        // One more than `u16::MAX` can't be handed over (as with mkdir's
        // link limit, `VfsError` has no EMLINK).
        let pinned = u16::try_from(effective).ok().and_then(|n| n.checked_add(1)).ok_or(VfsError::NoSpc)?;
        let effective_u16 = pinned - 1;
        inner.store_bounded_links(&mut disk, effective_u16)?;
        disk.set_links_count(pinned);
        let res = Inode::read(&inner.ext4, parent_ino)
            .and_then(|p| Dir::open_inode(&inner.ext4, p))
            .and_then(|mut d| d.unlink(dname, disk));
        let Err(e) = res else {
            return Ok(effective_u16);
        };
        let err = map_ext4_err(e);
        match dir_has_entry(&inner.ext4, parent_ino, dname, target.disk_ino) {
            Ok(true) => Err(err),
            // The entry went before a later write failed: carry on with the
            // target held as if the removal had succeeded.
            Ok(false) => Ok(effective_u16),
            Err(_) => {
                error!(
                    target: "vfs",
                    "ext4 {:?} directory {parent_ino}: taking rename target inode {} out failed and the directory \
                     doesn't read back; assuming its entry is still there; run e2fsck",
                    inner.dev,
                    target.disk_ino
                );
                Err(err)
            }
        }
    }
}

impl Ext4Inode {
    /// Apply `fate` to `child`'s in-memory state (`meta`, under its Lock 4
    /// guard) and end its prepared detach: committed when its last entry
    /// went ([`ChildFate::Freed`], [`Self::commit_detach`]), else dropped,
    /// which releases the quota it reserved. An inode detached already is
    /// left alone.
    fn settle_child(
        child: &Arc<Ext4Inode>,
        meta: &mut Ext4InodeMeta,
        prepared: Option<PreparedDetach<'_>>,
        fate: ChildFate,
    ) {
        if let ChildFate::Freed { .. } = fate
            && let Some(prepared) = prepared
        {
            Self::commit_detach(prepared, meta);
            return;
        }
        drop(prepared);
        if child.is_detached() {
            return;
        }
        match fate {
            ChildFate::Kept(links) => meta.nlink = links,
            ChildFate::Remaining { links, now } => {
                meta.nlink = links;
                meta.times.set_ctime(now);
                if links > 0 {
                    meta.meta_dirty = true;
                }
            }
            ChildFate::Freed { ctime } => {
                meta.nlink = 0;
                if let Some(now) = ctime {
                    meta.times.set_ctime(now);
                }
                meta.meta_dirty = false;
            }
        }
    }

    /// This directory's size and blocks re-read from its inode into `meta`
    /// (its Lock 4 guard; Lock 6 held, as writeback takes them), where no
    /// `Dir` that linked into it is at hand: after a rename, and after a
    /// create, mkdir, link or symlink that failed, whose failed `Dir::link`
    /// (or `discard_orphan`'s link) may have grown it (#357). Best effort:
    /// an inode that can't be read leaves the cached values (logged at
    /// debug), the operation's own result stands, and `stat` never reads
    /// the disk.
    fn retake_dir_geometry(&self, meta: &mut Ext4InodeMeta, ext4: &Ext4) {
        match Inode::read(ext4, self.disk_inode_index()) {
            Ok(disk) => meta.take_dir_geometry(&disk),
            Err(e) => debug!(
                target: "vfs",
                "ext4 {:?} inode {}: keeping the directory's cached size: reading its inode failed: {e:?}",
                self.shared.dev,
                self.disk_ino
            ),
        }
    }

    /// A rename's parents' size and blocks from their inodes
    /// ([`Self::retake_dir_geometry`]), however the rename ended: the link
    /// into `new_dir`, or a put-back into either, may have grown it.
    fn take_parents_geometry(
        &self,
        guards: &mut [LockedInode<'_>],
        old_dir: &Arc<Ext4Inode>,
        new_dir: &Arc<Ext4Inode>,
    ) {
        let inner = self.shared.state.lock();
        for dir in [old_dir, new_dir] {
            dir.retake_dir_geometry(find_guard_mut(guards, dir), &inner.ext4);
        }
    }

    /// Take a rename's existing target out of `new_dir` and hold it
    /// ([`HeldTarget`]), preparing its detach first when that entry is its
    /// last link and it is open. An error leaves the target where it was.
    fn hold_target<'a>(
        &self,
        guards: &mut [LockedInode<'_>],
        new_dir: &Arc<Ext4Inode>,
        new_dname: DirEntryName<'_>,
        target: &'a Arc<Ext4Inode>,
    ) -> Result<HeldTarget<'a>, VfsError> {
        let is_dir = target.inode_type == InodeType::Dir;
        let nlink = find_guard_mut(guards, target).nlink;
        let prepared = if is_last_link(is_dir, nlink) && target.open_count() > 0 {
            Self::prepare_detach(target, find_guard_mut(guards, target))?
        } else {
            None
        };
        let links = {
            let mut inner = self.shared.state.lock();
            Self::take_out_target_entry(&mut inner, new_dir.disk_inode_index(), new_dname, target, nlink)?
        };
        Ok(HeldTarget { arc: target, links, is_dir, prepared })
    }

    /// The move failed: put the held target back at `dname` with its counts
    /// unchanged and drop its prepared detach (releasing the quota). If that
    /// fails the target keeps its inode and data but no entry, which
    /// `e2fsck` reattaches in `lost+found`: logged.
    fn put_back_target(
        &self,
        guards: &mut [LockedInode<'_>],
        new_dir: &Arc<Ext4Inode>,
        dname: DirEntryName<'_>,
        target: HeldTarget<'_>,
    ) {
        {
            let inner = self.shared.state.lock();
            if let Err(e) =
                relink_keeping_counts(&inner.ext4, new_dir.disk_inode_index(), dname, target.arc.disk_inode_index())
            {
                error!(
                    target: "vfs",
                    "ext4 {:?} directory {}: putting rename target inode {} back after a failed move failed: {e:?}; \
                     its data is intact; run e2fsck",
                    inner.dev,
                    new_dir.disk_ino,
                    target.arc.disk_ino
                );
            }
        }
        let meta = find_guard_mut(guards, target.arc);
        Self::settle_child(target.arc, meta, target.prepared, ChildFate::Kept(u32::from(target.links)));
    }

    /// The move landed: the held target loses the link its old entry was.
    /// If it was its last, the inode is freed (through a temporary entry in
    /// `new_dir`, since `ext4plus` frees only through `Dir::unlink`) and an
    /// open target is detached; a directory target also takes its `..` link
    /// off the parent. A failed free leaves an unreferenced inode for
    /// `e2fsck` (logged here); the rename itself has happened. Runs after
    /// [`MoveOutcome::apply_counts`]: the parent's count to keep if it can't
    /// be read back comes from `new_dir`'s guard, which that set.
    fn retire_target(
        &self,
        guards: &mut [LockedInode<'_>],
        new_dir: &Arc<Ext4Inode>,
        target: HeldTarget<'_>,
        now: Timespec,
    ) {
        let last = is_last_link(target.is_dir, u32::from(target.links));
        let ino = target.arc.disk_inode_index();
        let new_dir_ino = new_dir.disk_inode_index();
        let new_dir_mem_nlink = find_guard_mut(guards, new_dir).nlink;
        let (remaining, parent_nlink) = {
            let mut inner = self.shared.state.lock();
            let remaining = if last {
                // The parent's count before the temporary link, which both
                // attempts put back.
                let base = Inode::read(&inner.ext4, new_dir_ino).map(|d| d.links_count()).map_err(map_ext4_err);
                let temp = base.and_then(|base| Ok((base, unused_temp_name(&inner.ext4, new_dir_ino, ino)?)));
                let res = temp.and_then(|(base, temp)| {
                    let name = DirEntryName::try_from(temp.as_str()).map_err(|_| VfsError::Inval)?;
                    let first = try_discard_orphan(&mut inner, new_dir_ino, name, ino, Some(base));
                    // While the temporary entry is still there the inode is
                    // still allocated and linked (the free comes after the
                    // entry goes), so one retry is safe.
                    if first.is_err() && matches!(dir_has_entry(&inner.ext4, new_dir_ino, name, ino.get()), Ok(true)) {
                        try_discard_orphan(&mut inner, new_dir_ino, name, ino, Some(base))
                    } else {
                        first
                    }
                });
                if let Err(e) = res {
                    error!(
                        target: "vfs",
                        "ext4 {:?} directory {new_dir_ino}: freeing inode {ino}, replaced by a rename, failed: {e:?}; \
                         run e2fsck",
                        inner.dev
                    );
                }
                inner.forget_freed(target.arc.disk_ino);
                None
            } else {
                let rem = target.links - 1;
                let _ = inner.write_links_or_pin(ino, rem);
                Some(u32::from(rem))
            };
            let parent_nlink = if target.is_dir {
                Some(inner.remove_dotdot_link(new_dir_ino, new_dir_mem_nlink.saturating_sub(1)).0)
            } else {
                None
            };
            (remaining, parent_nlink)
        };
        let meta = find_guard_mut(guards, target.arc);
        Self::settle_child(target.arc, meta, target.prepared, ChildFate::gone(remaining, now, Some(now)));
        if let Some(p) = parent_nlink {
            find_guard_mut(guards, new_dir).nlink = p;
        }
    }
}

/// A rename's replaced target between `Ext4Inode::take_out_target_entry` and
/// the end of the move: its entry is gone but its inode is still allocated
/// with `links` links on disk.
#[must_use = "a held target must be put back or retired"]
struct HeldTarget<'a> {
    arc: &'a Arc<Ext4Inode>,
    links: u16,
    is_dir: bool,
    prepared: Option<PreparedDetach<'a>>,
}

/// Put `child_ino` back at `dname` in `parent_ino` (if it isn't there)
/// without changing its link count or the parent's: `Dir::link` writes each
/// count it is handed plus one, so it is handed one less.
fn relink_keeping_counts(
    ext4: &Ext4,
    parent_ino: NonZeroU32,
    dname: DirEntryName<'_>,
    child_ino: NonZeroU32,
) -> Result<(), VfsError> {
    if dir_has_entry(ext4, parent_ino, dname, child_ino.get()).map_err(map_ext4_err)? {
        return Ok(());
    }
    let mut child = Inode::read(ext4, child_ino).map_err(map_ext4_err)?;
    child.set_links_count(child.links_count().saturating_sub(1));
    let mut dir = Dir::open_inode(ext4, Inode::read(ext4, parent_ino).map_err(map_ext4_err)?).map_err(map_ext4_err)?;
    ensure_absent(&dir, dname)?;
    if child.file_type().is_dir() {
        let parent_links = dir.inode().links_count();
        dir.inode_mut().set_links_count(parent_links.saturating_sub(1));
    }
    dir.link(dname, &mut child).map_err(map_ext4_err)
}

/// A `RENAME_EXCHANGE` on disk, past `rename`'s checks: the two entries, the
/// inodes they name and their parents, with the four link counts from before
/// (bounds applied). [`Exchange::run`] makes the swap.
#[derive(Clone, Copy)]
struct Exchange<'n> {
    old_dir_ino: NonZeroU32,
    new_dir_ino: NonZeroU32,
    old_child_ino: NonZeroU32,
    new_child_ino: NonZeroU32,
    old_dname: DirEntryName<'n>,
    new_dname: DirEntryName<'n>,
    same_parent: bool,
    old_is_dir: bool,
    new_is_dir: bool,
    old_orig_links: u16,
    new_orig_links: u16,
    old_p_orig_links: u16,
    new_p_orig_links: u16,
}

/// The exchange step that failed, which says what [`Exchange::roll_back`]
/// undoes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExchangeStep {
    /// Raising the new child's count (the old child's was raised).
    RaiseNewCount,
    /// Taking `old_child`'s entry out of `old_dir`.
    UnlinkOld,
    /// Taking `new_child`'s entry out of `new_dir`.
    UnlinkNew,
    /// Linking `old_child` at `new_dname` in `new_dir`.
    LinkOldAtNew,
    /// Linking `new_child` at `old_dname` in `old_dir`.
    LinkNewAtOld,
}

/// The least count each inode keeps in memory after an exchange's undo
/// (`None`: what the disk and the bounds say).
struct ExchangeMins {
    old_child: Option<u32>,
    new_child: Option<u32>,
    old_dir: Option<u32>,
    new_dir: Option<u32>,
}

/// What an exchange leaves for `rename` to apply under the Lock 4 guards
/// ([`ExchangeSync::apply`]): each inode's count in memory (`None`:
/// unchanged), and whether the swap landed (and the timestamps move), with
/// the result.
struct ExchangeSync {
    old_child_nlink: Option<u32>,
    new_child_nlink: Option<u32>,
    old_dir_nlink: Option<u32>,
    new_dir_nlink: Option<u32>,
    swap: Landed,
}

/// Whether a rename's change (the exchange's swap, the move of the source)
/// landed on disk, with the rename's result: one that didn't always carries
/// its error.
enum Landed {
    /// It landed; `Err`: a fix-up after it failed, the change kept.
    Yes(Result<(), VfsError>),
    /// It didn't: undone, or not known to have landed (nothing undone).
    No(VfsError),
}

impl Landed {
    fn into_result(self) -> Result<(), VfsError> {
        match self {
            Self::Yes(res) => res,
            Self::No(err) => Err(err),
        }
    }
}

/// One child's count after an exchange's undo: with its entries read back
/// (`here`: at its own name, `there`: at the other's), the count they call
/// for (its count from before, `orig`, less the entry it lost, plus each
/// found; at least `two_names`, the count with both, when both are there;
/// `orig`, at least 1, when that would be 0, so an allocated inode no entry
/// names never gets `links_count` 0 and e2fsck reattaches it rather than
/// clearing it, #323) is written
/// ([`Ext4FsInner::write_links_or_pin_retrying`]); unread, it is raised to
/// the count with both names, `orig + 1` and at least `two_names`
/// ([`Ext4FsInner::raise_links_or_floor`]): the undo's retries can leave it
/// at both names with `orig` on disk, and a count below that frees an inode
/// still named (#322's class); with one name, it is left one link high, for
/// e2fsck. Returns the least count to keep in memory.
fn child_count_after_undo(
    inner: &mut Ext4FsInner,
    ino: NonZeroU32,
    orig: u16,
    two_names: u16,
    here: &Result<bool, Ext4Error>,
    there: &Result<bool, Ext4Error>,
) -> u32 {
    let (Ok(here), Ok(there)) = (here, there) else {
        let both = orig.saturating_add(1).max(two_names);
        inner.raise_links_or_floor(ino, both);
        return u32::from(both);
    };
    let slots = u16::from(*here) + u16::from(*there);
    let target = orig.saturating_sub(1).saturating_add(slots);
    let resolved = if slots >= 2 {
        target.max(two_names)
    } else if target == 0 {
        orig.max(1)
    } else {
        target
    };
    let _ = inner.write_links_or_pin_retrying(ino, resolved);
    u32::from(resolved)
}

impl<'n> Exchange<'n> {
    /// Swap `old_dname` in `old_dir_arc` and `new_dname` in `new_dir_arc` on
    /// disk: raise both children's counts so that neither unlink frees one,
    /// take both entries out, link each child at the other's name, then put
    /// the exact counts back and fix the parents' counts and `..` for moved
    /// directories ([`Self::finish`]). A step that fails before the swap is
    /// undone ([`Self::roll_back`]); one after it is reported, the swap kept.
    /// `Err`: the swap never started (a write putting a parent's bounded
    /// count on disk may have landed first).
    fn run(
        inner: &mut Ext4FsInner,
        old_dir_arc: &Arc<Ext4Inode>,
        new_dir_arc: &Arc<Ext4Inode>,
        old_child_arc: &Arc<Ext4Inode>,
        new_child_arc: &Arc<Ext4Inode>,
        old_dname: DirEntryName<'n>,
        new_dname: DirEntryName<'n>,
    ) -> Result<ExchangeSync, VfsError> {
        let same_parent = old_dir_arc.disk_ino == new_dir_arc.disk_ino;
        let old_is_dir = old_child_arc.inode_type == InodeType::Dir;
        let new_is_dir = new_child_arc.inode_type == InodeType::Dir;
        let old_child_ino = old_child_arc.disk_inode_index();
        let new_child_ino = new_child_arc.disk_inode_index();
        let old_dir_ino = old_dir_arc.disk_inode_index();
        let new_dir_ino = new_dir_arc.disk_inode_index();

        let mut old_disk = Inode::read(&inner.ext4, old_child_ino).map_err(map_ext4_err)?;
        let mut new_disk = Inode::read(&inner.ext4, new_child_ino).map_err(map_ext4_err)?;
        let mut old_p_init = Inode::read(&inner.ext4, old_dir_ino).map_err(map_ext4_err)?;
        let mut new_p_init = Inode::read(&inner.ext4, new_dir_ino).map_err(map_ext4_err)?;

        let old_orig_links = inner.bounded_links(&old_disk);
        let new_orig_links = inner.bounded_links(&new_disk);
        let old_p_orig_links = inner.bounded_links(&old_p_init);
        let new_p_orig_links = inner.bounded_links(&new_p_init);

        if old_is_dir || new_is_dir {
            inner.store_bounded_links(&mut old_p_init, old_p_orig_links)?;
            if !same_parent {
                inner.store_bounded_links(&mut new_p_init, new_p_orig_links)?;
            }
        }

        let x = Exchange {
            old_dir_ino,
            new_dir_ino,
            old_child_ino,
            new_child_ino,
            old_dname,
            new_dname,
            same_parent,
            old_is_dir,
            new_is_dir,
            old_orig_links,
            new_orig_links,
            old_p_orig_links,
            new_p_orig_links,
        };
        // 1. Bump both link counts so unlinking never deletes either inode.
        old_disk.set_links_count(old_orig_links.saturating_add(1));
        old_disk.write(&inner.ext4).map_err(map_ext4_err)?;
        new_disk.set_links_count(new_orig_links.saturating_add(1));
        let (failed, e) = if let Err(e) = new_disk.write(&inner.ext4) {
            (ExchangeStep::RaiseNewCount, e)
        } else if let Err(e) = Inode::read(&inner.ext4, old_dir_ino)
            .and_then(|old_p| Dir::open_inode(&inner.ext4, old_p))
            .and_then(|mut d| d.unlink(old_dname, old_disk))
        {
            // 2a (unlinking `old_child` from `old_dir`) failed.
            (ExchangeStep::UnlinkOld, e)
        } else if let Err(e) = Inode::read(&inner.ext4, new_dir_ino)
            .and_then(|new_p| Dir::open_inode(&inner.ext4, new_p))
            .and_then(|mut d| d.unlink(new_dname, new_disk))
        {
            // 2b (unlinking `new_child` from `new_dir`) failed.
            (ExchangeStep::UnlinkNew, e)
        } else if let Err(e) = (|| -> Result<(), Ext4Error> {
            // 3a. Link `old_child` into `new_dir` at `new_dname`.
            let mut old_disk = Inode::read(&inner.ext4, old_child_ino)?;
            let new_p = Inode::read(&inner.ext4, new_dir_ino)?;
            Dir::open_inode(&inner.ext4, new_p)?.link(new_dname, &mut old_disk)
        })() {
            (ExchangeStep::LinkOldAtNew, e)
        } else if let Err(e) = (|| -> Result<(), Ext4Error> {
            // 3b. Link `new_child` into `old_dir` at `old_dname`.
            let mut new_disk = Inode::read(&inner.ext4, new_child_ino)?;
            let old_p = Inode::read(&inner.ext4, old_dir_ino)?;
            Dir::open_inode(&inner.ext4, old_p)?.link(old_dname, &mut new_disk)
        })() {
            (ExchangeStep::LinkNewAtOld, e)
        } else {
            return Ok(x.finish(inner));
        };
        let mins = x.roll_back(inner, failed);
        Ok(x.after_undo(inner, mins, map_ext4_err(e)))
    }

    /// Undo an exchange whose step `failed`: take out the links it may have
    /// made, put back the entries it may have taken out, retry once writes
    /// work again if an entry went missing or two names point at one inode,
    /// then write back the counts the entries found call for (pinned in
    /// memory when that fails, a floor when the entries can't be read).
    fn roll_back(&self, inner: &mut Ext4FsInner, failed: ExchangeStep) -> ExchangeMins {
        let Exchange {
            old_dir_ino,
            new_dir_ino,
            old_child_ino,
            new_child_ino,
            old_dname,
            new_dname,
            same_parent,
            old_is_dir,
            new_is_dir,
            old_orig_links,
            new_orig_links,
            old_p_orig_links,
            new_p_orig_links,
        } = *self;
        let undo_old_at_new = matches!(failed, ExchangeStep::LinkOldAtNew | ExchangeStep::LinkNewAtOld);
        let undo_new_at_old = failed == ExchangeStep::LinkNewAtOld;
        let restore_old_entry = failed != ExchangeStep::RaiseNewCount;
        let restore_new_entry =
            matches!(failed, ExchangeStep::UnlinkNew | ExchangeStep::LinkOldAtNew | ExchangeStep::LinkNewAtOld);
        let old_min_unlink = two_name_links(old_is_dir);
        let new_min_unlink = two_name_links(new_is_dir);
        if undo_new_at_old {
            rollback_link_entry(&inner.ext4, old_dir_ino, old_dname, new_child_ino, new_min_unlink);
        }
        if undo_old_at_new {
            rollback_link_entry(&inner.ext4, new_dir_ino, new_dname, old_child_ino, old_min_unlink);
        }
        if restore_old_entry {
            rollback_restore_entry(&inner.ext4, old_dir_ino, old_dname, old_child_ino);
        }
        if restore_new_entry {
            rollback_restore_entry(&inner.ext4, new_dir_ino, new_dname, new_child_ino);
        }

        // Which of the four entries exist: each child at its own name and at
        // the other's.
        let probe = |ext4: &Ext4| {
            (
                dir_has_entry(ext4, old_dir_ino, old_dname, old_child_ino.get()),
                dir_has_entry(ext4, new_dir_ino, new_dname, old_child_ino.get()),
                dir_has_entry(ext4, new_dir_ino, new_dname, new_child_ino.get()),
                dir_has_entry(ext4, old_dir_ino, old_dname, new_child_ino.get()),
            )
        };
        let (mut old_in_old_res, mut old_in_new_res, mut new_in_new_res, mut new_in_old_res) = probe(&inner.ext4);

        // If a rollback write above itself failed, an entry may have
        // vanished or both names may point at one inode. Once writes
        // succeed again, restore any missing entry to `(old, new)`.
        if let (Ok(oo), Ok(on), Ok(nn), Ok(no)) = (&old_in_old_res, &old_in_new_res, &new_in_new_res, &new_in_old_res)
            && ((!*oo && !*on) || (!*nn && !*no))
        {
            if !*oo {
                if *no {
                    if !*nn && !*on && matches!(dir_entry_absent(&inner.ext4, new_dir_ino, new_dname), Ok(true)) {
                        rollback_restore_entry(&inner.ext4, new_dir_ino, new_dname, new_child_ino);
                    }
                    if matches!(dir_has_entry(&inner.ext4, new_dir_ino, new_dname, new_child_ino.get()), Ok(true)) {
                        rollback_link_entry(&inner.ext4, old_dir_ino, old_dname, new_child_ino, new_min_unlink);
                    }
                }
                rollback_restore_entry(&inner.ext4, old_dir_ino, old_dname, old_child_ino);
            }

            let oo_now = matches!(dir_has_entry(&inner.ext4, old_dir_ino, old_dname, old_child_ino.get()), Ok(true));
            let on_now = matches!(dir_has_entry(&inner.ext4, new_dir_ino, new_dname, old_child_ino.get()), Ok(true));
            let nn_now = matches!(dir_has_entry(&inner.ext4, new_dir_ino, new_dname, new_child_ino.get()), Ok(true));
            if !nn_now {
                if on_now {
                    if !oo_now && matches!(dir_entry_absent(&inner.ext4, old_dir_ino, old_dname), Ok(true)) {
                        rollback_restore_entry(&inner.ext4, old_dir_ino, old_dname, old_child_ino);
                    }
                    if matches!(dir_has_entry(&inner.ext4, old_dir_ino, old_dname, old_child_ino.get()), Ok(true)) {
                        rollback_link_entry(&inner.ext4, new_dir_ino, new_dname, old_child_ino, old_min_unlink);
                    }
                }
                rollback_restore_entry(&inner.ext4, new_dir_ino, new_dname, new_child_ino);
            }

            (old_in_old_res, old_in_new_res, new_in_new_res, new_in_old_res) = probe(&inner.ext4);
        }
        if !matches!(
            (&old_in_old_res, &old_in_new_res, &new_in_new_res, &new_in_old_res),
            (Ok(true), Ok(false), Ok(true), Ok(false))
        ) {
            log_rename_undo_failure(inner.dev, "exchange", old_dir_ino, new_dir_ino);
        }

        let min_old_child = child_count_after_undo(
            inner,
            old_child_ino,
            old_orig_links,
            old_min_unlink,
            &old_in_old_res,
            &old_in_new_res,
        );
        let min_new_child = child_count_after_undo(
            inner,
            new_child_ino,
            new_orig_links,
            new_min_unlink,
            &new_in_new_res,
            &new_in_old_res,
        );
        let mut min_old_dir = None;
        let mut min_new_dir = None;

        if let (Ok(oo), Ok(on), Ok(nn), Ok(no)) = (old_in_old_res, old_in_new_res, new_in_new_res, new_in_old_res) {
            let old_slot_has_dir = (oo && old_is_dir) || (no && new_is_dir);
            let new_slot_has_dir = (nn && new_is_dir) || (on && old_is_dir);
            if same_parent {
                let expected_p = old_p_orig_links
                    .saturating_sub(u16::from(old_is_dir) + u16::from(new_is_dir))
                    .saturating_add(u16::from(old_slot_has_dir) + u16::from(new_slot_has_dir));
                let restored = inner.write_links_or_pin_retrying(old_dir_ino, expected_p).is_ok();
                if expected_p != old_p_orig_links || !restored {
                    min_old_dir = Some(u32::from(expected_p));
                    min_new_dir = min_old_dir;
                }
            } else {
                let expected_old_p =
                    old_p_orig_links.saturating_sub(u16::from(old_is_dir)).saturating_add(u16::from(old_slot_has_dir));
                let expected_new_p =
                    new_p_orig_links.saturating_sub(u16::from(new_is_dir)).saturating_add(u16::from(new_slot_has_dir));
                let restored_old = inner.write_links_or_pin_retrying(old_dir_ino, expected_old_p).is_ok();
                let restored_new = inner.write_links_or_pin_retrying(new_dir_ino, expected_new_p).is_ok();
                if expected_old_p != old_p_orig_links || !restored_old {
                    min_old_dir = Some(u32::from(expected_old_p));
                }
                if expected_new_p != new_p_orig_links || !restored_new {
                    min_new_dir = Some(u32::from(expected_new_p));
                }
            }
        } else {
            // Unread: each parent's slot may hold either child. Between
            // parents, the one whose own child is a file may now hold the
            // directory, and its `..` link with it: one up.
            let (old_p_min, new_p_min) = if same_parent {
                (old_p_orig_links, new_p_orig_links)
            } else {
                (
                    old_p_orig_links.saturating_add(u16::from(new_is_dir && !old_is_dir)),
                    new_p_orig_links.saturating_add(u16::from(old_is_dir && !new_is_dir)),
                )
            };
            if !inner.raise_links_or_floor(old_dir_ino, old_p_min) {
                min_old_dir = Some(u32::from(old_p_min));
            }
            if !same_parent && !inner.raise_links_or_floor(new_dir_ino, new_p_min) {
                min_new_dir = Some(u32::from(new_p_min));
            }
        }

        ExchangeMins {
            old_child: Some(min_old_child),
            new_child: Some(min_new_child),
            old_dir: min_old_dir,
            new_dir: min_new_dir,
        }
    }

    /// The counts in memory after an undo: each inode's on disk with its
    /// bounds applied, raised to `mins` when it has no ceiling; `err`, the
    /// step's that failed, is the result.
    fn after_undo(&self, inner: &Ext4FsInner, mins: ExchangeMins, err: VfsError) -> ExchangeSync {
        let clamp = |ino: NonZeroU32, fallback: Option<u32>| -> Option<u32> {
            match read_disk_nlink(&inner.ext4, ino) {
                Some(d) => {
                    let bounded = inner.apply_nlink_bounds(ino.get(), d);
                    match fallback {
                        Some(m) if inner.nlink.ceiling(ino.get()).is_none() => Some(bounded.max(m)),
                        _ => Some(bounded),
                    }
                }
                None => fallback.map(|m| inner.apply_nlink_bounds(ino.get(), m)),
            }
        };
        ExchangeSync {
            old_child_nlink: clamp(self.old_child_ino, mins.old_child),
            new_child_nlink: clamp(self.new_child_ino, mins.new_child),
            old_dir_nlink: clamp(self.old_dir_ino, mins.old_dir),
            new_dir_nlink: clamp(self.new_dir_ino, mins.new_dir),
            swap: Landed::No(err),
        }
    }

    /// Steps 4 and 5, once both entries are swapped on disk.
    fn finish(&self, inner: &mut Ext4FsInner) -> ExchangeSync {
        let Exchange {
            old_dir_ino,
            new_dir_ino,
            old_child_ino,
            new_child_ino,
            same_parent,
            old_is_dir,
            new_is_dir,
            old_orig_links,
            new_orig_links,
            old_p_orig_links,
            new_p_orig_links,
            ..
        } = *self;
        // Both entries are now swapped on disk. Run steps 4 and 5
        // best-effort without `?` short-circuiting so independent fixups
        // complete even when an earlier post-commit write fails.
        let mut first_err: Option<VfsError> = None;
        let mut record_err = |res: Result<(), VfsError>| {
            if let Err(e) = res
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        };

        // 4. Restore exact link counts on both swapped children. (Every
        // count written in steps 4 and 5 differs from the disk's, which
        // `ext4plus` just raised, so each write happens.)
        record_err(inner.write_links_or_pin(old_child_ino, old_orig_links));
        record_err(inner.write_links_or_pin(new_child_ino, new_orig_links));

        // 5. Adjust parent link counts and `..` when moving directories:
        // each parent loses the `..` of a directory that left it and gains
        // that of one that came in (one parent: no change).
        let (expected_old_dir_nlink, expected_new_dir_nlink) = if same_parent {
            (old_p_orig_links, old_p_orig_links)
        } else {
            (
                old_p_orig_links.saturating_sub(u16::from(old_is_dir)).saturating_add(u16::from(new_is_dir)),
                new_p_orig_links.saturating_sub(u16::from(new_is_dir)).saturating_add(u16::from(old_is_dir)),
            )
        };
        if same_parent {
            if old_is_dir || new_is_dir {
                record_err(inner.write_links_or_pin(old_dir_ino, expected_old_dir_nlink));
            }
        } else {
            if old_is_dir {
                record_err(inner.write_links_or_pin(old_dir_ino, expected_old_dir_nlink));
                record_err(inner.rewrite_dotdot_or_log(old_child_ino, old_dir_ino, new_dir_ino));
            }
            if new_is_dir {
                record_err(inner.write_links_or_pin(new_dir_ino, expected_new_dir_nlink));
                record_err(inner.rewrite_dotdot_or_log(new_child_ino, new_dir_ino, old_dir_ino));
            }
        }
        let post_res = match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        };
        // Each count for memory: the disk's with its bounds applied, or,
        // unread, the one just meant to be written.
        let in_memory = |ino: NonZeroU32, written: u16| {
            read_disk_nlink(&inner.ext4, ino)
                .map(|d| inner.apply_nlink_bounds(ino.get(), d))
                .or(Some(u32::from(written)))
        };
        ExchangeSync {
            old_child_nlink: in_memory(old_child_ino, old_orig_links),
            new_child_nlink: in_memory(new_child_ino, new_orig_links),
            old_dir_nlink: in_memory(old_dir_ino, expected_old_dir_nlink),
            new_dir_nlink: in_memory(new_dir_ino, expected_new_dir_nlink),
            swap: Landed::Yes(post_res),
        }
    }
}

/// What a rename's move of its source left on disk, for `rename` to apply
/// under the Lock 4 guards: whether the source moved, with the result, and
/// each inode's count in memory (`None`: unchanged).
struct MoveOutcome {
    moved: Landed,
    sync_old_child: Option<u32>,
    sync_old_dir: Option<u32>,
    sync_new_dir: Option<u32>,
}

/// A rename's move of `old_child` from `old_dname` in `old_dir` to
/// `new_dname` in `new_dir` on disk, past `rename`'s checks and with any
/// target already out of the way ([`Ext4Inode::hold_target`]), with the
/// counts from before (bounds applied). [`MoveEntry::run`] makes it.
#[derive(Clone, Copy)]
struct MoveEntry<'n> {
    old_dir_ino: NonZeroU32,
    new_dir_ino: NonZeroU32,
    old_child_ino: NonZeroU32,
    old_dname: DirEntryName<'n>,
    new_dname: DirEntryName<'n>,
    same_parent: bool,
    old_is_dir: bool,
    /// The old parent's count in memory before the move.
    old_dir_nlink_before: u32,
    orig_old_links: u16,
    orig_np_links: u16,
}

/// `disk`, a count read from disk, with `ino`'s bounds applied; with none
/// read, what the bounds alone say ([`NlinkBounds::assumed`]).
fn clamp_to_bounds(inner: &Ext4FsInner, ino: NonZeroU32, disk: Option<u32>) -> Option<u32> {
    match disk {
        Some(d) => Some(inner.apply_nlink_bounds(ino.get(), d)),
        None => inner.nlink.assumed(ino.get()),
    }
}

/// `ino`'s count read from disk now, through [`clamp_to_bounds`].
fn read_bounded(inner: &Ext4FsInner, ino: NonZeroU32) -> Option<u32> {
    clamp_to_bounds(inner, ino, read_disk_nlink(&inner.ext4, ino))
}

impl<'n> MoveEntry<'n> {
    /// Link `old_child` at `new_dname` in `new_dir` FIRST, then unlink
    /// `old_dname` from `old_dir`, then, for a directory, fix the old
    /// parent's count (and between parents the child's `..`). A failure with
    /// the old entry still there is undone ([`Self::roll_back`]); one after
    /// the unlink landed is reported, the move kept (and a directory's
    /// parents fixed); if the old entry can't be judged, nothing is undone:
    /// with its directory unreadable the counts with the source at both
    /// names are kept, with the name on another inode a floor of the
    /// source's count from before. `Err`: the move
    /// never started (a write putting the child's or the new parent's
    /// bounded count on disk may have landed first).
    fn run(
        inner: &mut Ext4FsInner,
        old_dir_arc: &Arc<Ext4Inode>,
        new_dir_arc: &Arc<Ext4Inode>,
        old_child_arc: &Arc<Ext4Inode>,
        old_dname: DirEntryName<'n>,
        new_dname: DirEntryName<'n>,
        old_dir_nlink_before: u32,
    ) -> Result<MoveOutcome, VfsError> {
        let same_parent = old_dir_arc.disk_ino == new_dir_arc.disk_ino;
        let old_is_dir = old_child_arc.inode_type == InodeType::Dir;
        let old_child_ino = old_child_arc.disk_inode_index();
        let new_dir_ino = new_dir_arc.disk_inode_index();
        let old_dir_ino = old_dir_arc.disk_inode_index();

        let mut old_disk = Inode::read(&inner.ext4, old_child_ino).map_err(map_ext4_err)?;
        let orig_old_links = inner.bounded_links(&old_disk);
        inner.store_bounded_links(&mut old_disk, orig_old_links)?;
        let mut np_disk = Inode::read(&inner.ext4, new_dir_ino).map_err(map_ext4_err)?;
        let orig_np_links = inner.bounded_links(&np_disk);
        if old_is_dir {
            inner.store_bounded_links(&mut np_disk, orig_np_links)?;
        }
        let mv = MoveEntry {
            old_dir_ino,
            new_dir_ino,
            old_child_ino,
            old_dname,
            new_dname,
            same_parent,
            old_is_dir,
            old_dir_nlink_before,
            orig_old_links,
            orig_np_links,
        };
        Ok(mv.link_then_unlink(inner, old_disk, np_disk))
    }

    fn link_then_unlink(&self, inner: &mut Ext4FsInner, mut old_disk: Inode, np_disk: Inode) -> MoveOutcome {
        let MoveEntry { old_dir_ino, new_dir_ino, old_child_ino, old_dname, new_dname, orig_old_links, .. } = *self;
        let link_res = Dir::open_inode(&inner.ext4, np_disk).and_then(|mut d| d.link(new_dname, &mut old_disk));
        if let Err(e) = link_res {
            return self.roll_back(inner, map_ext4_err(e));
        }
        let unlink_res = Inode::read(&inner.ext4, old_dir_ino)
            .and_then(|op_disk| Dir::open_inode(&inner.ext4, op_disk))
            .and_then(|mut d| d.unlink(old_dname, old_disk));
        let Err(e) = unlink_res else {
            return self.finish(inner);
        };
        let err = map_ext4_err(e);
        match entry_at(&inner.ext4, old_dir_ino, old_dname) {
            Ok(entry) if entry.index.get() == old_child_ino.get() => self.roll_back(inner, err),
            Err(Ext4Error::NotFound) => {
                // `old_dname` is already gone on disk: the move committed.
                // Do NOT undo `link(new_dname)`. The source's count comes
                // from disk; a directory's parents get the fix-ups the move's
                // end makes (#323). The unlink's error stays the result, so a
                // failed fix-up is logged instead.
                let child_disk_n = read_disk_nlink(&inner.ext4, old_child_ino);
                match child_disk_n {
                    Some(n) => inner.reconcile_disk_nlink(old_child_ino.get(), n, u32::from(orig_old_links)),
                    None => inner.record_nlink_floor(old_child_ino.get(), u32::from(orig_old_links)),
                }
                let (sync_old_dir, sync_new_dir) = if self.old_is_dir {
                    let (old_dir, new_dir, res) = self.fix_parents(inner);
                    if let Err(e) = res {
                        error!(
                            target: "vfs",
                            "ext4 {:?}: directory inode {old_child_ino} moved from directory {old_dir_ino} to \
                             {new_dir_ino} despite an unlink error, but fixing its parents failed: {e:?}; run e2fsck",
                            inner.dev
                        );
                    }
                    (old_dir, new_dir)
                } else {
                    (read_bounded(inner, old_dir_ino), read_bounded(inner, new_dir_ino))
                };
                MoveOutcome {
                    moved: Landed::Yes(Err(err)),
                    sync_old_child: clamp_to_bounds(inner, old_child_ino, child_disk_n),
                    sync_old_dir,
                    sync_new_dir,
                }
            }
            probe => {
                // The old entry can't be judged: its directory doesn't read
                // back, or the name is on another inode (which the locks
                // rule out; only a corrupt directory reads so). Nothing is
                // undone: the new entry stays, and the move is reported not
                // made (`Landed::No`).
                log_rename_undo_failure(inner.dev, "rename", old_dir_ino, new_dir_ino);
                let (sync_old_child, sync_new_dir) = if probe.is_err() {
                    // The old entry may still be there (`Dir::unlink` writes
                    // the lowered count before it takes the entry out).
                    self.raise_to_both_names(inner);
                    self.at_both_names(read_bounded(inner, old_child_ino), read_bounded(inner, new_dir_ino))
                } else {
                    inner.record_nlink_floor(old_child_ino.get(), u32::from(orig_old_links));
                    (read_bounded(inner, old_child_ino), read_bounded(inner, new_dir_ino))
                };
                MoveOutcome {
                    moved: Landed::No(err),
                    sync_old_child,
                    sync_old_dir: read_bounded(inner, old_dir_ino),
                    sync_new_dir,
                }
            }
        }
    }

    /// The source's count with an entry at both names.
    fn source_at_both_names(&self) -> u16 {
        self.orig_old_links.saturating_add(1).max(two_name_links(self.old_is_dir))
    }

    /// The new parent's count once `Dir::link` linked a directory source
    /// into it, the old entry kept.
    fn new_parent_at_both_names(&self) -> u16 {
        self.orig_np_links.saturating_add(1)
    }

    /// The source may be at both names but which entries exist can't be
    /// read back: raise the counts with both on disk, or keep them as floors
    /// ([`Ext4FsInner::raise_links_or_floor`]), so unlinking either name never
    /// frees the inode the other still names (#322). If an entry did go, a
    /// file is left one link high, for e2fsck. A directory whose new entry
    /// went is one high with its new parent; one whose old entry went has
    /// moved, though reported not made: its count is one high, its old
    /// parent keeps the `..` link it lost, and its `..` still names that
    /// parent (e2fsck fixes all three).
    fn raise_to_both_names(&self, inner: &mut Ext4FsInner) {
        inner.raise_links_or_floor(self.old_child_ino, self.source_at_both_names());
        if self.old_is_dir {
            inner.raise_links_or_floor(self.new_dir_ino, self.new_parent_at_both_names());
        }
    }

    /// Counts for memory (the source's, the new parent's) raised to those
    /// with the source at both names; the new parent's only for a directory.
    fn at_both_names(&self, old_child: Option<u32>, new_dir: Option<u32>) -> (Option<u32>, Option<u32>) {
        let at_least = |n: Option<u32>, min: u16| Some(n.unwrap_or(u32::from(min)).max(u32::from(min)));
        let new_dir = if self.old_is_dir { at_least(new_dir, self.new_parent_at_both_names()) } else { new_dir };
        (at_least(old_child, self.source_at_both_names()), new_dir)
    }

    /// The unlink landed, so the move is done on disk; for a directory, fix
    /// the parents ([`Self::fix_parents`]). A failure there is reported, the
    /// move kept.
    fn finish(&self, inner: &mut Ext4FsInner) -> MoveOutcome {
        inner.clear_nlink_bounds(self.old_child_ino.get());
        let (sync_old_dir, sync_new_dir, res) = self.fix_parents(inner);
        MoveOutcome {
            moved: Landed::Yes(res),
            sync_old_child: Some(u32::from(self.orig_old_links)),
            sync_old_dir,
            sync_new_dir,
        }
    }

    /// Once the link landed and the old entry is gone, a directory source's
    /// fix-ups: the old parent's count (between parents one less, as after an
    /// `rmdir`; within one, the count from before, which the link raised)
    /// and, between parents, the child's `..`. Returns the old and the new
    /// parent's counts for memory (both `Some` for a directory; `None`,
    /// unchanged, for a file) and the first error.
    fn fix_parents(&self, inner: &mut Ext4FsInner) -> (Option<u32>, Option<u32>, Result<(), VfsError>) {
        let MoveEntry {
            old_dir_ino,
            new_dir_ino,
            old_child_ino,
            same_parent,
            old_is_dir,
            old_dir_nlink_before,
            orig_np_links,
            ..
        } = *self;
        if !old_is_dir {
            (None, None, Ok(()))
        } else if same_parent {
            // `Dir::link` wrote the parent's count plus one and the unlink
            // left it, so this write always happens.
            let res = inner.write_links_or_pin(old_dir_ino, orig_np_links);
            let op_expected = Some(u32::from(orig_np_links));
            (op_expected, op_expected, res)
        } else {
            inner.clear_nlink_bounds(new_dir_ino.get());
            let (op_nlink, op_err) = inner.remove_dotdot_link(old_dir_ino, old_dir_nlink_before.saturating_sub(1));
            // A failed `..` rewrite is logged there, so it isn't lost when
            // the count's error is the one returned.
            let dotdot = inner.rewrite_dotdot_or_log(old_child_ino, old_dir_ino, new_dir_ino);
            let res = op_err.map_or(dotdot, Err);
            (Some(op_nlink), Some(u32::from(orig_np_links).saturating_add(1)), res)
        }
    }

    /// Undo the link at `new_dname` and put the counts back: as they were if
    /// the new entry is gone, one up for the source (and the new parent, for
    /// a directory) if it stayed or can't be read (raised on disk, or a
    /// floor kept, #322); the counts for memory come back with `err`, the
    /// move undone.
    fn roll_back(&self, inner: &mut Ext4FsInner, err: VfsError) -> MoveOutcome {
        let MoveEntry {
            old_dir_ino,
            new_dir_ino,
            old_child_ino,
            old_dname,
            new_dname,
            old_is_dir,
            orig_old_links,
            orig_np_links,
            ..
        } = *self;
        rollback_link_entry(&inner.ext4, new_dir_ino, new_dname, old_child_ino, orig_old_links.saturating_add(1));
        let new_still_has = dir_has_entry(&inner.ext4, new_dir_ino, new_dname, old_child_ino.get());
        if !matches!(new_still_has, Ok(false)) {
            log_rename_undo_failure(inner.dev, "rename", old_dir_ino, new_dir_ino);
        }
        let src_both = self.source_at_both_names();
        let np_both = self.new_parent_at_both_names();
        match new_still_has {
            Ok(true) => {
                let _ = inner.write_links_or_pin(old_child_ino, src_both);
                if old_is_dir {
                    let _ = inner.write_links_or_pin(new_dir_ino, np_both);
                }
            }
            Ok(false) => {
                let _ = inner.write_links_or_pin(old_child_ino, orig_old_links);
                if old_is_dir {
                    let _ = inner.write_links_or_pin(new_dir_ino, orig_np_links);
                }
            }
            // The new entry may still be there, beside the old one.
            Err(_) => self.raise_to_both_names(inner),
        }
        let both_present = matches!(dir_has_entry(&inner.ext4, old_dir_ino, old_dname, old_child_ino.get()), Ok(true))
            && matches!(new_still_has, Ok(true));
        let (mut sync_old_child, mut sync_new_dir) =
            (read_bounded(inner, old_child_ino), read_bounded(inner, new_dir_ino));
        let sync_old_dir = read_bounded(inner, old_dir_ino);
        if both_present || new_still_has.is_err() {
            (sync_old_child, sync_new_dir) = self.at_both_names(sync_old_child, sync_new_dir);
        }
        MoveOutcome { moved: Landed::No(err), sync_old_child, sync_old_dir, sync_new_dir }
    }
}

impl MoveOutcome {
    /// Apply the counts to the source's and the parents' in-memory state
    /// (their Lock 4 guards).
    fn apply_counts(
        &self,
        guards: &mut [LockedInode<'_>],
        old_child: &Arc<Ext4Inode>,
        old_dir: &Arc<Ext4Inode>,
        new_dir: &Arc<Ext4Inode>,
    ) {
        set_counts(
            guards,
            [(old_child, self.sync_old_child), (old_dir, self.sync_old_dir), (new_dir, self.sync_new_dir)],
        );
    }

    /// Once a held target is settled ([`Ext4Inode::retire_target`] or
    /// [`Ext4Inode::put_back_target`], after [`Self::apply_counts`]): if the
    /// source moved, its and the parents' timestamps (a directory's parents'
    /// counts come from [`MoveEntry::fix_parents`]). The result.
    fn stamp(
        self,
        guards: &mut [LockedInode<'_>],
        old_child: &Arc<Ext4Inode>,
        old_dir: &Arc<Ext4Inode>,
        new_dir: &Arc<Ext4Inode>,
        now: Timespec,
    ) -> Result<(), VfsError> {
        if let Landed::Yes(_) = self.moved {
            stamp_rename(guards, &[old_dir, new_dir], &[old_child], now);
        }
        self.moved.into_result()
    }
}

impl ExchangeSync {
    /// Apply the counts to the four inodes' in-memory state (their Lock 4
    /// guards), and the swap's timestamps if it happened; the result.
    fn apply(
        self,
        guards: &mut [LockedInode<'_>],
        old_child: &Arc<Ext4Inode>,
        new_child: &Arc<Ext4Inode>,
        old_dir: &Arc<Ext4Inode>,
        new_dir: &Arc<Ext4Inode>,
        now: Timespec,
    ) -> Result<(), VfsError> {
        set_counts(
            guards,
            [
                (old_child, self.old_child_nlink),
                (new_child, self.new_child_nlink),
                (old_dir, self.old_dir_nlink),
                (new_dir, self.new_dir_nlink),
            ],
        );
        if let Landed::Yes(_) = self.swap {
            stamp_rename(guards, &[old_dir, new_dir], &[old_child, new_child], now);
        }
        self.swap.into_result()
    }
}

/// Set each inode's count in memory (its Lock 4 guard) to the one given
/// (`None`: unchanged).
fn set_counts<const N: usize>(guards: &mut [LockedInode<'_>], counts: [(&Arc<Ext4Inode>, Option<u32>); N]) {
    for (inode, nlink) in counts {
        if let Some(n) = nlink {
            find_guard_mut(guards, inode).nlink = n;
        }
    }
}

/// A rename's timestamps, in memory: each of `dirs` modified at `now`, each
/// of `children` changed at `now`.
fn stamp_rename(guards: &mut [LockedInode<'_>], dirs: &[&Arc<Ext4Inode>], children: &[&Arc<Ext4Inode>], now: Timespec) {
    for dir in dirs {
        let g = find_guard_mut(guards, dir);
        g.times.modified(now);
        g.meta_dirty = true;
    }
    for child in children {
        let g = find_guard_mut(guards, child);
        g.times.set_ctime(now);
        g.meta_dirty = true;
    }
}

/// What became of a namespace operation's child: the name `unlink` or
/// `rmdir` took out, or a rename's replaced target. [`Ext4Inode::settle_child`]
/// applies it.
enum ChildFate {
    /// Its entry is meant to be still there, with this many links: the
    /// operation failed before taking it out, or put it back (a failed
    /// put-back is logged where it happens).
    Kept(u32),
    /// Its entry is gone and it keeps `links` links. Every caller passes at
    /// least 1 (a last link is [`Self::Freed`]); `settle_child`'s
    /// `links > 0` test is only a guard.
    Remaining { links: u32, now: Timespec },
    /// That entry was its last link: its inode is freed on disk, or left
    /// for `e2fsck` when the free failed (logged where it happens). `ctime`
    /// is the change time to stamp on it (`rmdir` stamps none).
    Freed { ctime: Option<Timespec> },
}

/// The inode `dname` names in `parent_ino`, read through the parent's inode
/// and its directory blocks.
fn entry_at(ext4: &Ext4, parent_ino: NonZeroU32, dname: DirEntryName<'_>) -> Result<Inode, Ext4Error> {
    Dir::open_inode(ext4, Inode::read(ext4, parent_ino)?)?.get_entry(dname)
}

/// A link count for ext4's 16-bit `links_count`: one past it (beyond
/// ext4's link limit, which `Dir::link` refuses to pass) is capped.
fn links_u16(n: u32) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// `ino` read back after an entry of its, with `effective` links before,
/// went: `None` if that was its last link or the inode has none left on
/// disk (so it may be freed).
fn surviving_inode(ext4: &Ext4, ino: NonZeroU32, is_dir: bool, effective: u32) -> Option<Inode> {
    if is_last_link(is_dir, effective) {
        return None;
    }
    Inode::read(ext4, ino).ok().filter(|cur| cur.links_count() > 0)
}

/// What a child's inode, read back after an unlink of it failed and its
/// directory couldn't be read back, says about its entry
/// ([`child_after_failed_unlink`]).
#[derive(Debug)]
enum ChildReadBack {
    /// The unlink took its last link and `delete_file` zeroed it (or it
    /// doesn't parse, as a zeroed one may not): the entry is gone and the
    /// inode may be free.
    Zeroed,
    /// Not zeroed, but `delete_file` already freed this block of its, the
    /// first it frees: the entry is gone and the block (maybe more) may be
    /// handed out again (#330).
    BlocksFreed(u64),
    /// Not zeroed, and nothing of it was freed: the unlink didn't take its
    /// last link (`delete_file` didn't run), it has no blocks (none mapped,
    /// or an inline symlink or device whose `i_block` holds none), or its
    /// first block is still allocated. The entry may have survived.
    Allocated,
    /// It can't be told ([`Undecided`]): callers keep it live as if
    /// `Allocated`, and say so, since its blocks may in fact be free.
    Unreadable(Undecided),
}

/// A map block [`child_after_failed_unlink`] couldn't read: outside the
/// volume (the map is corrupt), or its read failed.
#[derive(Debug)]
enum MapBlock {
    Outside(u64),
    Read(u64, VfsError),
}

/// Why [`child_after_failed_unlink`] couldn't tell.
#[derive(Debug)]
enum Undecided {
    /// The inode doesn't read back, or (not its last link) reads back
    /// corrupt, which says nothing about its entry.
    Inode(Ext4Error),
    /// It reads back, but its `i_block` doesn't.
    IBlock(VfsError),
    /// Its map doesn't lead to its first block: a map block outside the
    /// volume or not reading back, a node that doesn't parse, or too many on
    /// the way.
    Map(BlockMapError<MapBlock>),
    /// Its first block has no bit in a block bitmap: outside the groups.
    NoBit(u64),
    /// Its first block's group descriptor or bitmap byte doesn't read back,
    /// or the descriptor names a bitmap block outside the volume.
    Bitmap { block: u64, fault: BitmapFault },
}

/// Why [`Ext4DiskLayout::bit_is_clear`] couldn't read a bit: the group
/// descriptor names a bitmap block outside the volume (it is corrupt), or a
/// read failed.
#[derive(Debug)]
enum BitmapFault {
    Outside(u64),
    Read(VfsError),
}

impl core::fmt::Display for Undecided {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Inode(Ext4Error::Corrupt(c)) => write!(f, "the inode reads back corrupt: {c:?}"),
            Self::Inode(e) => write!(f, "the inode doesn't read back: {e:?}"),
            Self::IBlock(e) => write!(f, "its i_block doesn't read back: {e:?}"),
            Self::Map(BlockMapError::Read(MapBlock::Outside(b))) => {
                write!(f, "its map names block {b}, outside the volume")
            }
            Self::Map(BlockMapError::Read(MapBlock::Read(b, e))) => {
                write!(f, "its map block {b} doesn't read back: {e:?}")
            }
            Self::Map(BlockMapError::NoMemory) => write!(f, "not enough memory to read its map"),
            Self::Map(BlockMapError::Corrupt) => write!(f, "its map doesn't parse"),
            Self::Map(BlockMapError::TooManyReads) => {
                write!(f, "its map has more than {} blocks before its first data block", lumen_vfs::ext4::MAP_READS_MAX)
            }
            Self::NoBit(b) => write!(f, "its first block {b} is outside the volume's groups"),
            Self::Bitmap { block, fault: BitmapFault::Outside(b) } => {
                write!(f, "block {block}'s group descriptor names bitmap block {b}, outside the volume")
            }
            Self::Bitmap { block, fault: BitmapFault::Read(e) } => {
                write!(f, "block {block}'s bitmap bit doesn't read back: {e:?}")
            }
        }
    }
}

/// After an unlink of `ino` failed and its directory can't be read back,
/// whether its entry is gone, from the inode itself ([`ChildReadBack`];
/// `last_link`: the unlink took its last link, so `delete_file` may have
/// run).
/// `Dir::unlink` writes the child's lowered count, removes the entry, and
/// only then (`delete_file`, last link only) frees the inode's blocks,
/// writes it, zeroes it and frees it in the bitmap. So for a last link a
/// zeroed mode means the entry is gone, and so does the first block
/// `delete_file` frees being free in the block bitmap
/// ([`first_block_freed`]): then the inode is left with its mode and with
/// block numbers some new file may be given, and keeping it live would let
/// writes through it (a create in a directory, a write to an open file)
/// reach that file. An inode whose `i_block` holds no block numbers (an
/// inline symlink, a device) frees no blocks. One that isn't its last link
/// was never freed: if it reads back corrupt, that is [`Undecided::Inode`].
///
/// Its reads: the inode, then (a last link, not zeroed, with blocks) the
/// inode's group descriptor and its `i_block` raw, any map blocks on the way
/// to its first data block, that block's group descriptor and the one
/// bitmap byte.
fn child_after_failed_unlink(inner: &Ext4FsInner, ino: NonZeroU32, last_link: bool) -> ChildReadBack {
    let cur = match Inode::read(&inner.ext4, ino) {
        Ok(cur) => cur,
        Err(Ext4Error::Corrupt(_)) if last_link => return ChildReadBack::Zeroed,
        Err(e) => return ChildReadBack::Unreadable(Undecided::Inode(e)),
    };
    if !last_link {
        return ChildReadBack::Allocated;
    }
    if cur.mode().bits() == 0 {
        return ChildReadBack::Zeroed;
    }
    match i_block_holds_no_block_numbers(inner, &cur) {
        Ok(true) => return ChildReadBack::Allocated,
        Ok(false) => {}
        Err(e) => return ChildReadBack::Unreadable(Undecided::IBlock(e)),
    }
    let mut i_block = [0u8; 60];
    if let Err(e) = inner.layout.read_i_block(&inner.bcache, ino.get(), &mut i_block) {
        return ChildReadBack::Unreadable(Undecided::IBlock(e));
    }
    let extents = cur.flags().contains(InodeFlags::EXTENTS);
    let block_size = inner.layout.block_size() as usize;
    let first = first_block_freed(&i_block, extents, block_size, |block, buf| {
        let at = inner.layout.block_byte(block).map_err(|_| MapBlock::Outside(block))?;
        inner.bcache.read_at(at, buf).map_err(|e| MapBlock::Read(block, map_block_error(&e)))
    });
    let block = match first {
        Ok(None) => return ChildReadBack::Allocated,
        Ok(Some(block)) => block,
        Err(e) => return ChildReadBack::Unreadable(Undecided::Map(e)),
    };
    let Some(bit) = inner.layout.geometry.bitmap_bit(block) else {
        return ChildReadBack::Unreadable(Undecided::NoBit(block));
    };
    match inner.layout.bit_is_clear(&inner.bcache, bit) {
        Ok(true) => ChildReadBack::BlocksFreed(block),
        Ok(false) => ChildReadBack::Allocated,
        Err(fault) => ChildReadBack::Unreadable(Undecided::Bitmap { block, fault }),
    }
}

/// Whether an entry is its inode's last link, given its count (a
/// directory's own `.` is one of them).
fn is_last_link(is_dir: bool, links: u32) -> bool {
    if is_dir { links <= 2 } else { links <= 1 }
}

/// The least count of an inode with two names (a directory's own `.` is
/// one more).
fn two_name_links(is_dir: bool) -> u16 {
    if is_dir { 3 } else { 2 }
}

impl ChildFate {
    /// The entry went at `now`, leaving `remaining` links (`None`: it was
    /// the last, and the inode gets `freed_ctime`).
    fn gone(remaining: Option<u32>, now: Timespec, freed_ctime: Option<Timespec>) -> Self {
        match remaining {
            Some(links) => Self::Remaining { links, now },
            None => Self::Freed { ctime: freed_ctime },
        }
    }
}

enum UnlinkDiskOutcome {
    Completed { remaining_nlink: Option<u32>, post_err: Option<VfsError> },
    Aborted { err: VfsError, actual_nlink: u32 },
}

enum RmdirDiskOutcome {
    Removed { remaining_nlink: Option<u32>, parent_nlink: u32, post_err: Option<VfsError> },
    StillPresent { err: VfsError, actual_nlink: u32 },
}

struct SavedInlineSymlink {
    off: u64,
    span: [u8; 0x6c],
}

impl SavedInlineSymlink {
    /// Put the saved size and inline target back (one retry). If both writes
    /// fail the symlink's target stays zeroed on disk: logged, since the
    /// caller only reports the original unlink error.
    fn restore(&self, inner: &Ext4FsInner, disk_ino: u32) {
        if inner.bcache.write_at(self.off + 0x04, &self.span).is_ok()
            || inner.bcache.write_at(self.off + 0x04, &self.span).is_ok()
        {
            return;
        }
        error!(target: "vfs", "ext4 inode {disk_ino}: restoring the inline symlink target failed; run e2fsck");
    }
}

enum PreparedDetachPayload {
    File { expected_existing_pages: usize, faulted: Vec<(u64, Arc<CachePage>)>, quota_guard: DetachedQuotaGuard },
    Symlink { target_bytes: Vec<u8> },
    Other,
}

struct PreparedDetach<'a> {
    target: &'a Arc<Ext4Inode>,
    payload: PreparedDetachPayload,
}

struct LockedInode<'a> {
    inode: &'a Arc<Ext4Inode>,
    guard: SleepMutexGuard<'a, Ext4InodeMeta>,
}

/// Lock distinct `Ext4Inode`s in strict Lock-4 order:
/// `dirs ascending lock_id -> non-dirs ascending lock_id`.
fn lock_inodes_ordered<'a>(inodes: &[&'a Arc<Ext4Inode>]) -> Vec<LockedInode<'a>> {
    let mut unique: Vec<&'a Arc<Ext4Inode>> = Vec::with_capacity(inodes.len());
    for &ino in inodes {
        if !unique.iter().any(|x| x.lock_id == ino.lock_id) {
            unique.push(ino);
        }
    }
    unique.sort_by_key(|x| (x.inode_type != InodeType::Dir, x.lock_id));
    unique.into_iter().map(|inode| LockedInode { inode, guard: inode.meta.lock() }).collect()
}

fn find_guard_mut<'a, 'b>(guards: &'b mut [LockedInode<'a>], target: &Arc<Ext4Inode>) -> &'b mut Ext4InodeMeta {
    &mut guards.iter_mut().find(|g| g.inode.lock_id == target.lock_id).expect("locked inode present").guard
}

fn is_ext4_dir_empty(ext4: &Ext4, dir_inode: &Inode) -> Result<bool, VfsError> {
    let dir = Dir::open_inode(ext4, dir_inode.clone()).map_err(map_ext4_err)?;
    let rd = dir.read_dir().map_err(map_ext4_err)?;
    for item in rd {
        let entry = item.map_err(map_ext4_err)?;
        let name = entry.file_name();
        if name != "." && name != ".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The inode of `dir`'s entry `name`, found by walking every entry (not by
/// its hash; `ext4plus`'s own walk for a linear directory): `ENOENT` if none
/// has that name, and a read error is that error, never `ENOENT`. Only for
/// lookups on a volume with neither hash flag ([`DirHash::Unknown`], #308).
fn scan_dir_for(ext4: &Ext4, dir: &Dir, name: DirEntryName<'_>) -> Result<Inode, VfsError> {
    for item in dir.read_dir().map_err(map_ext4_err)? {
        let entry = item.map_err(map_ext4_err)?;
        if entry.file_name() == name {
            return Inode::read(ext4, entry.inode).map_err(map_ext4_err);
        }
    }
    Err(VfsError::NoEnt)
}

fn update_dir_dotdot(ext4: &Ext4, dir_ino: u32, new_parent_ino: u32) -> Result<(), VfsError> {
    let mut dir_inode = Inode::read(ext4, NonZeroU32::new(dir_ino).ok_or(VfsError::Inval)?).map_err(map_ext4_err)?;
    let mut hdr = [0u8; 24];
    if ext4_read_full(ext4, &dir_inode, &mut hdr, 0).map_err(map_ext4_err)? != hdr.len() {
        return Err(VfsError::Io);
    }
    // Verify standard block-0 `..` entry at offset 12..22 (`name_len == 2`, `FT_DIR == 2`, `".."`).
    if hdr[18] != 2 || hdr[19] != 2 || &hdr[20..22] != b".." {
        return Err(VfsError::Io);
    }
    let bytes = new_parent_ino.to_le_bytes();
    ext4_write_all(ext4, &mut dir_inode, &bytes, 12).map_err(map_ext4_err)
}

fn read_disk_nlink(ext4: &Ext4, ino: NonZeroU32) -> Option<u32> {
    Inode::read(ext4, ino).ok().map(|d| u32::from(d.links_count()))
}

fn dir_has_entry(
    ext4: &Ext4,
    parent_ino: NonZeroU32,
    dname: DirEntryName<'_>,
    expected_ino: u32,
) -> Result<bool, Ext4Error> {
    match entry_at(ext4, parent_ino, dname) {
        Ok(entry) => Ok(entry.index.get() == expected_ino),
        Err(Ext4Error::NotFound) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether `parent_ino` has no entry `dname`; a read error is reported, not
/// taken as either answer.
fn dir_entry_absent(ext4: &Ext4, parent_ino: NonZeroU32, dname: DirEntryName<'_>) -> Result<bool, Ext4Error> {
    match entry_at(ext4, parent_ino, dname) {
        Ok(_) => Ok(false),
        Err(Ext4Error::NotFound) => Ok(true),
        Err(e) => Err(e),
    }
}

/// Release an inode no entry points at any more: one `create`/`mkdir`/
/// `symlink` allocated before a later step failed, or a rename's replaced
/// target once the move has landed (`why` says which, for the log).
/// `ext4plus` frees inodes only through `Dir::unlink`, so the inode is linked
/// at `dname` (if that step didn't already happen) and unlinked again, which
/// frees it and its blocks; a directory's link also raises the parent's
/// count, which is put back. An inline symlink's target is zeroed first
/// (`zero_inline_symlink_before_unlink`). Best effort, logged on failure (the
/// orphan then stays until `e2fsck`); the caller reports its own error either
/// way. Needs a free slot in the directory, which `CREATE_RESERVE_BLOCKS`
/// keeps available when the failure was running out of space.
fn discard_orphan(
    inner: &mut Ext4FsInner,
    parent_ino: NonZeroU32,
    dname: DirEntryName<'_>,
    orphan_ino: NonZeroU32,
    why: &str,
) {
    if let Err(e) = try_discard_orphan(inner, parent_ino, dname, orphan_ino, None) {
        error!(
            target: "vfs",
            "ext4: freeing inode {orphan_ino} {why} in directory {parent_ino} failed: {e:?}; run e2fsck"
        );
    }
}

/// How many `.lumen-rename-<ino>[-n]` names [`unused_temp_name`] tries.
const TEMP_NAME_TRIES: u32 = 64;

/// A name in `dir_ino` to link `ino` at while freeing it: the first of
/// `.lumen-rename-<ino>`, `.lumen-rename-<ino>-1`, ... that is free, or that
/// already points at `ino` (left by an earlier free of it that crashed).
/// Users can create these names too (or a rename can land on one), so a
/// taken one is skipped rather than assumed free.
fn unused_temp_name(ext4: &Ext4, dir_ino: NonZeroU32, ino: NonZeroU32) -> Result<alloc::string::String, VfsError> {
    let dir = Dir::open_inode(ext4, Inode::read(ext4, dir_ino).map_err(map_ext4_err)?).map_err(map_ext4_err)?;
    for n in 0..TEMP_NAME_TRIES {
        let name =
            if n == 0 { alloc::format!(".lumen-rename-{ino}") } else { alloc::format!(".lumen-rename-{ino}-{n}") };
        let dname = DirEntryName::try_from(name.as_str()).map_err(|_| VfsError::Inval)?;
        match dir.get_entry(dname) {
            Err(Ext4Error::NotFound) => return Ok(name),
            Ok(entry) if entry.index == ino => return Ok(name),
            Ok(_) => continue,
            Err(e) => return Err(map_ext4_err(e)),
        }
    }
    Err(VfsError::Exist)
}

/// `discard_orphan` without the log: the error, for a caller that retries.
/// `parent_after` is the count a directory orphan's parent ends at; `None`
/// works it out from the count it reads (right for a first attempt only: a
/// retry finds the parent already put back).
fn try_discard_orphan(
    inner: &mut Ext4FsInner,
    parent_ino: NonZeroU32,
    dname: DirEntryName<'_>,
    orphan_ino: NonZeroU32,
    parent_after: Option<u16>,
) -> Result<(), VfsError> {
    // A directory's link raises the parent's count and the unlink won't
    // lower it, so the parent's count is put back on every exit once the
    // link may have run (including a link that failed after raising it).
    let mut parent_restore: Option<u16> = None;
    let res = (|| -> Result<(), VfsError> {
        let ext4 = &inner.ext4;
        let open_parent = || -> Result<Dir, VfsError> {
            Dir::open_inode(ext4, Inode::read(ext4, parent_ino).map_err(map_ext4_err)?).map_err(map_ext4_err)
        };
        let parent_links = Inode::read(ext4, parent_ino).map_err(map_ext4_err)?.links_count();
        let mut orphan = Inode::read(ext4, orphan_ino).map_err(map_ext4_err)?;
        let is_dir = orphan.file_type().is_dir();
        if i_block_holds_no_block_numbers(inner, &orphan)? {
            orphan.set_links_count(0);
            orphan.write(ext4).map_err(map_ext4_err)?;
            orphan = Ext4Inode::zero_inline_symlink_before_unlink(inner, orphan_ino.get(), orphan, 0)?.0;
        }
        // If the failed create's own link already landed (and raised the
        // parent's count), the parent ends one below the count read above.
        let linked = dir_has_entry(ext4, parent_ino, dname, orphan_ino.get()).map_err(map_ext4_err)?;
        if is_dir {
            parent_restore =
                Some(parent_after.unwrap_or(if linked { parent_links.saturating_sub(1) } else { parent_links }));
        }
        if !linked {
            let mut dir = open_parent()?;
            ensure_absent(&dir, dname)?;
            orphan.set_links_count(0);
            dir.link(dname, &mut orphan).map_err(map_ext4_err)?;
        }
        let mut orphan = Inode::read(ext4, orphan_ino).map_err(map_ext4_err)?;
        orphan.set_links_count(1);
        open_parent()?.unlink(dname, orphan).map_err(map_ext4_err)?;
        Ok(())
    })();
    if let Some(links) = parent_restore
        && restore_disk_links_count(&inner.ext4, parent_ino, links).is_err()
    {
        // Keep the right count in memory (logged there).
        inner.set_nlink_exact(parent_ino.get(), u32::from(links));
    }
    res
}

/// Undo a link of `child_ino` at `dname` in `parent_ino`, if it is there:
/// raise the child's count so the unlink can't free it, then unlink. Best
/// effort and silent: the callers re-probe the entries afterwards (often
/// retrying once writes succeed again) and log the end state if it is wrong.
fn rollback_link_entry(
    ext4: &Ext4,
    parent_ino: NonZeroU32,
    dname: DirEntryName<'_>,
    child_ino: NonZeroU32,
    min_links_before_unlink: u16,
) {
    if !matches!(dir_has_entry(ext4, parent_ino, dname, child_ino.get()), Ok(true)) {
        return;
    }
    let _attempt = (|| -> Result<(), Ext4Error> {
        let mut child_disk = Inode::read(ext4, child_ino)?;
        let needed = min_links_before_unlink.max(2);
        if child_disk.links_count() < needed {
            child_disk.set_links_count(needed);
            child_disk.write(ext4)?;
        }
        let parent_disk = Inode::read(ext4, parent_ino)?;
        Dir::open_inode(ext4, parent_disk)?.unlink(dname, child_disk)?;
        Ok(())
    })();
}

/// Put back a removed entry `dname` -> `child_ino` in `parent_ino`, if the
/// name is free. Best effort and silent, like [`rollback_link_entry`].
fn rollback_restore_entry(ext4: &Ext4, parent_ino: NonZeroU32, dname: DirEntryName<'_>, child_ino: NonZeroU32) {
    if !matches!(dir_entry_absent(ext4, parent_ino, dname), Ok(true)) {
        return;
    }
    let _attempt = (|| -> Result<(), Ext4Error> {
        let mut child_disk = Inode::read(ext4, child_ino)?;
        let parent_disk = Inode::read(ext4, parent_ino)?;
        Dir::open_inode(ext4, parent_disk)?.link(dname, &mut child_disk)
    })();
}

/// Log that undoing a failed rename couldn't put the entries back as they
/// were (or couldn't read them to check).
fn log_rename_undo_failure(dev: DevId, what: &str, old_dir: NonZeroU32, new_dir: NonZeroU32) {
    error!(
        target: "vfs",
        "ext4 {dev:?}: undoing a failed {what} between directories {old_dir} and {new_dir} left its entries \
         inconsistent or unreadable; run e2fsck"
    );
}

fn restore_disk_links_count(ext4: &Ext4, ino: NonZeroU32, target_links: u16) -> Result<(), VfsError> {
    let mut disk = Inode::read(ext4, ino).map_err(map_ext4_err)?;
    if disk.links_count() != target_links {
        disk.set_links_count(target_links);
        disk.write(ext4).map_err(map_ext4_err)?;
    }
    Ok(())
}

fn ensure_min_disk_links_count(ext4: &Ext4, ino: NonZeroU32, min_links: u16) -> Result<(), VfsError> {
    let mut disk = Inode::read(ext4, ino).map_err(map_ext4_err)?;
    if disk.links_count() < min_links {
        disk.set_links_count(min_links);
        disk.write(ext4).map_err(map_ext4_err)?;
    }
    Ok(())
}

impl VfsInode for Ext4Inode {
    fn lock_id(&self) -> u64 {
        self.lock_id
    }

    fn dev_id(&self) -> DevId {
        self.shared.dev
    }

    fn ino(&self) -> Ino {
        self.ino.load(Ordering::Acquire)
    }

    fn inode_type(&self) -> InodeType {
        self.inode_type
    }

    fn open_count(&self) -> u32 {
        self.open_count.load(Ordering::Acquire)
    }

    fn inc_open_count(&self) {
        self.open_count.fetch_add(1, Ordering::AcqRel);
    }

    fn dec_open_count(&self) -> u32 {
        self.open_count.fetch_sub(1, Ordering::AcqRel) - 1
    }

    fn watch_counter(&self) -> Option<&AtomicU32> {
        Some(&self.watch_count)
    }

    fn is_detached(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) == INODE_DETACHED
    }

    fn is_stale(&self) -> bool {
        self.lifecycle.load(Ordering::Acquire) == INODE_STALE
    }

    fn stat(&self) -> Result<Metadata, VfsError> {
        let meta = self.meta.lock();
        self.ensure_fresh()?;
        // Blocks are allocated only at writeback, so until then the disk's
        // count lags what was written. Dirty pages stand in for the data
        // still to be allocated (each 8 sectors): never holes, which a
        // size-based guess would count for a sparse file, and never more
        // than was written. Lock 4 (meta) then Lock 5 (pages), in order.
        let blocks = if self.inode_type == InodeType::File {
            let dirty = self.pages.lock().dirty_count() as u64;
            meta.blocks_512.max(dirty * (PAGE_SIZE as u64 / 512))
        } else {
            meta.blocks_512
        };
        Ok(Metadata {
            dev: self.shared.dev,
            ino: self.ino(),
            inode_type: self.inode_type,
            mode: meta.mode,
            nlink: meta.nlink,
            uid: meta.uid,
            gid: meta.gid,
            rdev: self.rdev,
            size: meta.size,
            blksize: meta.blksize,
            blocks,
            atime: meta.times.atime(),
            mtime: meta.times.mtime(),
            ctime: meta.times.ctime(),
        })
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.inode_type != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        let meta = self.meta.lock();
        if self.is_detached() || meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        let dname = entry_name(name)?;
        let mut inner = self.shared.state.lock();
        let dir_inode = self.read_checked_disk_inode(&mut inner)?;
        let dir = Dir::open_inode(&inner.ext4, dir_inode).map_err(map_ext4_err)?;
        let child_disk = match dir.get_entry(dname) {
            // `ext4plus` hashed the name signed: on a volume with neither
            // hash flag, which may have been indexed unsigned (#308), an entry
            // whose name has a byte of 0x80 or above (the only bytes the two
            // hashes read differently) may sit in another leaf of an htree
            // directory. (One whose flag says unsigned, `ext4plus` hashes
            // unsigned itself, #313.)
            Err(Ext4Error::NotFound)
                if self.shared.dir_hash == DirHash::Unknown
                    && !name.is_ascii()
                    && dir.inode().flags().contains(InodeFlags::DIRECTORY_HTREE) =>
            {
                scan_dir_for(&inner.ext4, &dir, dname)?
            }
            found => found.map_err(map_ext4_err)?,
        };
        let child = inner.get_or_create_inode(child_disk, &self.shared)?;
        Ok(child as Arc<dyn VfsInode>)
    }

    fn create(&self, name: &[u8], owner: NewInode) -> Result<Arc<dyn VfsInode>, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.shared.writable_op("create")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if name == b"." || name == b".." {
                return Err(VfsError::Exist);
            }
            let mut meta = self.meta.lock();
            if self.is_detached() || meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let dname = entry_name(name)?;
            let now_ts = self.shared.now();

            let mut inner = self.shared.state.lock();
            let parent_disk = self.read_checked_disk_inode(&mut inner)?;
            let mut parent_dir = Dir::open_inode(&inner.ext4, parent_disk).map_err(map_ext4_err)?;
            ensure_absent(&parent_dir, dname)?;
            ensure_create_reserve(&inner.ext4)?;

            let mut child_disk =
                new_inode(&inner.ext4, FileType::Regular, InodeMode::S_IFREG, owner, now_ts).map_err(map_ext4_err)?;
            inner.clear_nlink_bounds(child_disk.index.get());
            if let Err(e) = parent_dir.link(dname, &mut child_disk) {
                discard_orphan(&mut inner, self.disk_inode_index(), dname, child_disk.index, "after a failed create");
                self.retake_dir_geometry(&mut meta, &inner.ext4);
                return Err(map_ext4_err(e));
            }
            meta.take_dir_geometry(parent_dir.inode());
            let child = inner.created_inode(child_disk, &self.shared);
            meta.times.modified(now_ts);
            meta.meta_dirty = true;
            Ok(child as Arc<dyn VfsInode>)
        })())
    }

    fn mknod(
        &self,
        name: &[u8],
        inode_type: InodeType,
        owner: NewInode,
        _rdev: DevId,
    ) -> Result<Arc<dyn VfsInode>, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let (file_type, mode_type) = match inode_type {
            InodeType::File => (FileType::Regular, InodeMode::S_IFREG),
            InodeType::Fifo => (FileType::Fifo, InodeMode::S_IFIFO),
            InodeType::Socket => (FileType::Socket, InodeMode::S_IFSOCK),
            _ => return Err(VfsError::Perm),
        };
        let op = self.shared.writable_op("mknod")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if name == b"." || name == b".." {
                return Err(VfsError::Exist);
            }
            let mut meta = self.meta.lock();
            if self.is_detached() || meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let dname = entry_name(name)?;
            let now_ts = self.shared.now();

            let mut inner = self.shared.state.lock();
            let parent_disk = self.read_checked_disk_inode(&mut inner)?;
            let mut parent_dir = Dir::open_inode(&inner.ext4, parent_disk).map_err(map_ext4_err)?;
            ensure_absent(&parent_dir, dname)?;
            ensure_create_reserve(&inner.ext4)?;

            let mut child_disk = new_inode(&inner.ext4, file_type, mode_type, owner, now_ts).map_err(map_ext4_err)?;
            inner.clear_nlink_bounds(child_disk.index.get());
            // Special files must not carry EXTENTS or a non-zero i_block
            // (e2fsck rejects them); with the extents feature,
            // ext4plus::create_inode sets EXTENTS and
            // initializes an empty extent header. Zero i_block BEFORE clearing
            // EXTENTS: a failure must never expose that header as block numbers
            // for discard_orphan to free. Re-reading below preserves the zeros.
            if matches!(inode_type, InodeType::Fifo | InodeType::Socket) {
                let cleared = (|| -> Result<Inode, VfsError> {
                    let off = inner.layout.inode_disk_offset(&inner.bcache, child_disk.index.get())?;
                    let zero = [0u8; 60];
                    inner.bcache.write_at(off + I_BLOCK_OFFSET, &zero).map_err(|e| map_block_error(&e))?;
                    // Re-read so writing flags cannot restore the old extent header.
                    child_disk = Inode::read(&inner.ext4, child_disk.index).map_err(map_ext4_err)?;
                    child_disk.set_flags(child_disk.flags().difference(InodeFlags::EXTENTS));
                    child_disk.write(&inner.ext4).map_err(map_ext4_err)?;
                    Ok(child_disk.clone())
                })();
                match cleared {
                    Ok(disk) => child_disk = disk,
                    Err(e) => {
                        discard_orphan(
                            &mut inner,
                            self.disk_inode_index(),
                            dname,
                            child_disk.index,
                            "after a failed mknod",
                        );
                        self.retake_dir_geometry(&mut meta, &inner.ext4);
                        return Err(e);
                    }
                }
            }
            if let Err(e) = parent_dir.link(dname, &mut child_disk) {
                discard_orphan(&mut inner, self.disk_inode_index(), dname, child_disk.index, "after a failed mknod");
                self.retake_dir_geometry(&mut meta, &inner.ext4);
                return Err(map_ext4_err(e));
            }
            meta.take_dir_geometry(parent_dir.inode());
            let child = inner.created_inode(child_disk, &self.shared);
            meta.times.modified(now_ts);
            meta.meta_dirty = true;
            Ok(child as Arc<dyn VfsInode>)
        })())
    }

    fn mkdir(&self, name: &[u8], owner: NewInode) -> Result<Arc<dyn VfsInode>, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.shared.writable_op("mkdir")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if name == b"." || name == b".." {
                return Err(VfsError::Exist);
            }
            let mut meta = self.meta.lock();
            if self.is_detached() || meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let dname = entry_name(name)?;
            let now_ts = self.shared.now();

            let mut inner = self.shared.state.lock();
            let mut parent_disk = self.read_checked_disk_inode(&mut inner)?;
            let parent_eff = inner.apply_nlink_bounds(self.disk_ino, u32::from(parent_disk.links_count()));
            inner.store_bounded_links(&mut parent_disk, links_u16(parent_eff))?;
            let parent_check = Dir::open_inode(&inner.ext4, parent_disk).map_err(map_ext4_err)?;
            ensure_absent(&parent_check, dname)?;
            drop(parent_check);
            ensure_create_reserve(&inner.ext4)?;
            // The new directory's `..` raises the parent's count; past ext4's
            // link limit `Dir::link` would fail after the inode and its block are
            // allocated (and so would `discard_orphan`'s own link). Refused before
            // allocating anything (Linux says EMLINK, which `VfsError` lacks).
            if parent_eff >= EXT4_LINK_MAX {
                return Err(VfsError::NoSpc);
            }

            let sub_raw =
                new_inode(&inner.ext4, FileType::Directory, InodeMode::S_IFDIR, owner, now_ts).map_err(map_ext4_err)?;
            inner.clear_nlink_bounds(sub_raw.index.get());
            let sub_ino = sub_raw.index;
            let linked = Dir::init(inner.ext4.clone(), sub_raw, self.disk_inode_index()).and_then(|sub_dir| {
                drop(sub_dir);
                let mut sub_inode = Inode::read(&inner.ext4, sub_ino)?;
                let parent_disk = Inode::read(&inner.ext4, self.disk_inode_index())?;
                let mut parent_dir = Dir::open_inode(&inner.ext4, parent_disk)?;
                parent_dir.link(dname, &mut sub_inode)?;
                Ok((sub_inode, parent_dir.inode().clone()))
            });
            let (sub_inode, parent_now) = match linked {
                Ok(linked) => linked,
                Err(e) => {
                    inner.undo_failed_link(self.disk_inode_index(), dname, self.disk_inode_index(), parent_eff);
                    discard_orphan(&mut inner, self.disk_inode_index(), dname, sub_ino, "after a failed create");
                    self.retake_dir_geometry(&mut meta, &inner.ext4);
                    return Err(map_ext4_err(e));
                }
            };
            inner.clear_nlink_bounds(self.disk_ino);
            // The new directory is linked: from here on mkdir succeeds. The inode
            // `link` wrote is the current one.
            let child = inner.created_inode(sub_inode, &self.shared);
            meta.take_dir_geometry(&parent_now);
            meta.nlink = meta.nlink.saturating_add(1);
            meta.times.modified(now_ts);
            meta.meta_dirty = true;
            Ok(child as Arc<dyn VfsInode>)
        })())
    }

    fn unlink(&self, name: &[u8]) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.shared.writable_op("unlink")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if name == b"." || name == b".." {
                return Err(VfsError::IsDir);
            }
            let dname = entry_name(name)?;

            let (self_arc, child_arc) = {
                let self_meta = self.meta.lock();
                if self.is_detached() || self_meta.nlink == 0 {
                    return Err(VfsError::NoEnt);
                }
                let mut inner = self.shared.state.lock();
                let self_disk = self.read_checked_disk_inode(&mut inner)?;
                let parent_dir = Dir::open_inode(&inner.ext4, self_disk.clone()).map_err(map_ext4_err)?;
                let child_disk = parent_dir.get_entry(dname).map_err(map_ext4_err)?;
                if child_disk.file_type().is_dir() {
                    return Err(VfsError::IsDir);
                }
                let self_arc = inner.get_or_create_inode(self_disk, &self.shared)?;
                let child_arc = inner.get_or_create_inode(child_disk, &self.shared)?;
                (self_arc, child_arc)
            };

            let mut guards = lock_inodes_ordered(&[&self_arc, &child_arc]);
            if self_arc.is_detached() || find_guard_mut(&mut guards, &self_arc).nlink == 0 {
                return Err(VfsError::NoEnt);
            }

            let now_ts = self.shared.now();
            let child_nlink = find_guard_mut(&mut guards, &child_arc).nlink;
            if child_arc.is_detached() || child_nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let prepared_detach = if is_last_link(false, child_nlink) && child_arc.open_count() > 0 {
                let child_meta = find_guard_mut(&mut guards, &child_arc);
                Self::prepare_detach(&child_arc, child_meta)?
            } else {
                None
            };

            let outcome = {
                let mut inner = self.shared.state.lock();
                Self::unlink_nondir_with_recovery(&mut inner, self.disk_inode_index(), dname, &child_arc, child_nlink)?
            };

            match outcome {
                UnlinkDiskOutcome::Aborted { err, actual_nlink } => {
                    let child_meta = find_guard_mut(&mut guards, &child_arc);
                    Self::settle_child(&child_arc, child_meta, prepared_detach, ChildFate::Kept(actual_nlink));
                    Err(err)
                }
                UnlinkDiskOutcome::Completed { remaining_nlink, post_err } => {
                    let child_meta = find_guard_mut(&mut guards, &child_arc);
                    let fate = ChildFate::gone(remaining_nlink, now_ts, Some(now_ts));
                    Self::settle_child(&child_arc, child_meta, prepared_detach, fate);
                    let self_meta = find_guard_mut(&mut guards, &self_arc);
                    self_meta.times.modified(now_ts);
                    self_meta.meta_dirty = true;
                    match post_err {
                        Some(e) => Err(e),
                        None => Ok(()),
                    }
                }
            }
        })())
    }

    fn rmdir(&self, name: &[u8]) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.shared.writable_op("rmdir")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if name == b"." {
                return Err(VfsError::Inval);
            }
            if name == b".." {
                return Err(VfsError::NotEmpty);
            }
            let dname = entry_name(name)?;

            let (self_arc, child_arc) = {
                let self_meta = self.meta.lock();
                if self.is_detached() || self_meta.nlink == 0 {
                    return Err(VfsError::NoEnt);
                }
                let mut inner = self.shared.state.lock();
                let self_disk = self.read_checked_disk_inode(&mut inner)?;
                let parent_dir = Dir::open_inode(&inner.ext4, self_disk.clone()).map_err(map_ext4_err)?;
                let child_disk = parent_dir.get_entry(dname).map_err(map_ext4_err)?;
                if !child_disk.file_type().is_dir() {
                    return Err(VfsError::NotDir);
                }
                if !is_ext4_dir_empty(&inner.ext4, &child_disk)? {
                    return Err(VfsError::NotEmpty);
                }
                let self_arc = inner.get_or_create_inode(self_disk, &self.shared)?;
                let child_arc = inner.get_or_create_inode(child_disk, &self.shared)?;
                (self_arc, child_arc)
            };

            let mut guards = lock_inodes_ordered(&[&self_arc, &child_arc]);
            if self_arc.is_detached()
                || find_guard_mut(&mut guards, &self_arc).nlink == 0
                || child_arc.is_detached()
                || find_guard_mut(&mut guards, &child_arc).nlink == 0
            {
                return Err(VfsError::NoEnt);
            }

            // Re-check emptiness with both Lock 4 mutexes held.
            {
                let inner = self.shared.state.lock();
                let child_disk = Inode::read(&inner.ext4, child_arc.disk_inode_index()).map_err(map_ext4_err)?;
                if !is_ext4_dir_empty(&inner.ext4, &child_disk)? {
                    return Err(VfsError::NotEmpty);
                }
            }

            let child_nlink = find_guard_mut(&mut guards, &child_arc).nlink;
            let prepared_detach = if is_last_link(true, child_nlink) && child_arc.open_count() > 0 {
                let child_meta = find_guard_mut(&mut guards, &child_arc);
                Self::prepare_detach(&child_arc, child_meta)?
            } else {
                None
            };

            let parent_nlink = find_guard_mut(&mut guards, &self_arc).nlink;
            let outcome = {
                let mut inner = self.shared.state.lock();
                Self::unlink_dir_with_recovery(
                    &mut inner,
                    self.disk_inode_index(),
                    dname,
                    &child_arc,
                    child_nlink,
                    parent_nlink,
                )?
            };

            let now_ts = self.shared.now();
            match outcome {
                RmdirDiskOutcome::StillPresent { err, actual_nlink } => {
                    let child_meta = find_guard_mut(&mut guards, &child_arc);
                    Self::settle_child(&child_arc, child_meta, prepared_detach, ChildFate::Kept(actual_nlink));
                    Err(err)
                }
                RmdirDiskOutcome::Removed { remaining_nlink, parent_nlink, post_err } => {
                    // The child was checked live under its guard, which every
                    // detach holds, so a freed one is never detached already.
                    let child_meta = find_guard_mut(&mut guards, &child_arc);
                    // A removed directory gets no change time (as before).
                    let fate = ChildFate::gone(remaining_nlink, now_ts, None);
                    Self::settle_child(&child_arc, child_meta, prepared_detach, fate);
                    // The entry is gone, so the parent was modified whatever
                    // failed after (#325).
                    let self_meta = find_guard_mut(&mut guards, &self_arc);
                    self_meta.nlink = parent_nlink;
                    self_meta.times.modified(now_ts);
                    self_meta.meta_dirty = true;
                    match post_err {
                        Some(e) => Err(e),
                        None => Ok(()),
                    }
                }
            }
        })())
    }

    fn link(&self, name: &[u8], target: &Arc<dyn VfsInode>) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if target.is_stale() {
            return Err(VfsError::Stale);
        }
        let op = self.shared.writable_op("link")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if target.dev_id() != self.shared.dev {
                return Err(VfsError::XDev);
            }
            if target.inode_type() == InodeType::Dir {
                return Err(VfsError::Perm);
            }
            if target.is_detached() {
                return Err(VfsError::NoEnt);
            }
            if name == b"." || name == b".." {
                return Err(VfsError::Exist);
            }
            let dname = entry_name(name)?;
            let target_ino = u32::try_from(target.ino()).map_err(|_| VfsError::NoEnt)?;

            let (self_arc, target_arc) = {
                let self_meta = self.meta.lock();
                if self.is_detached() || self_meta.nlink == 0 {
                    return Err(VfsError::NoEnt);
                }
                let mut inner = self.shared.state.lock();
                let self_disk = self.read_checked_disk_inode(&mut inner)?;
                let target_disk = Inode::read(&inner.ext4, NonZeroU32::new(target_ino).ok_or(VfsError::NoEnt)?)
                    .map_err(map_ext4_err)?;
                let self_arc = inner.get_or_create_inode(self_disk, &self.shared)?;
                let target_arc = inner.get_or_create_inode(target_disk, &self.shared)?;
                (self_arc, target_arc)
            };

            let mut guards = lock_inodes_ordered(&[&self_arc, &target_arc]);
            if self_arc.is_detached()
                || target_arc.is_detached()
                || find_guard_mut(&mut guards, &self_arc).nlink == 0
                || find_guard_mut(&mut guards, &target_arc).nlink == 0
            {
                return Err(VfsError::NoEnt);
            }

            let parent_now = {
                let mut inner = self.shared.state.lock();
                let self_disk = Inode::read(&inner.ext4, self.disk_inode_index()).map_err(map_ext4_err)?;
                let mut parent_dir = Dir::open_inode(&inner.ext4, self_disk).map_err(map_ext4_err)?;
                ensure_absent(&parent_dir, dname)?;
                let mut target_disk = Inode::read(&inner.ext4, target_arc.disk_inode_index()).map_err(map_ext4_err)?;
                let target_eff = inner.apply_nlink_bounds(target_arc.disk_ino, u32::from(target_disk.links_count()));
                let target_eff_u16 = links_u16(target_eff);
                if target_disk.links_count() != target_eff_u16 {
                    target_disk.set_links_count(target_eff_u16);
                }
                if let Err(e) = parent_dir.link(dname, &mut target_disk) {
                    inner.undo_failed_link(self.disk_inode_index(), dname, target_arc.disk_inode_index(), target_eff);
                    self.retake_dir_geometry(find_guard_mut(&mut guards, &self_arc), &inner.ext4);
                    return Err(map_ext4_err(e));
                }
                inner.clear_nlink_bounds(target_arc.disk_ino);
                parent_dir.inode().clone()
            };

            let now_ts = self.shared.now();
            let t_meta = find_guard_mut(&mut guards, &target_arc);
            t_meta.nlink = t_meta.nlink.saturating_add(1);
            t_meta.times.set_ctime(now_ts);
            t_meta.meta_dirty = true;
            let p_meta = find_guard_mut(&mut guards, &self_arc);
            p_meta.take_dir_geometry(&parent_now);
            p_meta.times.modified(now_ts);
            p_meta.meta_dirty = true;
            Ok(())
        })())
    }

    fn symlink(&self, name: &[u8], target: &[u8], owner: NewInode) -> Result<Arc<dyn VfsInode>, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.shared.writable_op("symlink")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if target.is_empty() {
                return Err(VfsError::NoEnt);
            }
            if target.len() >= lumen_vfs::PATH_MAX {
                return Err(VfsError::NameTooLong);
            }
            if name == b"." || name == b".." {
                return Err(VfsError::Exist);
            }
            let mut meta = self.meta.lock();
            if self.is_detached() || meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let dname = entry_name(name)?;
            let now_ts = self.shared.now();

            let mut inner = self.shared.state.lock();
            let parent_disk = self.read_checked_disk_inode(&mut inner)?;
            let mut parent_dir = Dir::open_inode(&inner.ext4, parent_disk).map_err(map_ext4_err)?;
            ensure_absent(&parent_dir, dname)?;
            ensure_create_reserve(&inner.ext4)?;

            let mut sym = new_inode(
                &inner.ext4,
                FileType::Symlink,
                InodeMode::S_IFLNK,
                NewInode { mode: 0o777, ..owner },
                now_ts,
            )
            .map_err(map_ext4_err)?;
            let sym_ino = sym.index;
            inner.clear_nlink_bounds(sym_ino.get());
            // A target of up to 59 bytes is stored inline in `i_block` (a fast
            // symlink, no `EXTENTS` flag, no blocks); a longer one in a data
            // block. `ext4plus::Ext4::symlink` isn't used: when its final link
            // fails it doesn't hand back the inode it allocated, which then
            // couldn't be freed.
            let built = if target.len() <= 59 {
                Self::write_inline_symlink_target(&inner, sym, target)
            } else {
                ext4_write_all(&inner.ext4, &mut sym, target, 0).map_err(map_ext4_err).map(|()| sym)
            };
            let sym_disk =
                match built.and_then(|mut sym| parent_dir.link(dname, &mut sym).map(|()| sym).map_err(map_ext4_err)) {
                    Ok(sym) => sym,
                    Err(e) => {
                        discard_orphan(&mut inner, self.disk_inode_index(), dname, sym_ino, "after a failed create");
                        self.retake_dir_geometry(&mut meta, &inner.ext4);
                        return Err(e);
                    }
                };

            meta.take_dir_geometry(parent_dir.inode());
            let child = inner.created_inode(sym_disk, &self.shared);
            meta.times.modified(now_ts);
            meta.meta_dirty = true;
            Ok(child as Arc<dyn VfsInode>)
        })())
    }

    fn readlink(&self) -> Result<Vec<u8>, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.inode_type != InodeType::Symlink {
            return Err(VfsError::Inval);
        }
        let meta = self.meta.lock();
        if self.is_detached() {
            return Ok(meta.detached_symlink_target.clone());
        }
        if meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        let mut inner = self.shared.state.lock();
        let disk = self.read_checked_disk_inode(&mut inner)?;
        if is_inline_symlink(&inner, &disk)? {
            Self::read_inline_symlink_unlocked(&inner, &disk)
        } else {
            inner.ext4.read_inode_file(&disk).map_err(map_ext4_err)
        }
    }

    fn rename(
        &self,
        old_name: &[u8],
        new_dir: &Arc<dyn VfsInode>,
        new_name: &[u8],
        flags: RenameFlags,
    ) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if new_dir.is_stale() {
            return Err(VfsError::Stale);
        }
        let _rename = lumen_vfs::namespace::RenameGuard::begin();
        let flags = flags.validate()?;
        let op = self.shared.writable_op("rename")?;
        op.end((|| -> Result<_, VfsError> {
            if self.inode_type != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if new_dir.dev_id() != self.shared.dev {
                return Err(VfsError::XDev);
            }
            if new_dir.inode_type() != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            if new_dir.is_detached() {
                return Err(VfsError::NoEnt);
            }
            if old_name == b"." || old_name == b".." || new_name == b"." || new_name == b".." {
                return Err(VfsError::Inval);
            }
            let old_dname = entry_name(old_name)?;
            let new_dname = entry_name(new_name)?;
            let new_dir_disk_ino = u32::try_from(new_dir.ino()).map_err(|_| VfsError::NoEnt)?;

            // Phase 1: probe source, destination, and live Arc<Ext4Inode>s under Lock 6.
            let (old_dir_arc, new_dir_arc, old_child_arc, new_child_opt) = {
                let mut inner = self.shared.state.lock();
                if self.is_detached() || new_dir.is_detached() {
                    return Err(VfsError::NoEnt);
                }
                let old_parent_disk = self.read_checked_disk_inode(&mut inner)?;
                let new_parent_disk =
                    Inode::read(&inner.ext4, NonZeroU32::new(new_dir_disk_ino).ok_or(VfsError::NoEnt)?)
                        .map_err(map_ext4_err)?;

                let old_dir_obj = Dir::open_inode(&inner.ext4, old_parent_disk.clone()).map_err(map_ext4_err)?;
                let old_child_disk = old_dir_obj.get_entry(old_dname).map_err(map_ext4_err)?;

                let new_dir_obj = Dir::open_inode(&inner.ext4, new_parent_disk.clone()).map_err(map_ext4_err)?;
                let new_child_disk_opt = match new_dir_obj.get_entry(new_dname) {
                    Ok(d) => Some(d),
                    Err(Ext4Error::NotFound) => None,
                    Err(e) => return Err(map_ext4_err(e)),
                };

                if flags.has_noreplace() && new_child_disk_opt.is_some() {
                    return Err(VfsError::Exist);
                }
                if flags.has_exchange() && new_child_disk_opt.is_none() {
                    return Err(VfsError::NoEnt);
                }

                if !flags.has_exchange()
                    && let Some(ref nc) = new_child_disk_opt
                {
                    if nc.index == old_child_disk.index {
                        return Ok(());
                    }
                    if old_child_disk.file_type().is_dir() && !nc.file_type().is_dir() {
                        return Err(VfsError::NotDir);
                    }
                    if !old_child_disk.file_type().is_dir() && nc.file_type().is_dir() {
                        return Err(VfsError::IsDir);
                    }
                    if nc.file_type().is_dir() && !is_ext4_dir_empty(&inner.ext4, nc)? {
                        return Err(VfsError::NotEmpty);
                    }
                }

                let old_dir_arc = inner.get_or_create_inode(old_parent_disk, &self.shared)?;
                let new_dir_arc = inner.get_or_create_inode(new_parent_disk, &self.shared)?;
                let old_child_arc = inner.get_or_create_inode(old_child_disk, &self.shared)?;
                let new_child_opt =
                    new_child_disk_opt.map(|d| inner.get_or_create_inode(d, &self.shared)).transpose()?;
                (old_dir_arc, new_dir_arc, old_child_arc, new_child_opt)
            };

            // The disk inodes were found by number: if either directory was
            // removed and its number reused (a `rmdir` and a `mkdir` between the
            // caller's lookup and here), the live inode for that number is a
            // different one, and the entry must not move into the stranger.
            if old_dir_arc.lock_id != self.lock_id || new_dir_arc.lock_id != new_dir.lock_id() {
                return Err(VfsError::NoEnt);
            }

            if self.disk_ino == new_dir_disk_ino && old_name == new_name {
                return Ok(());
            }

            // Phase 2: Acquire all Lock 4 mutexes in strict canonical order.
            let mut to_lock: Vec<&Arc<Ext4Inode>> = Vec::with_capacity(4);
            to_lock.push(&old_dir_arc);
            to_lock.push(&new_dir_arc);
            to_lock.push(&old_child_arc);
            if let Some(ref nc) = new_child_opt {
                to_lock.push(nc);
            }
            let mut guards = lock_inodes_ordered(&to_lock);
            if old_dir_arc.is_detached()
                || new_dir_arc.is_detached()
                || find_guard_mut(&mut guards, &old_dir_arc).nlink == 0
                || find_guard_mut(&mut guards, &new_dir_arc).nlink == 0
            {
                return Err(VfsError::NoEnt);
            }

            let now_ts = self.shared.now();

            if flags.has_exchange() {
                let new_child_arc = new_child_opt.as_ref().expect("checked Some for EXCHANGE");
                if old_child_arc.disk_ino == new_child_arc.disk_ino {
                    return Ok(());
                }
                let outcome = {
                    let mut inner = self.shared.state.lock();
                    Exchange::run(
                        &mut inner,
                        &old_dir_arc,
                        &new_dir_arc,
                        &old_child_arc,
                        new_child_arc,
                        old_dname,
                        new_dname,
                    )?
                };
                self.take_parents_geometry(&mut guards, &old_dir_arc, &new_dir_arc);
                return outcome.apply(&mut guards, &old_child_arc, new_child_arc, &old_dir_arc, &new_dir_arc, now_ts);
            }

            // Standard overwrite / move rename. An existing target is held, not
            // removed: its entry comes out but its inode keeps its count, so its
            // data stays on disk until the source has landed at `new_name`. If
            // the move fails, the entry is put back (POSIX: a failed rename
            // leaves the target as it was); once it lands, the target loses that
            // link and, if it was the last, its inode.
            let held = match new_child_opt {
                Some(ref target) => Some(self.hold_target(&mut guards, &new_dir_arc, new_dname, target)?),
                None => None,
            };

            let old_dir_nlink_before = find_guard_mut(&mut guards, &old_dir_arc).nlink;
            // An early error (before anything moved) still reaches the held
            // target's put-back below.
            let step2 = {
                let mut inner = self.shared.state.lock();
                MoveEntry::run(
                    &mut inner,
                    &old_dir_arc,
                    &new_dir_arc,
                    &old_child_arc,
                    old_dname,
                    new_dname,
                    old_dir_nlink_before,
                )
            };
            let step2 = match step2 {
                Ok(step2) => step2,
                Err(e) => {
                    if let Some(target) = held {
                        self.put_back_target(&mut guards, &new_dir_arc, new_dname, target);
                    }
                    return Err(e);
                }
            };

            step2.apply_counts(&mut guards, &old_child_arc, &old_dir_arc, &new_dir_arc);
            if let Some(target) = held {
                match step2.moved {
                    Landed::Yes(_) => self.retire_target(&mut guards, &new_dir_arc, target, now_ts),
                    Landed::No(_) => self.put_back_target(&mut guards, &new_dir_arc, new_dname, target),
                }
            }
            self.take_parents_geometry(&mut guards, &old_dir_arc, &new_dir_arc);
            step2.stamp(&mut guards, &old_child_arc, &old_dir_arc, &new_dir_arc, now_ts)
        })())
    }

    /// The cursor is an entry's byte position in the directory's data, as
    /// Linux uses for a linear directory; the next cursor is the position
    /// plus 1. In a linear directory `ext4plus` never moves a record:
    /// removing one merges it into the record before (or zeroes its inode),
    /// and adding one takes the slack of the first record with room (which
    /// keeps its own position) or a new block at the end. So a listing
    /// resumed after removals or additions lists every entry that stayed
    /// exactly once. Two exceptions (ARCHITECTURE section 9):
    /// - a rename over an existing name, or `RENAME_EXCHANGE`, is an unlink
    ///   and a link: the name that stayed (the target) gets a new record,
    ///   which first-fit may place behind the cursor (skipped) or ahead of
    ///   it (listed again);
    /// - a hashed (htree) directory: an insert repacks a leaf block, split
    ///   or not, moving its records. `ext4plus` never makes one, so only
    ///   directories made outside Lumen (`mke2fs -d`, the Alpine image)
    ///   can be.
    ///
    /// Each call walks the directory from its start (`ReadDir` has no
    /// seek), reading the raw records a block at a time beside it for their
    /// positions and checking that both agree (inode number and name) and
    /// end together: a disagreement or a malformed record is `EIO`, logged
    /// once per directory.
    fn readdir(&self, cursor: u64, out: &mut Vec<DirEntry>, max_entries: usize) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.inode_type != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        let meta = self.meta.lock();
        if self.is_detached() {
            return Ok(());
        }
        if meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        if max_entries == 0 {
            return Ok(());
        }
        let mut inner = self.shared.state.lock();
        let disk = self.read_checked_disk_inode(&mut inner)?;
        let mut raw = LiveDirents::new(&inner.ext4, disk.clone(), inner.layout.block_size() as usize);
        let dir = Dir::open_inode(&inner.ext4, disk).map_err(map_ext4_err)?;
        let rd = dir.read_dir().map_err(map_ext4_err)?;
        let mut finished = true;
        for (idx, item) in rd.enumerate() {
            let entry = item.map_err(map_ext4_err)?;
            let live = match raw.next() {
                Ok(Some(live)) => live,
                Ok(None) => return Err(self.bad_listing(format_args!("entry {idx}: the raw records ran out first"))),
                Err(e) => return Err(self.walk_failed(e)),
            };
            if live.ino != entry.inode.get() || live.name.as_slice() != entry.file_name().as_ref() {
                return Err(self.bad_listing(format_args!(
                    "entry {idx} at {}: the raw record (inode {}) isn't ReadDir's (inode {})",
                    live.pos, live.ino, entry.inode
                )));
            }
            let pos = live.pos;
            if pos < cursor {
                continue;
            }
            // The name's bytes, UTF-8 or not (#268).
            let name = entry.file_name().as_ref().to_vec();
            let inode_type = match entry.file_type() {
                Ok(ft) => map_file_type(ft),
                Err(_) => InodeType::File,
            };
            out.push(DirEntry { ino: u64::from(entry.inode.get()), inode_type, name, next_cursor: pos + 1 });
            if out.len() >= max_entries {
                finished = false;
                break;
            }
        }
        // `ReadDir` is done: so must the raw records be.
        if finished {
            match raw.next() {
                Ok(None) => {}
                Ok(Some(live)) => {
                    return Err(self.bad_listing(format_args!(
                        "a raw record at {} (inode {}) past ReadDir's last entry",
                        live.pos, live.ino
                    )));
                }
                Err(e) => return Err(self.walk_failed(e)),
            }
        }
        Ok(())
    }

    fn truncate(&self, new_size: u64) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.inode_type == InodeType::Dir {
            return Err(VfsError::IsDir);
        }
        if self.inode_type != InodeType::File {
            return Err(VfsError::Inval);
        }
        let op = self.writable_op("truncate")?;
        if new_size > self.shared.max_file_size {
            return op.end(Err(VfsError::FBig));
        }
        op.end((|| -> Result<_, VfsError> {
            let mut meta = self.meta.lock();
            let detached = self.is_detached();
            if !detached && meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let mut pages = self.pages.lock();
            let old_size = meta.size;

            if new_size < old_size && !detached {
                // Probe before taking the quota lock, releasing Lock 6 before
                // Lock 5a. Locks 4/5 keep this inode and its cache stable.
                let tail = page::resize_tail(old_size, new_size);
                let saved_tail = if let Some(tail) = &tail {
                    let mut inner = self.shared.state.lock();
                    let disk = self.read_checked_disk_inode(&mut inner)?;
                    // Bound the probe by the disk size and tail end so zeroing
                    // never temporarily extends a sub-page file to 4096 bytes.
                    let end = disk.size_in_bytes().min((tail.index() + 1) * PAGE_SIZE as u64);
                    if end > new_size {
                        let mut probe = vec![0; (end - new_size) as usize];
                        let got = ext4_read_full(&inner.ext4, &disk, &mut probe, new_size).map_err(map_ext4_err)?;
                        probe.truncate(got);
                        probe.iter().any(|&b| b != 0).then_some(probe)
                    } else {
                        None
                    }
                } else {
                    None
                };
                let charged_tail =
                    tail.as_ref().filter(|tail| saved_tail.is_some() || pages.get(tail.index()).is_some());
                let mut shrink = || {
                    self.remove_privs_locked(&mut meta)?;
                    let mut inner = self.shared.state.lock();
                    let mut disk = self.read_checked_disk_inode(&mut inner)?;
                    // ext4plus does not zero the kept disk tail. Restore it if
                    // either the zero write or the subsequent truncate fails.
                    if let Some(probe) = &saved_tail {
                        let zeros = vec![0; probe.len()];
                        if let Err(e) = ext4_write_all(&inner.ext4, &mut disk, &zeros, new_size) {
                            if ext4_write_all(&inner.ext4, &mut disk, probe, new_size).is_err() {
                                self.log_tail_restore_failure();
                            }
                            return Err(map_ext4_err(e));
                        }
                    }
                    if let Err(e) = ext4_truncate(&inner.ext4, &mut disk, new_size) {
                        if let Some(probe) = &saved_tail {
                            let mut restore_disk = Inode::read(&inner.ext4, self.disk_inode_index()).unwrap_or(disk);
                            if ext4_write_all(&inner.ext4, &mut restore_disk, probe, new_size).is_err() {
                                self.log_tail_restore_failure();
                            }
                        }
                        return Err(map_ext4_err(e));
                    }
                    meta.blocks_512 = disk.blocks();
                    Ok(())
                };
                if let Some(tail) = charged_tail {
                    self.with_store_charge(tail.index()..tail.index() + 1, None, shrink)?;
                } else {
                    shrink()?;
                }
            } else if new_size > old_size && !detached {
                self.with_store_charge(old_size / PAGE_SIZE as u64..page::pages_in(new_size), None, || {
                    self.remove_privs_locked(&mut meta)?;
                    let mut inner = self.shared.state.lock();
                    let mut disk = self.read_checked_disk_inode(&mut inner)?;
                    ext4_truncate(&inner.ext4, &mut disk, new_size).map_err(map_ext4_err)?;
                    meta.blocks_512 = disk.blocks();
                    Ok(())
                })?;
            } else {
                self.remove_privs_locked(&mut meta)?;
            }
            // The cached pages, once the disk holds the new size.
            pages.resize(old_size, new_size);

            let now_ts = self.shared.now();
            meta.size = new_size;
            meta.times.modified(now_ts);
            if !detached {
                meta.meta_dirty = true;
            }
            Ok(())
        })())
    }

    fn set_mode(&self, mode: u16) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.writable_op("chmod")?;
        let result = self.set_mode_locked(&mut self.meta.lock(), mode);
        op.end(result)
    }

    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let creds = crate::vfs::cred::current();
        let op = self.writable_op("chown")?;
        op.end((|| -> Result<_, VfsError> {
            let mut meta = self.meta.lock();
            if !self.is_detached() && meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let mut times = meta.times;
            times.set_ctime(self.shared.now());
            let new_uid = uid.unwrap_or(meta.uid);
            let new_gid = gid.unwrap_or(meta.gid);
            // The set-id bits a chown drops, in the same hold and disk write as
            // the owner (`VfsInode::set_owner`'s contract).
            let new_mode = creds.mode_after_chown(lumen_cred::File {
                uid: meta.uid,
                gid: meta.gid,
                mode: meta.mode,
                directory: self.inode_type == InodeType::Dir,
            });
            if !self.is_detached() {
                let mut inner = self.shared.state.lock();
                let mut disk = self.read_checked_disk_inode(&mut inner)?;
                disk.set_uid(new_uid);
                disk.set_gid(new_gid);
                if new_mode != meta.mode {
                    let full_mode = (self.inode_type.to_mode_bits() as u16) | new_mode;
                    disk.set_mode(InodeMode::from_bits_retain(full_mode)).map_err(map_ext4_err)?;
                }
                times.store_ctime(&mut disk);
                disk.write(&inner.ext4).map_err(map_ext4_err)?;
            }
            meta.uid = new_uid;
            meta.gid = new_gid;
            meta.mode = new_mode;
            meta.times = times;
            Ok(())
        })())
    }

    fn set_times(&self, atime: SetTime, mtime: SetTime) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        let op = self.writable_op("utimensat")?;
        op.end((|| -> Result<_, VfsError> {
            let mut meta = self.meta.lock();
            if !self.is_detached() && meta.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            let now_ts = self.shared.now();
            // Set in memory only once the disk holds them.
            // (An omitted stamp is set to itself: unchanged, as the inode
            // already holds it truncated.)
            let mut times = meta.times;
            times.set_atime(atime.resolve(times.atime(), now_ts));
            times.set_mtime(mtime.resolve(times.mtime(), now_ts));
            times.set_ctime(now_ts);
            if !self.is_detached() {
                let mut inner = self.shared.state.lock();
                let mut disk = self.read_checked_disk_inode(&mut inner)?;
                times.store(&mut disk);
                disk.write(&inner.ext4).map_err(map_ext4_err)?;
            }
            meta.times = times;
            Ok(())
        })())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.inode_type == InodeType::Dir {
            return Err(VfsError::IsDir);
        }
        if self.inode_type != InodeType::File {
            return Err(VfsError::Inval);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.is_detached() {
            page_cache::maybe_reclaim_ext4_pages();
        }

        let meta = self.meta.lock();
        let detached = self.is_detached();
        if !detached && meta.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        // A missing page of a linked file is read from disk; every page of
        // a detached file holding data was read in when it was detached, so
        // a missing one is a hole.
        let file_size = meta.size;
        self.pages.lock().read_into(offset, buf, file_size, |index| {
            if detached { Ok(None) } else { self.load_page(index, file_size).map(Some) }
        })
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.write_locked(super::WritePos::At(offset), buf).map(|(_, n)| n)
    }

    fn append(&self, buf: &[u8]) -> Result<(u64, usize), VfsError> {
        self.write_locked(super::WritePos::Append, buf)
    }

    fn read_page(&self, page_index: u64, buf: &mut [u8; 4096]) -> Result<usize, VfsError> {
        let off = page_index.checked_mul(PAGE_SIZE as u64).ok_or(VfsError::Inval)?;
        self.read_at(off, buf)
    }

    fn write_page(&self, page_index: u64, buf: &[u8]) -> Result<(), VfsError> {
        let off = page_index.checked_mul(PAGE_SIZE as u64).ok_or(VfsError::Inval)?;
        let _ = self.write_at(off, buf)?;
        Ok(())
    }

    fn sync(&self, data_only: bool) -> Result<(), VfsError> {
        let _gate = self.shared.enter_gate()?;
        self.ensure_fresh()?;
        if self.is_detached() {
            return Ok(());
        }
        if self.shared.mounted_ro {
            if self.inode_type == InodeType::File && self.pages.lock().dirty_count() > 0 {
                return Err(VfsError::RoFs);
            }
            return Ok(());
        }
        // Errored (#349): nothing will be written again.
        if self.shared.errored() {
            return Err(VfsError::Io);
        }
        let _op = self.shared.op("fsync");
        self.flush_to_ext4(data_only)?;
        // A failed write during the flush stopped writeback (#349): nothing
        // more is written.
        if self.shared.errored() {
            return Err(VfsError::Io);
        }
        // A global sync goes through the filesystem's own `sync` (which logs
        // a block-cache failure once, not once per inode), never through
        // here: a per-inode sync (`fsync`/`fdatasync`) logs its own, once
        // per failing streak.
        match self.shared.sync_bcache() {
            Ok(()) => {
                self.shared.bcache_sync_errno.store(0, Ordering::Release);
                Ok(())
            }
            // A failed write (#349) or detected allocation corruption (#350)
            // stopped this writable mount's cache. The stop may precede the
            // latch's trip: return EIO without another warning either way.
            Err((_, BlockError::ReadOnly)) => Err(VfsError::Io),
            Err((e, cause)) => {
                if self.shared.bcache_sync_errno.swap(e.to_errno(), Ordering::AcqRel) != e.to_errno() {
                    warn!(target: "vfs", "fsync: ext4 {:?} inode {}: block cache: {cause}", self.shared.dev, self.disk_ino);
                }
                Err(e)
            }
        }
    }

    fn with_locks_mut(&self, f: &mut dyn FnMut(&mut AdvisoryLocks)) -> Result<(), VfsError> {
        let mut meta = self.meta.lock();
        self.ensure_fresh()?;
        f(&mut meta.locks);
        Ok(())
    }

    fn pollable(&self) -> Option<&dyn lumen_vfs::Pollable> {
        self.fifo.as_deref().map(|f| f as &dyn lumen_vfs::Pollable)
    }

    /// For `vfs::mmap_page`.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }
}

/// If `inode` belongs to an `ext4` volume, return its per-volume [`SnapGate`].
pub(crate) fn snap_gate_of(inode: &dyn VfsInode) -> Option<Arc<SnapGate>> {
    inode.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).map(|e| Arc::clone(e.snap_gate()))
}

/// Test seams for the ktests below: a block cache that counts and injects
/// faults, and mount, remount and image helpers.
#[cfg(feature = "ktest")]
pub(crate) mod ktest_util {
    use alloc::collections::BTreeMap;
    use alloc::sync::Arc;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

    use lumen_bcache::{BlockCache, BlockError};
    use lumen_vfs::{DevId, FileSystem, VfsInode};

    use super::{BlockCacheBackend, Ext4FileSystem, LatchableCache, NewInode};
    use crate::sync::SleepMutex;
    use crate::vfs::{KernelVfsTables, MemBlkDev};

    /// The `errors=remount-ro` line (#349) for the volume `0:minor` whose
    /// `op` met a failed device write (`I/O error`, as the ktests' devices
    /// fail), as the kernel log holds it.
    pub fn remount_ro_line(op: &str, minor: u32) -> alloc::string::String {
        alloc::format!(
            "ERROR vfs: ext4 {:?}: {op} failed writing to the device (block device I/O error); the volume is \
             read-only until reboot (errors=remount-ro); run e2fsck -f",
            DevId::makedev(0, minor)
        )
    }

    /// A block cache over an in-memory device that counts reads and writes
    /// and fails them on request: one write by its number, two, three, or
    /// every write from one on (each counted from the `arm_write*` call that
    /// set it, which disarms the others; any of them may land on the device
    /// and still fail, `failed_writes_land`), every read or write, syncs, or
    /// reads of a range (after some of them passed).
    ///
    /// A failed write, `ext4plus`'s through `BcacheIo::write` or one of the
    /// adapter's raw `write_at`s, fails at once with `Err(Io)` (before the
    /// block cache, unless `failed_writes_land`), and is never retried here
    /// (#331). Two things make it unlike a real device's error:
    /// - Under the real [`BlockCache`] a `write_at` only dirties a cached
    ///   block; the device's error comes later, from `sync` or from the
    ///   eviction that writes the block back (to whichever `read_at` or
    ///   `write_at` missed and needed its slot). Besides its `ReadOnly` and
    ///   `OutOfRange` refusals, a `write_at` fails at once only on a miss
    ///   (a failed eviction of another block, a failed
    ///   pre-read, every slot pinned) or on a block pinned at that moment.
    ///   Here any write fails by its number, a cache hit as well, so the
    ///   faults reach steps the real path can fail only under cache
    ///   pressure.
    /// - What the operation then reports is partly `ext4plus`'s doing: it
    ///   retries a failed range free block by block, so a failed write can
    ///   come back as `Ok`. Allocation errors propagate since #350, but
    ///   counts or bits can still be left wrong (ARCHITECTURE section 9,
    ///   "Write errors an operation doesn't see";
    ///   `ext4_unlink_whose_failed_write_ext4plus_retried_returns_eio`,
    ///   `ext4_a_failed_write_in_a_block_allocation_preserves_eio`).
    pub struct FaultCache {
        /// One-shot audit-worker trip just before resuming cache writeback (#660).
        pub audit_trip_before_resume: crate::sync::SpinLock<alloc::sync::Weak<Ext4FileSystem>>,
        inner: SleepMutex<BlockCache<MemBlkDev>>,
        pub(in crate::vfs) dev: MemBlkDev,
        /// Optional raw bytes captured just before an injected read error.
        pub read_failure_snapshot: SleepMutex<Option<(u64, [u8; 128])>>,
        /// When armed, retain the first successful cache write at each offset.
        /// Later writes cannot hide an inode created with a temporary identity.
        pub first_writes: SleepMutex<Option<BTreeMap<u64, Vec<u8>>>>,
        pub reads: AtomicUsize,
        pub writes: AtomicUsize,
        /// `sync` calls, failed ones included.
        pub syncs: AtomicUsize,
        /// A write or sync this seam failed, reported as the device's: for
        /// `first_failure` (with the cache's own below) and `faulted`.
        injected: AtomicBool,
        /// `stop_writeback_on_failure` was asked: an injected failure stops
        /// the cache's writeback below, as a device's failure would.
        stop_on_failure: AtomicBool,
        /// Up to three writes to fail by their numbers (counting from the
        /// `arm_write*` call), each once (`arm_write`, `arm_write_pair`,
        /// `arm_write_triple`); 0 for none.
        fail_write_at: [AtomicUsize; 3],
        /// Every write the armed faults fail (by number, or from one on)
        /// lands before it fails (`failed_writes_land`, after an
        /// `arm_write*` call, which resets it): a device that wrote the
        /// block but reported an error. This kernel's block cache never
        /// lands a failed write of one block; the states this leads to are
        /// real all the same (a `delete_file` or a directory's truncate
        /// failing after the entry went).
        failed_write_lands: AtomicBool,
        /// Fail every write from this number on (`arm_write_from`); 0 for
        /// none.
        fail_write_from: AtomicUsize,
        /// After that write fails, fail every read until cleared.
        pub reads_fail_after_write_fault: AtomicBool,
        /// After that write fails, fail every read of the range set by
        /// `fail_reads_in` until cleared.
        pub range_reads_fail_after_write_fault: AtomicBool,
        /// How many failed writes leave reads alone before
        /// `reads_fail_after_write_fault` and
        /// `range_reads_fail_after_write_fault` take effect
        /// (`reads_fail_from_fault`); 0 by default. It changes what those two
        /// flags do until `clear`.
        quiet_faults: AtomicUsize,
        pub fail_reads: AtomicBool,
        pub fail_writes: AtomicBool,
        /// Fail only `sync` (written blocks stay in the cache, dirty).
        pub fail_syncs: AtomicBool,
        /// Fail every write into the cache with no device write failing (as
        /// a failed pre-read or a full cache does): not counted as the
        /// device's, so it leaves the volume writable (#349).
        pub fail_writes_uncounted: AtomicBool,
        /// Fail the next `fail_range_reads` reads overlapping `[lo, hi)`,
        /// once `range_skip` more of them have passed (counted only while
        /// some range failures are pending: a skip set with none waits for
        /// `range_reads_fail_after_write_fault` to arm them).
        range_lo: AtomicU64,
        range_hi: AtomicU64,
        fail_range_reads: AtomicUsize,
        range_skip: AtomicUsize,
        /// After a write fault, reads of `[zero_lo, zero_hi)` return zeros
        /// there (`zero_reads_in_after_write_fault`), as a block gone bad
        /// would, until cleared.
        zero_lo: AtomicU64,
        zero_hi: AtomicU64,
        zero_after_write_fault: AtomicBool,
        zeroing: AtomicBool,
    }

    impl FaultCache {
        /// After the next write fault, reads overlapping `[lo, hi)` read
        /// zeros there, until `clear`.
        pub fn zero_reads_in_after_write_fault(&self, lo: u64, hi: u64) {
            self.zero_lo.store(lo, Ordering::Release);
            self.zero_hi.store(hi, Ordering::Release);
            self.zero_after_write_fault.store(true, Ordering::Release);
        }

        /// Fail write number `nth` from now (0: none).
        pub fn arm_write(&self, nth: usize) {
            self.arm_writes([nth, 0, 0], 0);
        }

        /// Fail writes number `first` and `second` from now.
        pub fn arm_write_pair(&self, first: usize, second: usize) {
            self.arm_writes([first, second, 0], 0);
        }

        /// Fail writes number `first`, `second` and `third` from now.
        pub fn arm_write_triple(&self, first: usize, second: usize, third: usize) {
            self.arm_writes([first, second, third], 0);
        }

        /// Fail every write from number `from` on, counting from now.
        pub fn arm_write_from(&self, from: usize) {
            self.arm_writes([0, 0, 0], from);
        }

        /// The writes the last `arm_write*` call armed land, then report an
        /// error.
        pub fn failed_writes_land(&self) {
            self.failed_write_lands.store(true, Ordering::Release);
        }

        fn arm_writes(&self, at: [usize; 3], from: usize) {
            self.writes.store(0, Ordering::Release);
            self.failed_write_lands.store(false, Ordering::Release);
            for (slot, nth) in self.fail_write_at.iter().zip(at) {
                slot.store(nth, Ordering::Release);
            }
            self.fail_write_from.store(from, Ordering::Release);
        }

        pub fn fail_reads_in(&self, lo: u64, hi: u64, count: usize) {
            self.fail_reads_in_after(lo, hi, 0, count);
        }

        /// Start the reads failing after a write fault (the two
        /// `*_after_write_fault` flags) only at the `nth` failed write, not
        /// the first, until `clear`.
        pub fn reads_fail_from_fault(&self, nth: usize) {
            self.quiet_faults.store(nth.saturating_sub(1), Ordering::Release);
        }

        /// Reads still allowed before the range's persistent failure (#350).
        pub fn range_skip_left(&self) -> usize {
            self.range_skip.load(Ordering::Acquire)
        }

        /// How many of the range's reads are still to fail.
        pub fn range_reads_left(&self) -> usize {
            self.fail_range_reads.load(Ordering::Acquire)
        }

        /// [`Self::fail_reads_in`] once `skip` reads of the range passed;
        /// those are counted only while range failures are pending, so with
        /// `count` 0 the skip starts once a write fault arms them
        /// (`range_reads_fail_after_write_fault`).
        pub fn fail_reads_in_after(&self, lo: u64, hi: u64, skip: usize, count: usize) {
            self.range_lo.store(lo, Ordering::Release);
            self.range_hi.store(hi, Ordering::Release);
            self.range_skip.store(skip, Ordering::Release);
            self.fail_range_reads.store(count, Ordering::Release);
        }

        pub fn clear(&self) {
            for slot in &self.fail_write_at {
                slot.store(0, Ordering::Release);
            }
            self.failed_write_lands.store(false, Ordering::Release);
            self.range_skip.store(0, Ordering::Release);
            self.quiet_faults.store(0, Ordering::Release);
            self.fail_write_from.store(0, Ordering::Release);
            self.reads_fail_after_write_fault.store(false, Ordering::Release);
            self.range_reads_fail_after_write_fault.store(false, Ordering::Release);
            self.fail_reads.store(false, Ordering::Release);
            self.fail_writes.store(false, Ordering::Release);
            self.fail_syncs.store(false, Ordering::Release);
            self.fail_writes_uncounted.store(false, Ordering::Release);
            self.dev.fail_device_writes(false);
            self.fail_range_reads.store(0, Ordering::Release);
            self.zero_after_write_fault.store(false, Ordering::Release);
            self.zeroing.store(false, Ordering::Release);
        }
    }

    /// How many times unlink or rmdir judged a child zeroed by `delete_file`
    /// (its directory unreadable after a failed unlink), for a ktest's reach
    /// guard.
    pub static ZEROED_ARM: AtomicUsize = AtomicUsize::new(0);

    /// How many times unlink or rmdir forgot a child whose blocks
    /// `delete_file` already freed, not yet zeroed (its directory unreadable
    /// after a failed unlink; #330), for a ktest's reach guard.
    pub static FREED_BLOCKS_ARM: AtomicUsize = AtomicUsize::new(0);

    /// How many times unlink or rmdir kept a child live because whether its
    /// blocks were freed couldn't be told (`log_undecided`), for a ktest's
    /// reach guard.
    pub static UNDECIDED_ARM: AtomicUsize = AtomicUsize::new(0);

    /// Take one from `counter` if it is above 0; whether it was.
    fn take_one(counter: &AtomicUsize) -> bool {
        counter.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1)).is_ok()
    }

    impl BlockCacheBackend for FaultCache {
        fn total_bytes(&self) -> u64 {
            self.inner.lock().total_bytes()
        }

        fn read_at(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), BlockError> {
            self.reads.fetch_add(1, Ordering::AcqRel);
            if self.fail_reads.load(Ordering::Acquire) {
                return Err(BlockError::Io);
            }
            let end = byte_off + dst.len() as u64;
            if byte_off < self.range_hi.load(Ordering::Acquire) && end > self.range_lo.load(Ordering::Acquire) {
                let armed = self.fail_range_reads.load(Ordering::Acquire) > 0;
                let skipped = armed && take_one(&self.range_skip);
                if !skipped && take_one(&self.fail_range_reads) {
                    if let Some((offset, bytes)) = self.read_failure_snapshot.lock().as_mut() {
                        self.inner.lock().read_at(*offset, bytes)?;
                    }
                    return Err(BlockError::Io);
                }
            }
            self.inner.lock().read_at(byte_off, dst)?;
            if self.zeroing.load(Ordering::Acquire) {
                let lo = self.zero_lo.load(Ordering::Acquire).max(byte_off);
                let hi = self.zero_hi.load(Ordering::Acquire).min(end);
                if lo < hi {
                    dst[(lo - byte_off) as usize..(hi - byte_off) as usize].fill(0);
                }
            }
            Ok(())
        }

        fn write_at(&self, byte_off: u64, src: &[u8]) -> Result<(), BlockError> {
            if self.fail_writes.load(Ordering::Acquire) {
                self.inject_failure();
                return Err(BlockError::Io);
            }
            if self.fail_writes_uncounted.load(Ordering::Acquire) {
                // A write into the cache refused with no device write
                // failing (a pre-read's or a full cache's failure).
                return Err(BlockError::Io);
            }
            let n = self.writes.fetch_add(1, Ordering::AcqRel) + 1;
            let from = self.fail_write_from.load(Ordering::Acquire);
            if self.fail_write_at.iter().any(|slot| slot.load(Ordering::Acquire) == n) || (from != 0 && n >= from) {
                if self.failed_write_lands.load(Ordering::Acquire) {
                    // The write is on the device; only its report fails.
                    let _ = self.inner.lock().write_at(byte_off, src);
                }
                let quiet = take_one(&self.quiet_faults);
                if !quiet && self.reads_fail_after_write_fault.load(Ordering::Acquire) {
                    self.fail_reads.store(true, Ordering::Release);
                }
                if !quiet && self.range_reads_fail_after_write_fault.load(Ordering::Acquire) {
                    self.fail_range_reads.store(usize::MAX, Ordering::Release);
                }
                if self.zero_after_write_fault.load(Ordering::Acquire) {
                    self.zeroing.store(true, Ordering::Release);
                }
                self.inject_failure();
                return Err(BlockError::Io);
            }
            self.inner.lock().write_at(byte_off, src)?;
            if let Some(writes) = self.first_writes.lock().as_mut() {
                writes.entry(byte_off).or_insert_with(|| src.to_vec());
            }
            Ok(())
        }

        fn sync(&self) -> Result<(), BlockError> {
            self.syncs.fetch_add(1, Ordering::AcqRel);
            if self.fail_writes.load(Ordering::Acquire) || self.fail_syncs.load(Ordering::Acquire) {
                self.inject_failure();
                return Err(BlockError::Io);
            }
            self.inner.lock().sync()
        }
    }

    impl LatchableCache for FaultCache {
        fn freeze(&self) {
            self.inner.lock().freeze();
        }

        fn stop_writeback(&self) {
            self.inner.lock().stop_writeback();
        }

        fn first_failure(&self) -> Option<BlockError> {
            if self.injected.load(Ordering::Acquire) {
                return Some(BlockError::Io);
            }
            self.inner.lock().first_failure()
        }

        fn stop_writeback_on_failure(&self) {
            self.stop_on_failure.store(true, Ordering::Release);
            self.inner.lock().stop_writeback_on_failure();
        }

        fn has_pinned_slots(&self) -> bool {
            self.inner.lock().has_pinned_slots()
        }

        fn invalidate_all(&self) -> Result<(), BlockError> {
            self.inner.lock().invalidate_all()
        }

        fn resume_writeback(&self) -> Result<(), BlockError> {
            let volume = core::mem::take(&mut *self.audit_trip_before_resume.lock()).upgrade();
            if let Some(volume) = volume {
                volume.trip_device("audit");
            }
            self.injected.store(false, Ordering::Release);
            self.inner.lock().resume_writeback()
        }
    }

    impl FaultCache {
        /// A write or sync this seam fails: a device failure, recorded, and
        /// stopping the cache's writeback below when asked.
        fn inject_failure(&self) {
            self.injected.store(true, Ordering::Release);
            if self.stop_on_failure.load(Ordering::Acquire) {
                self.inner.lock().stop_writeback();
            }
        }

        /// Whether the volume froze the cache (`errors=remount-ro`, #349).
        pub fn frozen(&self) -> bool {
            self.inner.lock().is_frozen()
        }

        /// Whether this seam failed a device write (a write or sync it
        /// failed, reported as the device's).
        pub fn faulted(&self) -> bool {
            self.injected.load(Ordering::Acquire)
        }

        /// The device's bytes as they are, under the block cache.
        pub fn dev_bytes(&self) -> Vec<u8> {
            self.dev.bytes()
        }
    }

    /// A writable mount of an image over a [`FaultCache`], with VFS tables
    /// of its own that have it at `/`.
    pub struct Mnt {
        pub cache: Arc<FaultCache>,
        pub fs: Arc<Ext4FileSystem>,
        pub root: Arc<dyn VfsInode>,
        pub tables: KernelVfsTables,
    }

    pub fn mount(img: Vec<u8>, minor: u32) -> Result<Mnt, &'static str> {
        let dev = MemBlkDev::new(img, false);
        let cache = Arc::new(FaultCache {
            audit_trip_before_resume: crate::sync::SpinLock::new(alloc::sync::Weak::new()),
            inner: SleepMutex::new(BlockCache::new(dev.clone(), 64).map_err(|_| "bcache")?),
            dev,
            read_failure_snapshot: SleepMutex::new(None),
            first_writes: SleepMutex::new(None),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            syncs: AtomicUsize::new(0),
            injected: AtomicBool::new(false),
            stop_on_failure: AtomicBool::new(false),
            fail_write_at: [const { AtomicUsize::new(0) }; 3],
            failed_write_lands: AtomicBool::new(false),
            fail_write_from: AtomicUsize::new(0),
            reads_fail_after_write_fault: AtomicBool::new(false),
            quiet_faults: AtomicUsize::new(0),
            range_reads_fail_after_write_fault: AtomicBool::new(false),
            fail_reads: AtomicBool::new(false),
            fail_writes: AtomicBool::new(false),
            fail_syncs: AtomicBool::new(false),
            fail_writes_uncounted: AtomicBool::new(false),
            range_lo: AtomicU64::new(0),
            range_hi: AtomicU64::new(0),
            fail_range_reads: AtomicUsize::new(0),
            range_skip: AtomicUsize::new(0),
            zero_lo: AtomicU64::new(0),
            zero_hi: AtomicU64::new(0),
            zero_after_write_fault: AtomicBool::new(false),
            zeroing: AtomicBool::new(false),
        });
        let backend: Arc<dyn LatchableCache> = Arc::clone(&cache) as Arc<dyn LatchableCache>;
        let fs = Ext4FileSystem::mount(backend, DevId::makedev(0, minor), false).map_err(|_| "ext4 mount")?;
        let root = fs.root_inode();
        let tables = KernelVfsTables::new(crate::vfs::cred::permission, crate::vfs::cred::new_inode);
        tables.mount_root(Arc::clone(&fs) as Arc<dyn FileSystem>).map_err(|_| "mount_root")?;
        Ok(Mnt { cache, fs, root, tables })
    }

    /// The device's bytes after writing the block cache back; for a cache
    /// whose writeback `errors=remount-ro` stopped (#349), what it holds
    /// (thawed for the write-back, then stopped again): what the volume
    /// reads.
    pub fn image(m: &Mnt) -> Result<Vec<u8>, &'static str> {
        {
            let inner = m.cache.inner.lock();
            let (frozen, stopped) = (inner.is_frozen(), inner.writeback_stopped());
            if stopped {
                inner.thaw();
                let synced = inner.sync();
                if frozen {
                    inner.freeze();
                } else {
                    inner.stop_writeback();
                }
                synced.map_err(|_| "stopped cache sync")?;
                drop(inner);
                return Ok(m.dev_bytes());
            }
        }
        m.cache.sync().map_err(|_| "cache sync")?;
        Ok(m.dev_bytes())
    }

    /// The last write-type operation's own result, as the sweeps check its
    /// state: `Ok` where `res` is the `EIO` [`WriteOp::end`] put in place
    /// of its `Ok` (the volume errored while it ran, #349).
    pub fn own_result(fs: &Ext4FileSystem, res: Result<(), lumen_vfs::VfsError>) -> Result<(), lumen_vfs::VfsError> {
        if res == Err(lumen_vfs::VfsError::Io) && fs.shared.ok_turned_eio.load(Ordering::SeqCst) { Ok(()) } else { res }
    }

    /// After a write fault, the volume went read-only (`errors=remount-ro`,
    /// #349): errored, its cache frozen, a create refused (`EROFS`). What
    /// the fault sweeps check in place of writing on after the failure.
    pub fn went_read_only(m: &Mnt) -> bool {
        m.fs.errored()
            && m.fs.read_only()
            && m.cache.frozen()
            && m.root.create(b"after-the-fault", NewInode::root(0o644)).err() == Some(lumen_vfs::VfsError::RoFs)
    }

    /// After a sweep's fault: whether a write failed, so the volume went
    /// read-only ([`went_read_only`]). The leg then writes nothing more,
    /// its checks of the failed operation's own outcome done. `false` when
    /// the fault fell past the operation's writes: the leg goes on as
    /// before. Stricter than [`went_read_only`]: a fault with the volume
    /// still writable is an error.
    pub fn read_only_after(m: &Mnt) -> Result<bool, &'static str> {
        if !m.fs.errored() {
            // No device write failed: the fault fell past the operation's
            // writes (a failed one errors the volume, even under an `Ok`).
            return if m.cache.faulted() { Err("a write failed, but the volume is writable") } else { Ok(false) };
        }
        if went_read_only(m) { Ok(true) } else { Err("errored after a fault, but not read-only") }
    }

    impl Mnt {
        /// The device's bytes as they are, under the block cache.
        pub fn dev_bytes(&self) -> Vec<u8> {
            self.cache.dev_bytes()
        }
    }

    /// A fresh read-only mount of `img`.
    pub fn mount_ro_image(img: Vec<u8>, minor: u32) -> Result<Arc<Ext4FileSystem>, &'static str> {
        let dev = MemBlkDev::new(img, true);
        let bcache: Arc<dyn LatchableCache> =
            Arc::new(SleepMutex::new(BlockCache::new(dev, 32).map_err(|_| "ro bcache")?));
        Ext4FileSystem::mount(bcache, DevId::makedev(0, minor), true).map_err(|_| "ro mount")
    }

    /// Fixed-buffer in-memory [`lumen_bcache::BlockDevice`] that performs zero
    /// heap allocations during `read_sectors`, `write_sectors`, and `flush`
    /// (for the post-commit no-allocation ktest, #658).
    pub struct NoAllocMemDevice {
        data: SleepMutex<Vec<u8>>,
        info: lumen_bcache::BlockInfo,
    }

    impl NoAllocMemDevice {
        pub fn new(bytes: Vec<u8>) -> Self {
            let sector_count = (bytes.len() / 512) as u64;
            Self {
                data: SleepMutex::new(bytes),
                info: lumen_bcache::BlockInfo {
                    sector_size: 512,
                    sector_count,
                    read_only: false,
                    flush_supported: true,
                },
            }
        }
    }

    impl lumen_bcache::BlockDevice for NoAllocMemDevice {
        fn info(&self) -> lumen_bcache::BlockInfo {
            self.info
        }

        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
            let off = (lba as usize).checked_mul(512).ok_or(BlockError::OutOfRange)?;
            let end = off.checked_add(buf.len()).ok_or(BlockError::OutOfRange)?;
            let data = self.data.lock();
            if end > data.len() {
                return Err(BlockError::OutOfRange);
            }
            buf.copy_from_slice(&data[off..end]);
            Ok(())
        }

        fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
            let off = (lba as usize).checked_mul(512).ok_or(BlockError::OutOfRange)?;
            let end = off.checked_add(buf.len()).ok_or(BlockError::OutOfRange)?;
            let mut data = self.data.lock();
            if end > data.len() {
                return Err(BlockError::OutOfRange);
            }
            data[off..end].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&self) -> Result<(), BlockError> {
            Ok(())
        }
    }

    /// Block-device wrapper over any [`lumen_bcache::BlockDevice`] that can fail
    /// reads overlapping a chosen 4 KiB block or fail the Nth write after arming
    /// (#658).
    pub struct FaultBlockDevice {
        inner: Arc<dyn lumen_bcache::BlockDevice>,
        fail_read_block: AtomicU64,
        fail_write_on: AtomicUsize,
        writes: AtomicUsize,
    }

    impl FaultBlockDevice {
        pub fn new(inner: Arc<dyn lumen_bcache::BlockDevice>) -> Self {
            Self {
                inner,
                fail_read_block: AtomicU64::new(u64::MAX),
                fail_write_on: AtomicUsize::new(0),
                writes: AtomicUsize::new(0),
            }
        }

        pub fn fail_read_block(&self, blk: u64) {
            self.fail_read_block.store(blk, Ordering::Release);
        }

        pub fn fail_write_on(&self, nth: usize) {
            self.writes.store(0, Ordering::Release);
            self.fail_write_on.store(nth, Ordering::Release);
        }

        pub fn clear(&self) {
            self.fail_read_block.store(u64::MAX, Ordering::Release);
            self.fail_write_on.store(0, Ordering::Release);
        }
    }

    impl lumen_bcache::BlockDevice for FaultBlockDevice {
        fn info(&self) -> lumen_bcache::BlockInfo {
            self.inner.info()
        }

        fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
            let target = self.fail_read_block.load(Ordering::Acquire);
            if target != u64::MAX {
                let sec_per_blk = lumen_snap::SECTORS_PER_BLOCK;
                let lo = target * sec_per_blk;
                let hi = lo + sec_per_blk;
                let req_hi = lba + (buf.len() / 512) as u64;
                if lba < hi && req_hi > lo {
                    return Err(BlockError::Io);
                }
            }
            self.inner.read_sectors(lba, buf)
        }

        fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
            let target = self.fail_write_on.load(Ordering::Acquire);
            if target != 0 {
                let n = self.writes.fetch_add(1, Ordering::AcqRel) + 1;
                if n == target {
                    return Err(BlockError::Io);
                }
            }
            self.inner.write_sectors(lba, buf)
        }

        fn flush(&self) -> Result<(), BlockError> {
            self.inner.flush()
        }
    }

    /// Snapshot-backed ext4 mount fixture for N1/N2 ktests (#658).
    pub struct SnapExt4 {
        pub base: Arc<lumen_bcache::MemBlockDevice>,
        pub store: Arc<lumen_bcache::MemBlockDevice>,
        pub snap: Arc<crate::blk::SnapDevice>,
        pub fs: Arc<Ext4FileSystem>,
        pub root: Arc<dyn VfsInode>,
    }

    /// Mounted `(snap, fs, root)` tuple returned by [`snap_ext4_on`].
    pub type SnapMount = (Arc<crate::blk::SnapDevice>, Arc<Ext4FileSystem>, Arc<dyn VfsInode>);

    /// Open a pre-formatted `(base, store)` pair through [`crate::blk::SnapDevice`],
    /// wrap the `cache_cap`-slot [`BlockCache`] via `wrap`, mount ext4 at
    /// `DevId::makedev(0, minor)`, and optionally mark the base superblock (#658).
    pub fn snap_ext4_on<C: BlockCacheBackend + LatchableCache + 'static>(
        base: Arc<dyn lumen_bcache::BlockDevice>,
        store: Arc<dyn lumen_bcache::BlockDevice>,
        cache_cap: usize,
        wrap: impl FnOnce(BlockCache<Arc<dyn lumen_bcache::BlockDevice>>) -> Arc<C>,
        minor: u32,
        mark_base: bool,
    ) -> Result<SnapMount, &'static str> {
        let (snap, _) = crate::blk::SnapDevice::open_and_recover(base, store).map_err(|_| "open snap")?;
        let cache =
            BlockCache::new(snap.clone() as Arc<dyn lumen_bcache::BlockDevice>, cache_cap).map_err(|_| "bcache")?;
        let fs = Ext4FileSystem::mount_with_snap(wrap(cache), DevId::makedev(0, minor), false, Some(snap.clone()))
            .map_err(|_| "mount_with_snap")?;
        if mark_base {
            fs.update_base_marker(Some(snap.store_id())).map_err(|_| "mark base")?;
        }
        let root = fs.root_inode();
        Ok((snap, fs, root))
    }

    /// Format a minimal ext4 volume + snapshot store, open it through
    /// [`crate::blk::SnapDevice`], mount ext4 over a `cache_cap`-slot cache,
    /// and optionally mark the base superblock (`mark_base`).
    pub fn snap_ext4(
        store_id_byte: u8,
        pool_blocks: u64,
        cache_cap: usize,
        minor: u32,
        mark_base: bool,
    ) -> Result<SnapExt4, &'static str> {
        use lumen_bcache::{BlockDevice, MemBlockDevice};

        let img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
        base.seed(0, &img);
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + pool_blocks;
        let store = Arc::new(MemBlockDevice::new(512, store_blocks * lumen_snap::SECTORS_PER_BLOCK));
        lumen_snap::format_store(&*store, [store_id_byte; 16], 0).map_err(|_| "format store")?;

        let (snap, fs, root) = snap_ext4_on(
            base.clone() as Arc<dyn BlockDevice>,
            store.clone() as Arc<dyn BlockDevice>,
            cache_cap,
            |c| Arc::new(SleepMutex::new(c)),
            minor,
            mark_base,
        )?;
        Ok(SnapExt4 { base, store, snap, fs, root })
    }

    /// Pre-snapshot fixtures for [`trip_store_full`].
    pub struct StoreFullFixtures {
        pub big: Arc<dyn VfsInode>,
        pub hi: Arc<dyn VfsInode>,
    }

    /// Create pre-snapshot fixtures (`big` with `pool_blocks` pages + filler
    /// inodes returning the last one `hi`) so [`trip_store_full`] can fill the
    /// pool via in-place `fdatasync` writes and trip `StoreFull` on a metadata
    /// eviction with zero failed-create rollbacks or page-writeback warnings.
    pub fn prepare_store_full_fixtures(
        fs: &Ext4FileSystem,
        pool_blocks: usize,
    ) -> Result<StoreFullFixtures, &'static str> {
        let root = fs.root_inode();
        let big = root.create(b"big", NewInode::root(0o644)).map_err(|_| "create big")?;
        big.write_at(0, &vec![0x11u8; pool_blocks * super::PAGE_SIZE]).map_err(|_| "write big")?;
        let mut hi = big.clone();
        for i in 0..6u32 {
            let name = alloc::format!("p{i}");
            hi = root.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create p")?;
        }
        fs.sync().map_err(|_| "sync store_full fixtures")?;
        Ok(StoreFullFixtures { big, hi })
    }

    /// Fill `pool_blocks` cleanly through `fixtures.big` and trip
    /// `TripCause::StoreFull` via metadata eviction on `fs`.
    pub fn trip_store_full(
        fs: &Ext4FileSystem,
        snap: &crate::blk::SnapDevice,
        fixtures: &StoreFullFixtures,
        pool_blocks: usize,
    ) -> Result<(), &'static str> {
        let page = [0x22u8; super::PAGE_SIZE];
        for p in 0..pool_blocks as u64 {
            if snap.status().free_blocks == 0 {
                break;
            }
            fixtures.big.write_at(p * super::PAGE_SIZE as u64, &page).map_err(|_| "fill big")?;
            fixtures.big.sync(true).map_err(|_| "fdatasync big")?;
        }
        if snap.status().free_blocks != 0 {
            return Err("pool not filled");
        }
        let root = fs.root_inode();
        let _ = fixtures.big.truncate(0);
        if !fs.errored() {
            let _ = fixtures.hi.set_mode(0o600);
        }
        if !fs.errored() {
            let _ = root.set_mode(0o755);
        }
        if fs.trip_cause() != Some(super::TripCause::StoreFull) || !fs.read_only() {
            return Err("StoreFull did not trip");
        }
        Ok(())
    }

    /// A fresh read-only mount of what `m` has written so far.
    pub fn remount_ro(m: &Mnt, minor: u32) -> Result<Arc<Ext4FileSystem>, &'static str> {
        mount_ro_image(image(m)?, minor)
    }

    pub fn free_inodes(fs: &Ext4FileSystem) -> u32 {
        fs.shared.state.lock().ext4.superblock().free_inodes_count()
    }

    pub fn free_blocks(fs: &Ext4FileSystem) -> u64 {
        fs.shared.state.lock().ext4.superblock().free_blocks_count()
    }

    /// Where inode `ino` is on `fs`'s device.
    pub fn inode_offset(fs: &Ext4FileSystem, ino: u32) -> Result<u64, &'static str> {
        let inner = fs.shared.state.lock();
        inner.layout.inode_disk_offset(&inner.bcache, ino).map_err(|_| "inode offset")
    }

    /// The on-disk inode's size as read through the block cache. This is
    /// the cache image, not evidence that the inode reached the device.
    pub fn disk_inode_size(fs: &Ext4FileSystem, ino: u32) -> Result<u64, &'static str> {
        let inner = fs.shared.state.lock();
        let ino = core::num::NonZeroU32::new(ino).ok_or("zero ino")?;
        super::Inode::read(&inner.ext4, ino).map(|i| i.size_in_bytes()).map_err(|_| "disk inode")
    }

    /// Where group 0's block bitmap is on `fs`'s device.
    pub fn block_bitmap_offset(fs: &Ext4FileSystem) -> Result<u64, &'static str> {
        let inner = fs.shared.state.lock();
        let block = inner.layout.group_block(&inner.bcache, 0, super::BG_BLOCK_BITMAP).map_err(|_| "descriptor")?;
        inner.layout.block_byte(block).map_err(|_| "bitmap block")
    }

    /// [`counts_4k`]: an image's block accounting, as stored.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub struct Counts {
        /// The bits set in the block bitmap.
        pub bits: u32,
        /// The superblock's free-block count.
        pub sb: u64,
        /// Group 0's free-block count.
        pub bg: u64,
    }

    /// On an image of `build_minimal_ext4_image_blocks` (4 KiB blocks, one
    /// group, the superblock at 1024, 64-byte descriptors in block 1), with
    /// its block bitmap at byte `bitmap`: its [`Counts`].
    pub fn counts_4k(img: &[u8], bitmap: u64) -> Counts {
        let u16_at = |at: usize| u64::from(u16::from_le_bytes([img[at], img[at + 1]]));
        let u32_at = |at: usize| u64::from(u32::from_le_bytes([img[at], img[at + 1], img[at + 2], img[at + 3]]));
        let bitmap = bitmap as usize; // a block of a 1 MiB image
        let bits = img[bitmap..bitmap + 4096].iter().map(|b| b.count_ones()).sum();
        let sb = u32_at(1024 + 0x0c) | (u32_at(1024 + 0x158) << 32);
        let bg = u16_at(4096 + 0x0c) | (u16_at(4096 + 0x2c) << 16);
        Counts { bits, sb, bg }
    }

    /// Inode `ino`'s `(i_mode, i_links_count)` as stored, read raw (a zeroed
    /// inode doesn't parse).
    pub fn raw_mode_and_links(fs: &Ext4FileSystem, ino: u32) -> Result<(u16, u16), &'static str> {
        let off = inode_offset(fs, ino)?;
        let inner = fs.shared.state.lock();
        let mut raw = [0u8; 0x1c];
        inner.bcache.read_at(off, &mut raw).map_err(|_| "inode read")?;
        Ok((u16::from_le_bytes([raw[0], raw[1]]), u16::from_le_bytes([raw[0x1a], raw[0x1b]])))
    }

    /// Whether `inode`'s inode is still allocated on `fs`: a mode and a
    /// link, as stored ([`raw_mode_and_links`]).
    pub fn still_allocated(fs: &Ext4FileSystem, inode: &Arc<dyn VfsInode>) -> Result<bool, &'static str> {
        let (mode, links) = raw_mode_and_links(fs, u32::try_from(inode.ino()).map_err(|_| "ino")?)?;
        Ok(mode != 0 && links > 0)
    }

    /// Inode `ino`'s creation time as `ext4plus` reads it, `None` if the
    /// inode is too small for `i_crtime`.
    pub fn crtime(fs: &Ext4FileSystem, ino: u64) -> Result<Option<lumen_vfs::Timespec>, &'static str> {
        let ino = u32::try_from(ino).ok().and_then(core::num::NonZeroU32::new).ok_or("inode number")?;
        let inner = fs.shared.state.lock();
        let disk = super::Inode::read(&inner.ext4, ino).map_err(|_| "inode read")?;
        Ok(disk.crtime().map(lumen_vfs::ext4::time_from_disk))
    }

    /// The ext4 inode behind `inode`.
    pub fn ext4_inode(inode: &Arc<dyn VfsInode>) -> Result<&super::Ext4Inode, &'static str> {
        inode.as_any().and_then(|a| a.downcast_ref::<super::Ext4Inode>()).ok_or("not an ext4 inode")
    }

    pub fn read_all(inode: &Arc<dyn VfsInode>) -> Result<Vec<u8>, &'static str> {
        crate::vfs::read_all_inode(inode).map_err(|_| "read")
    }

    pub fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) | 1).collect()
    }

    use crate::vfs::{write_u16le as w16, write_u32le as w32};

    /// [`build_1k_blockmap_image`]'s block size and inode size; its inode
    /// table starts at block 5.
    pub const BS: usize = 1024;
    pub const ISZ: usize = 256;
    /// Where an on-disk inode's `i_block` and `i_extra_isize` are.
    pub const I_BLOCK: usize = super::I_BLOCK_OFFSET as usize;
    pub const I_EXTRA_ISIZE: usize = 0x80;

    /// Where inode `ino` starts in a [`build_1k_blockmap_image`].
    pub fn inode_off(ino: u64) -> usize {
        5 * BS + (ino as usize - 1) * ISZ
    }

    /// Set the clock `fs` stamps times with (`None`: the wall clock).
    pub fn set_clock(fs: &Ext4FileSystem, now: Option<lumen_vfs::Timespec>) {
        *fs.shared.clock.lock() = now;
    }

    /// An `e2fsck`-clean 160 KiB ext4 image (made by
    /// `tools/ext4-unsigned-hash-image.py`, which says what it holds) whose
    /// superblock has [`super::EXT2_FLAGS_UNSIGNED_HASH`] and `dir_index`, and whose htree
    /// directory `/d` files three names with bytes of 0x80 or above in leaves
    /// their signed hashes don't lead to (#308).
    pub static UNSIGNED_HASH_IMAGE: &[u8] = include_bytes!("testdata/unsigned-hash.ext4");
    /// [`UNSIGNED_HASH_IMAGE`]'s names with bytes of 0x80 or above, each with
    /// its file's contents.
    pub const UNSIGNED_HASH_NAMES: [(&[u8], &[u8]); 3] =
        [("é-utf8".as_bytes(), b"x"), (b"\xff\xfe-odd", b"y"), (b"\x80\x81\x82\x83\x84", b"z")];

    /// Three 110-byte names whose unsigned hashes lead to leaf 1 of
    /// [`UNSIGNED_HASH_IMAGE`]'s `/d` (block 93, 200 bytes free) and whose
    /// signed hashes don't (e2fsprogs' `dx_hash -h 4` and `-h 1` with the
    /// image's seed): created there, the second splits that leaf.
    pub fn unsigned_hash_split_names() -> [Vec<u8>; 3] {
        [8, 9, 14].map(|n| alloc::format!("{}-split-{n:03}", "é".repeat(50)).into_bytes())
    }

    /// An `e2fsck`-clean ext4 image with 1 KiB blocks and no `extents`
    /// feature, so files are block-mapped and `ext4plus` writes at most one
    /// 1 KiB block per `write_at` call. 32 inodes; the root directory in
    /// block 13.
    pub fn build_1k_blockmap_image(total: usize) -> Vec<u8> {
        const BS: usize = 1024;
        const IPG: u32 = 32;
        const ISZ: usize = 256;
        const RES: u32 = 10;
        let mut img = vec![0u8; total * BS];
        let used: u32 = 13; // blocks 1..=13: superblock, BGDT, bitmaps, inode table, root dir
        let free = total as u32 - 1 - used;
        let sb = &mut img[1024..2048];
        w32(sb, 0x00, IPG);
        w32(sb, 0x04, total as u32);
        w32(sb, 0x0c, free);
        w32(sb, 0x10, IPG - RES);
        w32(sb, 0x14, 1); // first data block
        w32(sb, 0x18, 0); // 1 KiB blocks
        w32(sb, 0x1c, 0);
        w32(sb, 0x20, 8192);
        w32(sb, 0x24, 8192);
        w32(sb, 0x28, IPG);
        w16(sb, 0x36, u16::MAX);
        w16(sb, 0x38, 0xef53);
        w16(sb, 0x3a, 1);
        w16(sb, 0x3c, 1);
        w32(sb, 0x4c, 1);
        w32(sb, 0x54, RES + 1);
        w16(sb, 0x58, ISZ as u16);
        w32(sb, 0x60, 0x2); // filetype only: no extents
        w32(sb, 0x64, 0x3 | 0x40); // sparse_super, large_file, extra_isize
        sb[0x68..0x78].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        w16(sb, 0x15c, 32);
        w16(sb, 0x15e, 32);
        let bgd = &mut img[2 * BS..2 * BS + 32];
        w32(bgd, 0x00, 3);
        w32(bgd, 0x04, 4);
        w32(bgd, 0x08, 5);
        w16(bgd, 0x0c, free as u16);
        w16(bgd, 0x0e, (IPG - RES) as u16);
        w16(bgd, 0x10, 1);
        let bmap = &mut img[3 * BS..4 * BS];
        bmap[0] = 0xff;
        bmap[1] = 0x1f;
        for bit in (total - 1)..BS * 8 {
            bmap[bit / 8] |= 1 << (bit % 8);
        }
        let imap = &mut img[4 * BS..5 * BS];
        imap[0] = 0xff;
        imap[1] = 0x03;
        imap[(IPG as usize) / 8..].fill(0xff);
        let off = 5 * BS + ISZ; // inode 2, the root
        let r = &mut img[off..off + ISZ];
        w16(r, 0x00, 0o040755);
        w32(r, 0x04, BS as u32);
        w16(r, 0x1a, 2);
        w32(r, 0x1c, (BS / 512) as u32);
        w32(r, 0x28, 13);
        w16(r, 0x80, 32);
        let d = &mut img[13 * BS..14 * BS];
        w32(d, 0, 2);
        w16(d, 4, 12);
        d[6] = 1;
        d[7] = 2;
        d[8] = b'.';
        w32(d, 12, 2);
        w16(d, 16, (BS - 12) as u16);
        d[18] = 2;
        d[19] = 2;
        d[20..22].copy_from_slice(b"..");
        img
    }

    /// `build_minimal_ext4_image_blocks` (4 KiB blocks, extents): its root
    /// directory's block, for read faults.
    pub const ROOT_DIR_BLOCK_4K: u64 = 6;
}

crate::ktest!(
    fn ext4_writeback_completes_short_block_writes() {
        // 1 KiB block-mapped files: `ext4plus` writes one block per call, so a
        // page needs four. Every byte of a two-page file and of a long
        // symlink target must reach the disk.
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(build_1k_blockmap_image(512), 200)?;
        let f = m.root.create(b"pages.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        let data = pattern(2 * PAGE_SIZE + 300, 7);
        kassert_eq!(f.write_at(0, &data).map_err(|_| "write")?, data.len());
        f.sync(false).map_err(|_| "sync")?;
        let target: alloc::string::String = core::iter::repeat_n('t', 2000).collect();
        m.root.symlink(b"long", target.as_bytes(), NewInode::root(0o777)).map_err(|_| "symlink")?;
        let ro = remount_ro(&m, 201)?;
        let got = read_all(&ro.root_inode().lookup(b"pages.bin").map_err(|_| "ro lookup")?)?;
        kassert_eq!(got, data);
        let link = ro.root_inode().lookup(b"long").map_err(|_| "ro lookup long")?;
        kassert_eq!(link.readlink().map_err(|_| "readlink")?, target.into_bytes());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_rename_over_frees_the_target_when_its_temporary_name_is_taken() {
        // The replaced target is freed through a temporary `.lumen-rename-<ino>`
        // entry. A user file already holding that name, or the rename landing
        // on it, must not stop the free (the inode would leak until e2fsck).
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(build_1k_blockmap_image(512), 205)?;
        let mut kept = alloc::vec::Vec::new();

        // A bystander file takes the target's first temporary name.
        let target = m.root.create(b"t", NewInode::root(0o644)).map_err(|_| "create t")?;
        target.write_at(0, b"old").map_err(|_| "write t")?;
        let name = alloc::format!(".lumen-rename-{}", target.ino());
        let bystander = m.root.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create bystander")?;
        bystander.write_at(0, b"mine").map_err(|_| "write bystander")?;
        kept.push((name, b"mine".to_vec()));
        let s = m.root.create(b"s", NewInode::root(0o644)).map_err(|_| "create s")?;
        s.write_at(0, b"new").map_err(|_| "write s")?;
        // Outside the VFS's inode cache a dropped inode's dirty pages go
        // with it, so each file is written back before its handle drops.
        for f in [&target, &bystander, &s] {
            f.sync(false).map_err(|_| "sync file")?;
        }
        drop((target, bystander, s));
        let free = free_inodes(&m.fs);
        m.root.rename(b"s", &m.root, b"t", RenameFlags(0)).map_err(|_| "rename s over t")?;
        kassert_eq!(free_inodes(&m.fs), free + 1);
        kept.push(("t".into(), b"new".to_vec()));

        // The rename's own destination is the target's temporary name. In
        // a directory of its own: the freed target's number is reused, and
        // its temporary name would be the bystander's above.
        let d = m.root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir d")?;
        let a = d.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
        let own = alloc::format!(".lumen-rename-{}", a.ino());
        drop(a);
        d.rename(b"a", &d, own.as_bytes(), RenameFlags(0)).map_err(|_| "rename a")?;
        let b = d.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
        b.write_at(0, b"bee").map_err(|_| "write b")?;
        b.sync(false).map_err(|_| "sync b")?;
        drop(b);
        let free = free_inodes(&m.fs);
        d.rename(b"b", &d, own.as_bytes(), RenameFlags(0)).map_err(|_| "rename b over own")?;
        kassert_eq!(free_inodes(&m.fs), free + 1);
        drop(d);

        m.fs.sync().map_err(|_| "sync")?;
        let ro = remount_ro(&m, 206)?;
        kassert_eq!(free_inodes(&ro), free_inodes(&m.fs));
        for (name, data) in kept {
            let got = read_all(&ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?)?;
            kassert_eq!(got, data);
        }
        let ro_d = ro.root_inode().lookup(b"d").map_err(|_| "ro lookup d")?;
        kassert_eq!(read_all(&ro_d.lookup(own.as_bytes()).map_err(|_| "ro lookup own")?)?, b"bee".to_vec());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_st_blocks_counts_written_data_not_holes() {
        // `st_blocks` is allocated storage. Extending a file leaves a hole,
        // which counts nothing before writeback or after; written but not
        // yet written-back pages count as the blocks they will take.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image(), 207)?;
        let f = m.root.create(b"sparse", NewInode::root(0o644)).map_err(|_| "create")?;
        let blocks = |f: &Arc<dyn VfsInode>| f.stat().map(|s| s.blocks).map_err(|_| "stat");
        f.truncate(1 << 30).map_err(|_| "truncate")?;
        kassert_eq!(blocks(&f)?, 0);
        f.write_at(0, b"x").map_err(|_| "write")?;
        kassert_eq!(blocks(&f)?, (PAGE_SIZE / 512) as u64);
        f.sync(false).map_err(|_| "sync")?;
        let after = blocks(&f)?;
        kassert!(after > 0 && after <= 64);
        let ro = remount_ro(&m, 208)?;
        let ro_blocks = ro.root_inode().lookup(b"sparse").map_err(|_| "ro")?.stat().map_err(|_| "ro stat")?.blocks;
        kassert_eq!(after, ro_blocks);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
fn ktest_unlink_device(with_xattr: bool) -> crate::ktest::TestResult {
    // A device node keeps its device number in `i_block` (Linux and
    // mke2fs -d make them; the adapter can't). Here its "device number"
    // is the block holding another file's data: unlinking the node must
    // free its inode and nothing else.
    use self::ktest_util::*;
    use crate::{kassert, kassert_eq};
    let m = mount(build_1k_blockmap_image(512), 202)?;
    let keep = m.root.create(b"keep.bin", NewInode::root(0o644)).map_err(|_| "create keep")?;
    let data = pattern(BS, 3);
    kassert_eq!(keep.write_at(0, &data).map_err(|_| "write keep")?, data.len());
    keep.sync(false).map_err(|_| "sync keep")?;
    let dev = m.root.create(b"null", NewInode::root(0o644)).map_err(|_| "create node")?;
    if with_xattr {
        // Allocate the future external xattr block through the ordinary
        // allocator, then import its pointer in i_file_acl below.
        dev.write_at(0, &[0; BS]).map_err(|_| "allocate xattr block")?;
        dev.sync(false).map_err(|_| "sync xattr block")?;
    }
    let (keep_ino, dev_ino) = (keep.ino(), dev.ino());
    drop((keep, dev));
    m.fs.sync().map_err(|_| "fs sync")?;
    let mut img = image(&m)?;
    drop(m);
    let keep_block = u32::from_le_bytes(img[inode_off(keep_ino) + I_BLOCK..][..4].try_into().unwrap());
    kassert!(keep_block != 0);
    if with_xattr {
        let off = inode_off(dev_ino);
        let block = u32::from_le_bytes(img[off + I_BLOCK..][..4].try_into().unwrap());
        kassert!(block != 0 && block != keep_block);
        kassert_eq!(u32::from_le_bytes(img[off + 0x1c..][..4].try_into().unwrap()), 2);
        img[off + 0x04..off + 0x08].fill(0); // size: special inode has no file data
        img[off + 0x68..off + 0x6c].copy_from_slice(&block.to_le_bytes());
        img[1024 + 0x5c] |= 8; // EXT_ATTR compatible feature
        let attr = &mut img[block as usize * BS..][..BS];
        attr.fill(0);
        attr[..4].copy_from_slice(&0xea020000u32.to_le_bytes());
        attr[4..8].copy_from_slice(&1u32.to_le_bytes()); // reference count
        attr[8..12].copy_from_slice(&1u32.to_le_bytes()); // blocks
        attr[32] = 4; // name length
        attr[33] = 1; // user namespace: user.test = x
        attr[34..36].copy_from_slice(&1020u16.to_le_bytes());
        attr[40..44].copy_from_slice(&1u32.to_le_bytes());
        let hash = b"test".iter().fold(0u32, |h, &b| h.rotate_left(5) ^ u32::from(b)).rotate_left(16) ^ 0x78;
        attr[44..48].copy_from_slice(&hash.to_le_bytes());
        attr[48..52].copy_from_slice(b"test");
        attr[1020] = b'x';
    }
    let d = &mut img[inode_off(dev_ino)..][..ISZ];
    d[0..2].copy_from_slice(&0o020666u16.to_le_bytes());
    d[I_BLOCK..I_BLOCK + 4].copy_from_slice(&keep_block.to_le_bytes());

    let m = mount(img, 203)?;
    let (inodes, blocks) = (free_inodes(&m.fs), free_blocks(&m.fs));
    m.root.unlink(b"null").map_err(|_| "unlink node")?;
    kassert_eq!(free_inodes(&m.fs), inodes + 1);
    kassert_eq!(free_blocks(&m.fs), blocks);
    let ro = remount_ro(&m, 204)?;
    kassert_eq!(free_blocks(&ro), blocks);
    kassert_eq!(read_all(&ro.root_inode().lookup(b"keep.bin").map_err(|_| "ro lookup")?)?, data);
    Ok(())
}

crate::ktest!(
    fn ext4_unlinking_a_device_node_frees_no_blocks() {
        ktest_unlink_device(false)
    }
);

crate::ktest!(
    fn ext4_unlinking_a_device_with_xattr_preserves_foreign_blocks() {
        // i_blocks includes the external xattr block. It must not make the
        // device number into a data block pointer. Xattr reclamation itself
        // is outside this check (ext4plus delete_file does not reclaim it).
        ktest_unlink_device(true)
    }
);

crate::ktest!(
    fn ext4_device_nodes_report_their_device_numbers() {
        // `mke2fs -d` and Linux keep a device's number in `i_block`: the old
        // 16-bit encoding in `i_block[0]`, or (when that is 0) the new 32-bit
        // one in `i_block[1]` (#292). The adapter can't make device nodes, so
        // regular files are turned into them on the image. A file with data
        // and a directory have block numbers there, and no device number.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(build_1k_blockmap_image(128), 205)?;
        let mut inos = Vec::new();
        for name in ["null", "wide", "sda1", "plain"] {
            inos.push(m.root.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create")?.ino());
        }
        let plain = m.root.lookup(b"plain").map_err(|_| "lookup plain")?;
        plain.write_at(0, b"x").map_err(|_| "write plain")?;
        plain.sync(false).map_err(|_| "sync plain")?;
        drop(plain);
        m.fs.sync().map_err(|_| "fs sync")?;
        let mut img = image(&m)?;
        drop(m);
        kassert!(img[inode_off(inos[3]) + I_BLOCK..][..4] != [0; 4]);
        // `new_encode_dev(259, 300)`: a minor past 255 and a major past 255.
        let wide: u32 = (300 & 0xff) | (259 << 8) | ((300 & !0xff) << 12);
        for (ino, mode, i_block0, i_block1) in
            [(inos[0], 0o020666u16, 0x0103u32, 0u32), (inos[1], 0o020600, 0, wide), (inos[2], 0o060660, 0x0801, 0)]
        {
            let d = &mut img[inode_off(ino)..][..ISZ];
            d[0..2].copy_from_slice(&mode.to_le_bytes());
            d[I_BLOCK..I_BLOCK + 4].copy_from_slice(&i_block0.to_le_bytes());
            d[I_BLOCK + 4..I_BLOCK + 8].copy_from_slice(&i_block1.to_le_bytes());
        }

        let expect = [
            ("null", InodeType::CharDevice, DevId::makedev(1, 3)),
            ("wide", InodeType::CharDevice, DevId::makedev(259, 300)),
            ("sda1", InodeType::BlockDevice, DevId::makedev(8, 1)),
            ("plain", InodeType::File, DevId::default()),
        ];
        let m = mount(img.clone(), 206)?;
        kassert_eq!(m.root.stat().map_err(|_| "root stat")?.rdev, DevId::default());
        for (name, ty, rdev) in expect {
            let st = m.root.lookup(name.as_bytes()).map_err(|_| "lookup")?.stat().map_err(|_| "stat")?;
            kassert_eq!(st.inode_type, ty);
            kassert_eq!(st.rdev, rdev);
        }
        let ro = mount_ro_image(img, 207)?;
        kassert_eq!(ro.root_inode().stat().map_err(|_| "ro root stat")?.rdev, DevId::default());
        for (name, _, rdev) in expect {
            let st = ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?.stat().map_err(|_| "ro stat")?;
            kassert_eq!(st.rdev, rdev);
        }
        // Unlinking the last link zeroes `i_block` on disk and frees the
        // inode; a node still held keeps the number it was loaded with.
        let held = m.root.lookup(b"null").map_err(|_| "lookup null")?;
        m.root.unlink(b"null").map_err(|_| "unlink null")?;
        let st = held.stat().map_err(|_| "stat held")?;
        kassert_eq!(st.nlink, 0);
        kassert_eq!(st.rdev, DevId::makedev(1, 3));
        kassert!(m.root.lookup(b"null").is_err());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_times_before_1970_and_past_2038_survive_a_remount() {
        // `set_times` (`utimensat`) and the metadata flush both store a time
        // as Linux does (a signed 32-bit second, two epoch bits, nanoseconds),
        // and memory keeps what the disk holds (#294).
        use self::ktest_util::*;
        use crate::kassert_eq;
        use lumen_vfs::ext4::{TIME_MAX_EXTRA, TIME_MIN};
        let ts = |sec: i64, nsec: i64| Timespec { sec, nsec };
        let times = |i: &Arc<dyn VfsInode>| i.stat().map(|st| (st.atime, st.mtime)).map_err(|_| "stat");
        let m = mount(build_1k_blockmap_image(128), 208)?;
        // A file per case: (atime, mtime) asked for, and what an inode holds
        // of it if not that.
        let cases = [
            ("a", (ts(-946_771_200, 123_456_789), ts(-1, 999_999_999)), None),
            ("b", (ts(0, 1), ts(-1, 0)), None),
            ("c", (ts(0x2_0000_0005, 42), ts(0x0_8000_0000, 7)), None),
            ("d", (ts(-(1 << 40), 5), ts(1 << 40, 5)), Some((ts(TIME_MIN, 0), ts(TIME_MAX_EXTRA, 0)))),
            ("e", (ts(TIME_MIN, 9), ts(TIME_MAX_EXTRA, 9)), None),
        ];
        for (name, (atime, mtime), held) in cases {
            let f = m.root.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create")?;
            f.set_times(SetTime::Set(atime), SetTime::Set(mtime)).map_err(|_| "set_times")?;
            kassert_eq!(times(&f)?, held.unwrap_or((atime, mtime)));
        }
        let ro = remount_ro(&m, 209)?;
        for (name, (atime, mtime), held) in cases {
            let back = ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?;
            kassert_eq!(times(&back)?, held.unwrap_or((atime, mtime)));
        }

        // The metadata flush rewrites every time from memory: after a write,
        // the write's mtime and ctime and the atime set before it; after a
        // link (ctime alone), the atime and mtime set before it.
        let f = m.root.lookup(b"a").map_err(|_| "lookup")?;
        let atime = ts(-2_000_000_000, 500);
        f.set_times(SetTime::Set(atime), SetTime::Omit).map_err(|_| "set atime")?;
        f.write_at(0, b"x").map_err(|_| "write")?;
        f.sync(false).map_err(|_| "sync")?;
        let g = m.root.lookup(b"c").map_err(|_| "lookup c")?;
        let (g_atime, g_mtime) = (ts(0x2_8000_0001, 3), ts(-1_234_567_890, 999_999_999));
        g.set_times(SetTime::Set(g_atime), SetTime::Set(g_mtime)).map_err(|_| "set c")?;
        m.root.link(b"c2", &g).map_err(|_| "link")?;
        m.fs.sync().map_err(|_| "fs sync")?;
        let ro = remount_ro(&m, 210)?;
        for (name, file) in [("a", &f), ("c", &g)] {
            let before = file.stat().map_err(|_| "stat")?;
            let after =
                ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?.stat().map_err(|_| "ro stat")?;
            kassert_eq!((after.atime, after.mtime, after.ctime), (before.atime, before.mtime, before.ctime));
        }
        kassert_eq!(f.stat().map_err(|_| "stat a")?.atime, atime);
        kassert_eq!(times(&g)?, (g_atime, g_mtime));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_set_times_omits_and_nows_each_stamp_alone() {
        // `utimensat`'s `UTIME_OMIT` keeps its stamp and `UTIME_NOW` takes
        // the filesystem's clock, each for its own stamp (#302's
        // `SetTime::resolve`), in memory and on disk: the two stamps apart,
        // and each clock reading apart from both.
        use self::ktest_util::*;
        use crate::kassert_eq;
        let ts = |sec: i64, nsec: i64| Timespec { sec, nsec };
        let times = |i: &Arc<dyn VfsInode>| i.stat().map(|st| (st.atime, st.mtime)).map_err(|_| "stat");
        let m = mount(build_1k_blockmap_image(128), 182)?;
        let f = m.root.create(b"t", NewInode::root(0o644)).map_err(|_| "create")?;
        let (atime, mtime) = (ts(-946_771_200, 123_456_789), ts(0x2_0000_0005, 42));
        f.set_times(SetTime::Set(atime), SetTime::Set(mtime)).map_err(|_| "set")?;
        let (now1, now2) = (ts(1_700_000_000, 111), ts(1_800_000_000, 222));
        set_clock(&m.fs, Some(now1));
        let omit_now = f.set_times(SetTime::Omit, SetTime::Now);
        let after_first = times(&f);
        set_clock(&m.fs, Some(now2));
        let now_omit = f.set_times(SetTime::Now, SetTime::Omit);
        set_clock(&m.fs, None);
        kassert_eq!((omit_now, now_omit), (Ok(()), Ok(())));
        kassert_eq!(after_first?, (atime, now1));
        kassert_eq!(times(&f)?, (now2, now1));
        let ro = remount_ro(&m, 183)?;
        let back = ro.root_inode().lookup(b"t").map_err(|_| "ro lookup")?;
        kassert_eq!(times(&back)?, (now2, now1));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_times_follow_the_extra_fields_an_inode_has() {
        // `i_extra_isize` decides which times have their extra field, as
        // `ext4plus` reads them (`i_ctime_extra` from 8, `i_mtime_extra` from
        // 12, `i_atime_extra` from 16; 0 is none, where Linux would take it as
        // 32). A time without one holds whole signed 32-bit seconds (1901 to
        // 2038): memory keeps that too, not nanoseconds or an epoch the disk
        // can't hold (#294).
        use self::ktest_util::*;
        use crate::kassert_eq;
        use lumen_vfs::ext4::{TIME_MIN, truncate_time};
        let ts = |sec: i64, nsec: i64| Timespec { sec, nsec };
        // Each `i_extra_isize`, twice: a file per case.
        let cases = [(ts(-5, 7), ts(0x2_0000_0005, 42)), (ts(TIME_MIN - 1, 0), ts(1_700_000_000, 999))];
        let sizes = [0u16, 8, 12, 16];
        let name = |extra_isize: u16, k: usize| alloc::format!("x{extra_isize}-{k}");
        let m = mount(build_1k_blockmap_image(128), 211)?;
        let mut inos = Vec::new();
        for extra_isize in sizes {
            for k in 0..cases.len() {
                inos.push((
                    extra_isize,
                    m.root.create(name(extra_isize, k).as_bytes(), NewInode::root(0o644)).map_err(|_| "create")?.ino(),
                ));
            }
        }
        m.fs.sync().map_err(|_| "fs sync")?;
        let mut img = image(&m)?;
        drop(m);
        for (extra_isize, ino) in inos {
            img[inode_off(ino) + I_EXTRA_ISIZE..][..2].copy_from_slice(&extra_isize.to_le_bytes());
        }

        let m = mount(img, 212)?;
        // A clock with nanoseconds, for the times the adapter stamps.
        set_clock(&m.fs, Some(ts(1_800_000_000, 123_456_789)));
        let mut set = Vec::new();
        for extra_isize in sizes {
            let (ex_c, ex_m, ex_a) = (extra_isize >= 8, extra_isize >= 12, extra_isize >= 16);
            for (k, (atime, mtime)) in cases.into_iter().enumerate() {
                let f = m.root.lookup(name(extra_isize, k).as_bytes()).map_err(|_| "lookup")?;
                f.set_times(SetTime::Set(atime), SetTime::Set(mtime)).map_err(|_| "set_times")?;
                let st = f.stat().map_err(|_| "stat")?;
                kassert_eq!((st.atime, st.mtime), (truncate_time(atime, ex_a), truncate_time(mtime, ex_m)));
                kassert_eq!(st.ctime.nsec != 0, ex_c);
                set.push((name(extra_isize, k), f));
            }
        }
        let ro = remount_ro(&m, 213)?;
        for (name, inode) in &set {
            let st = inode.stat().map_err(|_| "stat")?;
            let back =
                ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?.stat().map_err(|_| "ro stat")?;
            kassert_eq!((back.atime, back.mtime, back.ctime), (st.atime, st.mtime, st.ctime));
        }

        // A write sets mtime and ctime in memory only: as the inode will hold
        // them, so the flush changes nothing `stat` shows.
        for extra_isize in sizes {
            let f = m.root.lookup(name(extra_isize, 0).as_bytes()).map_err(|_| "lookup")?;
            f.write_at(0, b"x").map_err(|_| "write")?;
            let written = f.stat().map_err(|_| "stat written")?;
            kassert_eq!(written.mtime.nsec != 0, extra_isize >= 12);
            kassert_eq!(written.ctime.nsec != 0, extra_isize >= 8);
            f.sync(false).map_err(|_| "sync")?;
            let synced = f.stat().map_err(|_| "stat synced")?;
            kassert_eq!((synced.atime, synced.mtime, synced.ctime), (written.atime, written.mtime, written.ctime));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_each_operation_that_sets_a_time_puts_it_on_disk() {
        // Every other operation that sets a time, each on its own inode at its
        // own clock reading, on inodes without the extra time fields
        // (`i_extra_isize` 0, as `ext4plus` reads it). Memory holds the time in
        // whole seconds, and a remount shows what memory held. chmod and chown
        // write the inode at once; truncate, link and the directory
        // operations go through the metadata flush (#294).
        use self::ktest_util::*;
        use crate::kassert_eq;
        let files = ["chmod", "chown", "truncate", "link"];
        let dirs = ["create", "rename", "unlink", "mkdir", "rmdir", "symlink"];
        let m = mount(build_1k_blockmap_image(128), 216)?;
        let mut inos = Vec::new();
        for name in files {
            inos.push(m.root.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create")?.ino());
        }
        for name in dirs {
            inos.push(m.root.mkdir(name.as_bytes(), NewInode::root(0o755)).map_err(|_| "mkdir")?.ino());
        }
        // What the rename, unlink and rmdir steps take away.
        m.root.lookup(b"rename").and_then(|d| d.create(b"c", NewInode::root(0o644))).map_err(|_| "create rename/c")?;
        m.root.lookup(b"unlink").and_then(|d| d.create(b"c", NewInode::root(0o644))).map_err(|_| "create unlink/c")?;
        m.root.lookup(b"rmdir").and_then(|d| d.mkdir(b"sub", NewInode::root(0o755))).map_err(|_| "mkdir rmdir/sub")?;
        m.fs.sync().map_err(|_| "fs sync")?;
        let mut img = image(&m)?;
        drop(m);
        for ino in inos {
            img[inode_off(ino) + I_EXTRA_ISIZE..][..2].copy_from_slice(&0u16.to_le_bytes());
        }

        // Each step on the inode it is named after, and whether it changes
        // that inode's mtime as well as its ctime.
        type Step<'a> = &'a dyn Fn(&Arc<dyn VfsInode>) -> Result<(), VfsError>;
        let m = mount(img, 217)?;
        let steps: [(&str, bool, Step<'_>); 10] = [
            ("chmod", false, &|i| i.set_mode(0o600)),
            ("chown", false, &|i| i.set_owner(Some(1), Some(1))),
            ("truncate", true, &|i| i.truncate(3)),
            ("link", false, &|i| m.root.link(b"linked", i)),
            ("create", true, &|d| d.create(b"c", NewInode::root(0o644)).map(drop)),
            ("rename", true, &|d| d.rename(b"c", d, b"c2", RenameFlags(0))),
            ("unlink", true, &|d| d.unlink(b"c")),
            ("mkdir", true, &|d| d.mkdir(b"sub", NewInode::root(0o755)).map(drop)),
            ("rmdir", true, &|d| d.rmdir(b"sub")),
            ("symlink", true, &|d| d.symlink(b"s", b"c", NewInode::root(0o777)).map(drop)),
        ];
        let mut done = Vec::new();
        let mut wrong: Vec<&str> = Vec::new();
        for (k, (name, sets_mtime, step)) in steps.into_iter().enumerate() {
            let now = Timespec { sec: 1_800_000_000 + 10 * k as i64, nsec: 123_456_789 };
            set_clock(&m.fs, Some(now));
            let inode = m.root.lookup(name.as_bytes()).map_err(|_| "lookup")?;
            step(&inode).map_err(|_| "step")?;
            let st = inode.stat().map_err(|_| "stat")?;
            let held = Timespec { sec: now.sec, nsec: 0 };
            if st.ctime != held || (sets_mtime && st.mtime != held) {
                wrong.push(name);
            }
            done.push((name, inode));
        }
        kassert_eq!(wrong, Vec::<&str>::new());

        m.fs.sync().map_err(|_| "fs sync")?;
        let ro = remount_ro(&m, 218)?;
        let mut lost: Vec<&str> = Vec::new();
        for (name, inode) in &done {
            let st = inode.stat().map_err(|_| "stat")?;
            let back =
                ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?.stat().map_err(|_| "ro stat")?;
            if (back.atime, back.mtime, back.ctime) != (st.atime, st.mtime, st.ctime) {
                lost.push(name);
            }
        }
        kassert_eq!(lost, Vec::<&str>::new());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_namespace_operations_set_their_childrens_ctime() {
        // The test above checks the parents; this one the children: a moved
        // or renamed file or directory (renamed in its parent, or moved to
        // another), both sides of an exchange between parents, an inode
        // that keeps a link after an unlink, and a rename's target that keeps
        // one. Each operation runs at its own clock reading, and each child
        // holds that reading as its ctime, in memory and after a remount.
        // The parents' counts, on disk and in memory, are then what their
        // directories call for (the directory renamed in its parent puts the
        // parent's count back).
        use self::ktest_util::*;
        use crate::kassert_eq;
        let at = |k: i64| Timespec { sec: 1_800_000_000 + 10 * k, nsec: 0 };
        let m = mount(build_1k_blockmap_image(128), 280)?;
        set_clock(&m.fs, Some(at(0)));
        let d = m.root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir d")?;
        let u = m.root.create(b"u", NewInode::root(0o644)).map_err(|_| "create u")?;
        m.root.link(b"u2", &u).map_err(|_| "link u2")?;
        let mv = m.root.create(b"mv", NewInode::root(0o644)).map_err(|_| "create mv")?;
        let rn = m.root.create(b"rn", NewInode::root(0o644)).map_err(|_| "create rn")?;
        let md = m.root.mkdir(b"md", NewInode::root(0o755)).map_err(|_| "mkdir md")?;
        let rd = m.root.mkdir(b"rd", NewInode::root(0o755)).map_err(|_| "mkdir rd")?;
        let x = m.root.create(b"x", NewInode::root(0o644)).map_err(|_| "create x")?;
        let y = d.mkdir(b"y", NewInode::root(0o755)).map_err(|_| "mkdir d/y")?;
        let t = m.root.create(b"t", NewInode::root(0o644)).map_err(|_| "create t")?;
        m.root.link(b"t2", &t).map_err(|_| "link t2")?;
        let o = m.root.create(b"o", NewInode::root(0o644)).map_err(|_| "create o")?;

        // Each step, and the children it stamps with the paths they end at.
        type Step<'a> = &'a dyn Fn() -> Result<(), VfsError>;
        type Children<'a> = &'a [(&'a Arc<dyn VfsInode>, &'a [&'a [u8]])];
        let steps: [(&str, Step<'_>, Children<'_>); 7] = [
            ("unlink", &|| m.root.unlink(b"u2"), &[(&u, &[b"u"])]),
            ("move", &|| m.root.rename(b"mv", &d, b"mv", RenameFlags(0)), &[(&mv, &[b"d", b"mv"])]),
            ("rename", &|| m.root.rename(b"rn", &m.root, b"rn2", RenameFlags(0)), &[(&rn, &[b"rn2"])]),
            ("dir move", &|| m.root.rename(b"md", &d, b"md", RenameFlags(0)), &[(&md, &[b"d", b"md"])]),
            (
                "exchange",
                &|| m.root.rename(b"x", &d, b"y", RenameFlags(RenameFlags::EXCHANGE)),
                &[(&x, &[b"d", b"y"]), (&y, &[b"x"])],
            ),
            ("over", &|| m.root.rename(b"o", &m.root, b"t", RenameFlags(0)), &[(&o, &[b"t"]), (&t, &[b"t2"])]),
            // Last: no later step resyncs the root's count from the disk.
            ("dir rename", &|| m.root.rename(b"rd", &m.root, b"rd2", RenameFlags(0)), &[(&rd, &[b"rd2"])]),
        ];
        let mut wrong: Vec<&str> = Vec::new();
        for (k, (name, step, children)) in steps.iter().enumerate() {
            let now = at(k as i64 + 1);
            set_clock(&m.fs, Some(now));
            step().map_err(|_| "step")?;
            for (child, _) in children.iter() {
                if child.stat().map_err(|_| "stat")?.ctime != now {
                    wrong.push(name);
                }
            }
        }
        kassert_eq!(wrong, Vec::<&str>::new());

        m.fs.sync().map_err(|_| "fs sync")?;
        let ro = remount_ro(&m, 281)?;
        let mut lost: Vec<&str> = Vec::new();
        for (k, (name, _, children)) in steps.iter().enumerate() {
            for (child, path) in children.iter() {
                let mut node = ro.root_inode();
                for part in path.iter() {
                    node = node.lookup(part).map_err(|_| "ro lookup")?;
                }
                kassert_eq!(node.ino(), child.ino());
                if node.stat().map_err(|_| "ro stat")?.ctime != at(k as i64 + 1) {
                    lost.push(name);
                }
            }
        }
        kassert_eq!(lost, Vec::<&str>::new());
        // Each parent's count: 2 plus a link per directory in it (of the
        // names that could be one), on disk and in memory.
        let root_names: &[&[u8]] = &[b"d", b"x", b"rd2", b"lost+found"];
        let d_names: &[&[u8]] = &[b"md", b"y", b"mv"];
        for (dir, path, names) in [(&m.root, &[][..], root_names), (&d, &[&b"d"[..]][..], d_names)] {
            let mut node = ro.root_inode();
            for part in path.iter() {
                node = node.lookup(part).map_err(|_| "ro lookup")?;
            }
            let subdirs = names.iter().filter(|n| node.lookup(n).is_ok_and(|i| i.inode_type() == InodeType::Dir));
            let expected = 2 + subdirs.count() as u32;
            kassert_eq!(node.stat().map_err(|_| "ro stat")?.nlink, expected);
            kassert_eq!(dir.stat().map_err(|_| "stat")?.nlink, expected);
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_files_made_past_2038_keep_their_times() {
        // `ext4plus`'s `create_inode` sets a new inode's atime, mtime and
        // ctime before its `i_extra_isize`, so only their low 32 bits land: a
        // file made in 2040 would read as 1903. The adapter sets them again,
        // epoch and nanoseconds included, before the inode is linked (#294
        // review).
        use self::ktest_util::*;
        use crate::kassert_eq;
        let now = Timespec { sec: 2_208_988_800, nsec: 987_654_321 }; // 2040-01-01
        let m = mount(build_1k_blockmap_image(128), 214)?;
        set_clock(&m.fs, Some(now));
        let long: alloc::string::String = core::iter::repeat_n('t', 100).collect();
        let made = [
            ("f", m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?),
            ("d", m.root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir")?),
            ("s", m.root.symlink(b"s", b"f", NewInode::root(0o777)).map_err(|_| "symlink")?),
            ("l", m.root.symlink(b"l", long.as_bytes(), NewInode::root(0o777)).map_err(|_| "long symlink")?),
        ];
        for (_, inode) in &made {
            let st = inode.stat().map_err(|_| "stat")?;
            kassert_eq!((st.atime, st.mtime, st.ctime), (now, now, now));
        }
        let root = m.root.stat().map_err(|_| "root stat")?;
        kassert_eq!((root.mtime, root.ctime), (now, now));
        m.fs.sync().map_err(|_| "fs sync")?;
        let ro = remount_ro(&m, 215)?;
        for (name, _) in &made {
            let st = ro.root_inode().lookup(name.as_bytes()).map_err(|_| "ro lookup")?.stat().map_err(|_| "ro stat")?;
            kassert_eq!((st.atime, st.mtime, st.ctime), (now, now, now));
        }
        let root = ro.root_inode().stat().map_err(|_| "ro root stat")?;
        kassert_eq!((root.mtime, root.ctime), (now, now));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_new_inodes_get_a_creation_time_that_survives_a_remount() {
        // `ext4plus`'s `create_inode` sets `i_crtime` before `i_extra_isize`,
        // so it wrote nothing and every inode Lumen made read as born in 1970
        // on Linux (#303). `new_inode` sets it, epoch and nanoseconds
        // included, and later writes of the inode keep it.
        use self::ktest_util::*;
        use crate::kassert_eq;
        use lumen_vfs::ext4::time_from_disk;
        let now = Timespec { sec: 2_208_988_800, nsec: 987_654_321 }; // 2040-01-01
        let m = mount(build_1k_blockmap_image(128), 252)?;
        set_clock(&m.fs, Some(now));
        let long: alloc::string::String = core::iter::repeat_n('t', 100).collect();
        let made = [
            m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?.ino(),
            m.root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir")?.ino(),
            m.root.symlink(b"s", b"f", NewInode::root(0o777)).map_err(|_| "symlink")?.ino(),
            m.root.symlink(b"l", long.as_bytes(), NewInode::root(0o777)).map_err(|_| "long symlink")?.ino(),
        ];
        // `i_crtime` and `i_crtime_extra` as stored: the base word signed,
        // the extra word's epoch bits above it and its nanoseconds.
        let raw_crtime = |img: &[u8], ino: u64| {
            let at = |off: usize| u32::from_le_bytes(img[inode_off(ino) + off..][..4].try_into().unwrap());
            let (base, extra) = (at(0x90), at(0x94));
            time_from_disk(core::time::Duration::new((u64::from(extra & 3) << 32) | u64::from(base), extra >> 2))
        };
        m.fs.sync().map_err(|_| "fs sync")?;
        let img = image(&m)?;
        for &ino in &made {
            kassert_eq!(raw_crtime(&img, ino), now);
        }

        // Later writes of the file and the directory, and a flush, leave every
        // inode's crtime as it was.
        set_clock(&m.fs, Some(Timespec { sec: now.sec + 100, nsec: 5 }));
        let f = m.root.lookup(b"f").map_err(|_| "lookup f")?;
        f.write_at(0, b"data").map_err(|_| "write")?;
        f.set_mode(0o600).map_err(|_| "chmod")?;
        m.root.lookup(b"d").and_then(|d| d.create(b"inner", NewInode::root(0o644))).map_err(|_| "create d/inner")?;
        m.root.link(b"f2", &f).map_err(|_| "link")?;
        m.fs.sync().map_err(|_| "fs sync again")?;
        let img = image(&m)?;
        let ro = mount_ro_image(img.clone(), 253)?;
        for &ino in &made {
            kassert_eq!(raw_crtime(&img, ino), now);
            kassert_eq!(crtime(&ro, ino)?, Some(now));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_unwritable_ro_compat_features_force_read_only() {
        use crate::{kassert, kassert_eq};
        // `metadata_csum`: the adapter's raw inode and `..` writes don't
        // update checksums. `readonly`: the volume asks not to be written.
        kassert!(forced_read_only_reason(false, 0x0400, DirHash::Signed).is_some());
        kassert!(forced_read_only_reason(false, 0x1000, DirHash::Signed).is_some());
        // `orphan_present`: the orphan file has entries ext4plus won't process.
        kassert!(forced_read_only_reason(false, 0x1_0000, DirHash::Signed).is_some());
        // The writable profile's bits (sparse_super, large_file, huge_file,
        // dir_nlink, extra_isize) don't.
        kassert!(forced_read_only_reason(false, 0x6b, DirHash::Signed).is_none());
        // Directory hashes that may be unsigned without a flag saying so
        // (#308) do, named ahead of a ro_compat reason and behind the
        // journal's; unsigned ones, which `ext4plus` hashes as such (#313),
        // don't, and leave the ro_compat reason its say.
        kassert!(forced_read_only_reason(false, 0x6b, DirHash::Unsigned).is_none());
        kassert_eq!(forced_read_only_reason(false, 0x6b, DirHash::Unknown), Some(UNKNOWN_HASH_REASON));
        kassert_eq!(forced_read_only_reason(false, 0x0400, DirHash::Unknown), Some(UNKNOWN_HASH_REASON));
        kassert_eq!(forced_read_only_reason(false, 0x4_0000, DirHash::Unknown), Some(UNKNOWN_HASH_REASON));
        kassert_eq!(forced_read_only_reason(true, 0x6b, DirHash::Unknown), Some("the journal needs recovery"));
        kassert_eq!(forced_read_only_reason(false, 0x4_0000, DirHash::Unsigned), Some("unknown ro_compat feature"));
        kassert_eq!(
            forced_read_only_reason(false, 0x0400, DirHash::Unsigned),
            forced_read_only_reason(false, 0x0400, DirHash::Signed)
        );
        kassert!(
            forced_read_only_reason(false, 0x0400, DirHash::Signed).is_some_and(|why| why.starts_with("ro_compat"))
        );
        // The hash by `s_flags` (signed 0x1, unsigned 0x2) and `dir_index`
        // (compat 0x20): unsigned whenever 0x2 is set (Linux checks it
        // first); neither flag is unknown only with `dir_index`.
        for (s_flags, compat, hash) in [
            (0x1, 0x28, DirHash::Signed),
            (0x5, 0x28, DirHash::Signed),
            (0x2, 0x28, DirHash::Unsigned),
            (0x3, 0x28, DirHash::Unsigned),
            (0x2, 0x08, DirHash::Unsigned),
            (0x0, 0x28, DirHash::Unknown),
            (0x4, 0x20, DirHash::Unknown),
            (0x0, 0x08, DirHash::Signed),
        ] {
            kassert_eq!(DirHash::from_superblock(s_flags, compat), hash);
        }
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(64);
        let ro_compat = u32::from_le_bytes(img[1024 + 0x64..1024 + 0x68].try_into().unwrap());
        img[1024 + 0x64..1024 + 0x68].copy_from_slice(&(ro_compat | 0x1000).to_le_bytes());
        let m = self::ktest_util::mount(img, 202)?;
        kassert!(m.fs.read_only());
        kassert_eq!(m.root.create(b"x", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_rename_refuses_a_removed_directory_whose_number_was_reused() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 203)?;
        m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
        let d = m.root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir d")?;
        let d_ino = d.ino();
        m.root.rmdir(b"d").map_err(|_| "rmdir d")?;
        let e = m.root.mkdir(b"e", NewInode::root(0o755)).map_err(|_| "mkdir e")?;
        kassert_eq!(e.ino(), d_ino); // the number was reused
        // A rename resolved against the old `/d` must not land in `/e`.
        kassert_eq!(m.root.rename(b"f", &d, b"g", RenameFlags(0)).err(), Some(VfsError::NoEnt));
        kassert!(e.lookup(b"g").is_err());
        kassert!(m.root.lookup(b"f").is_ok());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_create_reports_an_unreadable_directory_instead_of_a_new_name() {
        // A read error looking the name up is not "absent": create must stop
        // with EIO, before allocating anything.
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 204)?;
        m.root.create(b"dup", NewInode::root(0o644)).map_err(|_| "create dup")?;
        let before = free_inodes(&m.fs);
        let blk = ROOT_DIR_BLOCK_4K * 4096;
        m.cache.fail_reads_in(blk, blk + 4096, 1);
        kassert_eq!(m.root.create(b"dup", NewInode::root(0o644)).err(), Some(VfsError::Io));
        m.cache.fail_reads_in(blk, blk + 4096, 1);
        kassert_eq!(m.root.mkdir(b"dup2", NewInode::root(0o755)).err(), Some(VfsError::Io));
        m.cache.fail_reads_in(blk, blk + 4096, 1);
        kassert_eq!(m.root.symlink(b"dup3", b"t", NewInode::root(0o777)).err(), Some(VfsError::Io));
        // `link` adds no inode, but must not take the read error for "absent"
        // either (ext4plus would then answer EEXIST, not EIO).
        let target = m.root.lookup(b"dup").map_err(|_| "lookup dup")?;
        m.root.link(b"dup_link", &target).map_err(|_| "link")?;
        m.cache.fail_reads_in(blk, blk + 4096, 1);
        kassert_eq!(m.root.link(b"dup_link", &target).err(), Some(VfsError::Io));
        m.cache.clear();
        kassert_eq!(target.stat().map_err(|_| "stat dup")?.nlink, 2);
        kassert_eq!(free_inodes(&m.fs), before);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mkdir_at_the_link_limit_allocates_nothing() {
        // A parent at ext4's link limit can't take another subdirectory's
        // `..`: mkdir is refused before allocating the inode and its block
        // (at 65535, `Dir::link` itself would fail after both were taken).
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 238)?;
        for links in [65_000u16, u16::MAX] {
            {
                let inner = m.fs.shared.state.lock();
                let root_ino = NonZeroU32::new(2).ok_or("root")?;
                let mut root = Inode::read(&inner.ext4, root_ino).map_err(|_| "read root")?;
                root.set_links_count(links);
                root.write(&inner.ext4).map_err(|_| "write root")?;
            }
            let (inodes, blocks) = (free_inodes(&m.fs), free_blocks(&m.fs));
            kassert_eq!(m.root.mkdir(b"sub", NewInode::root(0o755)).err(), Some(VfsError::NoSpc));
            kassert_eq!((free_inodes(&m.fs), free_blocks(&m.fs)), (inodes, blocks));
            kassert_eq!(m.root.lookup(b"sub").err(), Some(VfsError::NoEnt));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_failed_create_frees_its_inode() {
        // Fail each write after the inode is allocated, one at a time: the
        // create fails, no entry appears, and the inode is free again.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let long: alloc::string::String = core::iter::repeat_n('L', 300).collect();
        let kinds: [(&str, FileType, InodeMode); 4] = [
            ("file", FileType::Regular, InodeMode::S_IFREG),
            ("dir", FileType::Directory, InodeMode::S_IFDIR),
            ("short-symlink", FileType::Symlink, InodeMode::S_IFLNK),
            ("long-symlink", FileType::Symlink, InodeMode::S_IFLNK),
        ];
        let mut minor = 205;
        for (kind, ft, type_bits) in kinds {
            // Writes `create_inode` alone makes: failing one of those is
            // inside `ext4plus`'s allocator, beyond the adapter.
            let alloc_writes = {
                let m = mount(img.clone(), minor)?;
                m.cache.arm_write(0);
                let inner = m.fs.shared.state.lock();
                inner
                    .ext4
                    .create_inode(ext4plus::inode::InodeCreationOptions {
                        file_type: ft,
                        mode: type_bits | InodeMode::from_bits_retain(0o644),
                        uid: 0,
                        gid: 0,
                        time: core::time::Duration::from_secs(0),
                        flags: InodeFlags::empty(),
                    })
                    .map_err(|_| "create_inode")?;
                m.cache.writes.load(Ordering::Acquire)
            };
            let mut k = alloc_writes + 1;
            let mut failed = 0;
            loop {
                let m = mount(img.clone(), minor)?;
                let before = free_inodes(&m.fs);
                let before_blocks = free_blocks(&m.fs);
                let root_nlink = m.root.stat().map_err(|_| "stat root")?.nlink;
                m.cache.arm_write(k);
                let res = match kind {
                    "file" => m.root.create(b"new", NewInode::root(0o644)).map(drop),
                    "dir" => m.root.mkdir(b"new", NewInode::root(0o755)).map(drop),
                    "short-symlink" => m.root.symlink(b"new", b"short/target", NewInode::root(0o777)).map(drop),
                    _ => m.root.symlink(b"new", long.as_bytes(), NewInode::root(0o777)).map(drop),
                };
                let reached = m.cache.writes.load(Ordering::Acquire) >= k;
                m.cache.clear();
                if !reached {
                    kassert!(res.is_ok());
                    break; // every write of this create has been failed once
                }
                if res.is_err() {
                    failed += 1;
                    crate::ktest::diag(format_args!("{kind}: write {k} failed"));
                    kassert!(m.root.lookup(b"new").is_err());
                    kassert_eq!(free_inodes(&m.fs), before);
                    let ro = remount_ro(&m, minor + 1)?;
                    kassert_eq!(free_inodes(&ro), before);
                    // A block leaks only when the write fails inside
                    // `ext4plus`, between allocating the new directory's (or
                    // long symlink's) block, three writes after the inode's,
                    // and recording it in the inode: `ext4plus` frees blocks
                    // only through ones an inode holds, out of the adapter's
                    // reach. Every other failure gives the block back too.
                    let inside_block_alloc =
                        matches!(kind, "dir" | "long-symlink") && (alloc_writes + 4..=alloc_writes + 6).contains(&k);
                    kassert_eq!(free_blocks(&ro), before_blocks - u64::from(inside_block_alloc));
                    kassert_eq!(ro.root_inode().stat().map_err(|_| "ro stat root")?.nlink, root_nlink);
                } else {
                    kassert!(m.root.lookup(b"new").is_ok());
                }
                k += 1;
            }
            crate::ktest::diag(format_args!("{kind}: {failed} failed creates checked"));
            kassert!(failed >= 1); // a write after the allocation was reached
            minor += 2;
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_create_in_a_full_directory_on_a_full_disk_leaks_nothing() {
        // The directory's block has no room for the new name and the disk no
        // block to grow it: the create must fail with ENOSPC without leaving
        // an allocated inode behind.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 215)?;
        let big = m.root.create(b"big", NewInode::root(0o644)).map_err(|_| "create big")?;
        let long = |i: u8| -> alloc::string::String {
            let mut s: alloc::string::String = core::iter::repeat_n('n', 254).collect();
            s.push((b'a' + i) as char);
            s
        };
        // 15 entries of 255-byte names fill the root's 4 KiB block (as hard
        // links: the image has only 22 free inodes).
        for i in 0..15 {
            m.root.link(long(i).as_bytes(), &big).map_err(|_| "link")?;
        }
        let chunk = pattern(PAGE_SIZE, 3);
        for p in 0..256u64 {
            big.write_at(p * PAGE_SIZE as u64, &chunk).map_err(|_| "fill write")?;
        }
        kassert!(big.sync(false).is_err()); // out of space part-way
        // `NoSpc` fails no write: the volume stays writable (#349).
        kassert!(!m.fs.errored());
        kassert!(free_blocks(&m.fs) < CREATE_RESERVE_BLOCKS);
        let before = free_inodes(&m.fs);
        kassert_eq!(m.root.create(long(20).as_bytes(), NewInode::root(0o644)).err(), Some(VfsError::NoSpc));
        kassert_eq!(m.root.mkdir(long(21).as_bytes(), NewInode::root(0o755)).err(), Some(VfsError::NoSpc));
        kassert_eq!(free_inodes(&m.fs), before);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_sync_stops_at_the_first_failed_write() {
        // A sync whose first inode's write fails stops there (#349): the
        // next inode's page isn't written, into the block cache either (a
        // stopped cache can evict only clean blocks, which reads need),
        // nothing reaches the device, which isn't flushed, and the volume
        // is read-only after it.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 216)?;
        let a = m.root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
        let b = m.root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
        kassert!(a.ino() < b.ino()); // `a` is flushed first
        m.fs.sync().map_err(|_| "first sync")?; // nothing else (the root) left to write
        a.write_at(0, &pattern(PAGE_SIZE, 1)).map_err(|_| "write a")?;
        b.write_at(0, &pattern(PAGE_SIZE, 2)).map_err(|_| "write b")?;
        m.cache.dev.0.flushed.store(false, O::Release);
        let on_disk = m.dev_bytes();
        m.cache.arm_write(1); // `a`'s first data write
        kassert!(m.fs.sync().is_err());
        m.cache.clear();
        let a4 = m.fs.lookup_live_by_lock_id(a.lock_id()).ok_or("live a")?;
        let b4 = m.fs.lookup_live_by_lock_id(b.lock_id()).ok_or("live b")?;
        kassert_eq!(a4.reclaim_clean_pages(16), 0); // still dirty
        kassert_eq!(b4.reclaim_clean_pages(16), 0); // and so is `b`'s: never written
        kassert!(!m.cache.dev.0.flushed.load(O::Acquire)); // the device neither flushed
        kassert!(m.dev_bytes() == on_disk); // nor written
        // The volume went read-only (#349): neither page is ever written,
        // and both read back from memory.
        kassert!(went_read_only(&m));
        kassert_eq!(m.fs.sync().err(), Some(VfsError::Io));
        kassert_eq!(a4.reclaim_clean_pages(16), 0);
        kassert_eq!(read_all(&a)?, pattern(PAGE_SIZE, 1));
        kassert_eq!(read_all(&b)?, pattern(PAGE_SIZE, 2));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_nothing_reaches_the_device_after_the_first_failed_write() {
        // #349, strictly: the real block cache, 16 slots, over a device that
        // fails one write. A sync writing back three files' 48 dirty pages
        // evicts blocks as it goes; the third device write fails, and from
        // that moment the device's write count and bytes never change: not
        // in the rest of that sync (the other pages, the metadata, the
        // block-cache sync), nor after it (reads, refused writes, syncs).
        // The files still read back their data, and so does a file synced
        // before and cached nowhere since (its directory, inode and data
        // read cold, though the stopped cache's slots are all dirty: read
        // past it, from the device).
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let dev = crate::vfs::MemBlkDev::new(crate::vfs::build_minimal_ext4_image_blocks(256), false);
        let bcache = Arc::new(SleepMutex::new(BlockCache::new(dev.clone(), 16).map_err(|_| "bcache")?));
        let backend: Arc<dyn LatchableCache> = Arc::clone(&bcache) as Arc<dyn LatchableCache>;
        let fs = Ext4FileSystem::mount(backend, DevId::makedev(0, 279), false).map_err(|_| "mount")?;
        let root = fs.root_inode();
        let cold_data = pattern(4 * PAGE_SIZE, 9);
        {
            let sub = root.mkdir(b"sub", NewInode::root(0o755)).map_err(|_| "mkdir sub")?;
            let cold = sub.create(b"cold", NewInode::root(0o644)).map_err(|_| "create cold")?;
            kassert_eq!(cold.write_at(0, &cold_data).map_err(|_| "write cold")?, cold_data.len());
            fs.sync().map_err(|_| "sync cold")?;
        }
        let mut files = Vec::new();
        for (i, name) in [&b"f0"[..], b"f1", b"f2"].into_iter().enumerate() {
            let f = root.create(name, NewInode::root(0o644)).map_err(|_| "create")?;
            let data = pattern(16 * PAGE_SIZE, i as u8 + 1);
            kassert_eq!(f.write_at(0, &data).map_err(|_| "write")?, data.len());
            files.push((f, data));
        }
        let before = dev.writes();
        dev.fail_nth_device_write(3);
        kassert!(fs.sync().is_err());
        let (writes, bytes) = dev.at_failure().ok_or("no device write failed")?;
        kassert_eq!(writes, before + 2); // two landed, the third failed
        kassert!(fs.errored() && bcache.lock().writeback_stopped());
        kassert_eq!(dev.writes(), writes);
        kassert!(dev.bytes() == bytes);
        for (f, data) in &files {
            kassert!(read_all(f)? == *data);
        }
        // Cold reads: the stopped cache's slots are dirty for good.
        kassert_eq!(bcache.lock().stats().dirty, 16);
        let sub = root.lookup(b"sub").map_err(|_| "lookup sub")?;
        let cold = sub.lookup(b"cold").map_err(|_| "lookup cold")?;
        kassert!(read_all(&cold)? == cold_data);
        kassert_eq!(fs.sync(), Err(VfsError::Io));
        kassert_eq!(root.create(b"n", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        kassert_eq!(dev.writes(), writes);
        kassert!(dev.bytes() == bytes);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_failed_device_write_makes_the_volume_read_only() {
        // The real write path, no `FaultCache` (#331, #349): a `BlockCache`
        // over a device whose writes fail. The block cache writes back, so
        // an unlink's writes land in it and the unlink returns `Ok`; the
        // device's error comes back from the next `fsync`, which makes the
        // volume read-only (`errors=remount-ro`): the cache frozen with its
        // dirty blocks, the filesystem's sync `EIO` (after the device
        // recovers too), a create or write `EROFS`, nothing reaching the
        // device, reads working. Then, on a 16-block cache, a read whose
        // eviction fails writing a dirty block back: it is served all the
        // same (from the frozen cache), and the volume is read-only, logged
        // as a read's eviction.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let line = remount_ro_line;
        let volume = |slots: usize, minor: u32| -> Result<_, &'static str> {
            let dev = crate::vfs::MemBlkDev::new(crate::vfs::build_minimal_ext4_image_blocks(256), false);
            let bcache = Arc::new(SleepMutex::new(BlockCache::new(dev.clone(), slots).map_err(|_| "bcache")?));
            let backend: Arc<dyn LatchableCache> = Arc::clone(&bcache) as Arc<dyn LatchableCache>;
            let fs = Ext4FileSystem::mount(backend, DevId::makedev(0, minor), false).map_err(|_| "mount")?;
            Ok((dev, bcache, fs))
        };

        // An fsync's block-cache sync fails.
        let (dev, bcache, fs) = volume(64, 272)?;
        let root = fs.root_inode();
        let f = root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
        kassert_eq!(f.write_at(0, &pattern(2 * PAGE_SIZE, 3)).map_err(|_| "write f")?, 2 * PAGE_SIZE);
        let g = root.create(b"g", NewInode::root(0o644)).map_err(|_| "create g")?;
        kassert_eq!(g.write_at(0, &pattern(PAGE_SIZE, 4)).map_err(|_| "write g")?, PAGE_SIZE);
        fs.sync().map_err(|_| "first sync")?;
        drop(f);
        let on_disk = dev.bytes();

        dev.fail_device_writes(true);
        root.unlink(b"f").map_err(|_| "unlink f")?; // in the block cache only
        kassert!(!fs.errored());
        let data = pattern(PAGE_SIZE, 5);
        kassert_eq!(g.write_at(0, &data).map_err(|_| "rewrite g")?, PAGE_SIZE);
        kassert_eq!(g.sync(false), Err(VfsError::Io));
        kassert!(fs.errored() && fs.read_only() && bcache.lock().is_frozen());
        kassert_eq!(crate::desktop::logged(&line("fsync", 272))?, 1);
        kassert_eq!(g.sync(true), Err(VfsError::Io)); // writes nothing, warns nothing more
        kassert_eq!(fs.sync(), Err(VfsError::Io));
        dev.fail_device_writes(false);
        kassert_eq!(fs.sync(), Err(VfsError::Io));
        kassert_eq!(root.create(b"h", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        kassert_eq!(g.write_at(0, b"x").err(), Some(VfsError::RoFs));
        kassert!(bcache.lock().stats().dirty > 0);
        kassert!(dev.bytes() == on_disk);
        kassert_eq!(read_all(&g)?, data);
        kassert!(matches!(root.lookup(b"f"), Err(VfsError::NoEnt)));
        drop((g, root, fs, bcache, dev));

        // A read's eviction fails writing a dirty block back.
        let (dev, bcache, fs) = volume(16, 278)?;
        let root = fs.root_inode();
        let big = pattern(40 * PAGE_SIZE, 7);
        let b = root.create(b"big", NewInode::root(0o644)).map_err(|_| "create big")?;
        kassert_eq!(b.write_at(0, &big).map_err(|_| "write big")?, big.len());
        let d = root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir d")?;
        fs.sync().map_err(|_| "sync big")?;
        let b4 = b.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("ext4 inode")?;
        kassert_eq!(b4.reclaim_clean_pages(usize::MAX), 40);
        // Dirty blocks no read of `big` touches: they go cold, then evicted.
        drop(d.create(b"x", NewInode::root(0o644)).map_err(|_| "create d/x")?);
        let on_disk = dev.bytes();
        dev.fail_device_writes(true);
        let failures = bcache.lock().writeback_failures();
        kassert!(read_all(&b)? == big);
        kassert!(bcache.lock().writeback_failures() > failures);
        kassert!(fs.errored() && bcache.lock().is_frozen());
        kassert_eq!(crate::desktop::logged(&line("a read's eviction", 278))?, 1);
        dev.fail_device_writes(false);
        kassert_eq!(fs.sync(), Err(VfsError::Io));
        kassert!(d.lookup(b"x").is_ok());
        kassert!(read_all(&b)? == big);
        kassert!(dev.bytes() == on_disk);
        drop((b, d, root, fs, bcache, dev));

        // An unlink's own read meets the failed eviction: the volume settles
        // only when the unlink ends, and the line names it.
        let (dev, bcache, fs) = volume(16, 277)?;
        let root = fs.root_inode();
        drop(root.create(b"v", NewInode::root(0o644)).map_err(|_| "create v")?);
        let b = root.create(b"big", NewInode::root(0o644)).map_err(|_| "create big")?;
        fs.sync().map_err(|_| "sync v")?;
        // Write `big` back into the cache: its blocks fill every slot,
        // dirty, and the root's directory block goes.
        kassert_eq!(b.write_at(0, &big).map_err(|_| "write big")?, big.len());
        let b4 = b.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("ext4 inode")?;
        b4.reclaim_dirty_pages(usize::MAX);
        kassert!(!fs.errored());
        let on_disk = dev.bytes();
        dev.fail_device_writes(true);
        let res = root.unlink(b"v");
        dev.fail_device_writes(false);
        // Its writes, if any landed, landed in the cache only: `EIO`.
        kassert_eq!(res, Err(VfsError::Io));
        kassert!(fs.errored() && bcache.lock().is_frozen());
        kassert_eq!(crate::desktop::logged(&line("unlink", 277))?, 1);
        kassert_eq!(crate::desktop::logged(&line("a read's eviction", 277))?, 0);
        kassert!(dev.bytes() == on_disk);
        drop((b, root, fs, bcache, dev));

        // A volume whose 16 slots hold a few dirty blocks, least recently
        // used, and clean ones: a 2-page file `f`, synced and dropped from
        // the page cache, so its blocks and the root's directory block are
        // evicted, and a miss's eviction meets a dirty block first, then
        // finds a clean slot.
        let primed = |minor: u32| -> Result<_, &'static str> {
            let (dev, bcache, fs) = volume(16, minor)?;
            let root = fs.root_inode();
            let f = root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
            kassert_eq!(f.write_at(0, &pattern(2 * PAGE_SIZE, 9)).map_err(|_| "write f")?, 2 * PAGE_SIZE);
            let d = root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir d")?;
            let b = root.create(b"big", NewInode::root(0o644)).map_err(|_| "create big")?;
            kassert_eq!(b.write_at(0, &big).map_err(|_| "write big")?, big.len());
            fs.sync().map_err(|_| "sync")?;
            for file in [&f, &b] {
                let e4 = file.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("ext4 inode")?;
                e4.reclaim_clean_pages(usize::MAX);
            }
            drop(d.create(b"x", NewInode::root(0o644)).map_err(|_| "create d/x")?);
            let dirty = bcache.lock().stats().dirty;
            kassert!(dirty > 0 && dirty < 16);
            let mut page = vec![0u8; PAGE_SIZE];
            for i in 0..16 - dirty {
                b.read_at((i * PAGE_SIZE) as u64, &mut page).map_err(|_| "read big")?;
            }
            kassert_eq!(bcache.lock().stats().dirty, dirty);
            kassert!(!fs.errored());
            Ok((dev, bcache, fs, root, f))
        };

        // A link whose own read meets the failed eviction goes on, in the
        // cache (a clean slot taken), and would return `Ok`: its name never
        // reaches the disk, so it returns `EIO`.
        let (dev, bcache, fs, root, f) = primed(279)?;
        let on_disk = dev.bytes();
        let failures = bcache.lock().writeback_failures();
        dev.fail_device_writes(true);
        let res = root.link(b"g", &f);
        dev.fail_device_writes(false);
        kassert!(bcache.lock().writeback_failures() > failures);
        kassert_eq!(res, Err(VfsError::Io));
        kassert!(fs.errored() && bcache.lock().is_frozen());
        kassert_eq!(crate::desktop::logged(&line("link", 279))?, 1);
        kassert!(dev.bytes() == on_disk);
        drop((f, root, fs, bcache, dev));

        // A write into the middle of `f`'s first page, whose read meets the
        // failed eviction: refused, nothing of it in the page cache.
        let (dev, bcache, fs, root, f) = primed(280)?;
        let on_disk = dev.bytes();
        dev.fail_device_writes(true);
        let res = f.write_at(100, b"zz");
        dev.fail_device_writes(false);
        kassert_eq!(res.err(), Some(VfsError::RoFs));
        kassert!(fs.errored());
        kassert!(read_all(&f)? == pattern(2 * PAGE_SIZE, 9));
        kassert!(dev.bytes() == on_disk);
        drop((f, root, fs, bcache, dev));

        // A write of the whole first page and part of the second, whose
        // read meets it: short, the first page taken while the volume was
        // healthy, nothing of the second.
        let (dev, _bcache, fs, _root, f) = primed(281)?;
        let on_disk = dev.bytes();
        let new = pattern(PAGE_SIZE + 8, 11);
        dev.fail_device_writes(true);
        let res = f.write_at(0, &new);
        dev.fail_device_writes(false);
        kassert_eq!(res.map_err(|_| "short write")?, PAGE_SIZE);
        kassert!(fs.errored());
        let mut want = new[..PAGE_SIZE].to_vec();
        want.extend_from_slice(&pattern(2 * PAGE_SIZE, 9)[PAGE_SIZE..]);
        kassert!(read_all(&f)? == want);
        kassert!(dev.bytes() == on_disk);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_unlink_whose_failed_write_ext4plus_retried_returns_eio() {
        // #331: `ext4plus` 0.1.0-rc.2 frees a file's extent with `free_blocks`
        // and, if that fails, frees the same blocks again one at a time
        // (`file_blocks/utils.rs`, `free_freed_ranges`), so a failed write
        // inside the range free is absorbed: `ext4plus` returns `Ok` (and
        // since #349 the unlink returns `EIO` all the same: the volume
        // errored while it ran, `WriteOp::end`). Each
        // count is raised in memory just before it is written and never put
        // back, so a failure at or after the descriptor write carrying the
        // raised group count doubles the group's count, and a failed
        // superblock write doubles the superblock's as well: that count rises
        // by 4 on disk for `f`'s 2 blocks.
        // `f` is 2 blocks of one extent (4 KiB blocks, one group); each write
        // of the unlink fails in turn. Pinned exactly, so that neither an
        // `ext4plus` bump nor a Lumen change absorbing a write elsewhere goes
        // unseen: the range free's 5 writes (2 bitmap bytes, the descriptor
        // twice, the superblock) are absorbed, one contiguous run, and every
        // other failed write returns `Io`; the group's count doubles at the
        // last 2 of them, the superblock's at the last. Every failed write
        // makes the volume read-only all the same (#349, asserted): the
        // drift stays in the frozen block cache, never reaching the device.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let setup = {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 274)?;
            let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
            kassert_eq!(f.write_at(0, &pattern(2 * PAGE_SIZE, 6)).map_err(|_| "write f")?, 2 * PAGE_SIZE);
            m.fs.sync().map_err(|_| "sync")?;
            drop(f);
            image(&m)?
        };
        let (total, bitmap) = {
            let m = mount(setup.clone(), 274)?;
            m.cache.arm_write(0);
            m.root.unlink(b"f").map_err(|_| "unlink without a fault")?;
            (m.cache.writes.load(O::Acquire), block_bitmap_offset(&m.fs)?)
        };
        let Counts { bits: bits0, sb: sb0, bg: bg0 } = counts_4k(&setup, bitmap);
        let (mut absorbed, mut sb_twice, mut bg_twice) = (Vec::new(), Vec::new(), Vec::new());
        for k in 1..=total {
            let m = mount(setup.clone(), 274)?;
            m.cache.arm_write(k);
            let res = m.root.unlink(b"f");
            kassert!(m.cache.writes.load(O::Acquire) >= k); // write k was made, and failed
            m.cache.clear();
            // A failed write, whatever `ext4plus` returned: read-only, and
            // the unlink `EIO` (#349).
            kassert!(went_read_only(&m));
            kassert_eq!(res, Err(VfsError::Io));
            if own_result(&m.fs, res).is_err() {
                continue;
            }
            // `ext4plus` returned Ok: `f` is gone, its 2 blocks free in the
            // bitmap, and neither count is below what was freed.
            absorbed.push(k);
            let img = image(&m)?;
            let Counts { bits, sb, bg } = counts_4k(&img, bitmap);
            kassert_eq!(bits + 2, bits0);
            kassert!(sb >= sb0 + 2 && bg >= bg0 + 2);
            if sb == sb0 + 4 {
                sb_twice.push(k);
            }
            if bg == bg0 + 4 {
                bg_twice.push(k);
            }
            let ro = mount_ro_image(img, 275)?;
            kassert!(matches!(ro.root_inode().lookup(b"f"), Err(VfsError::NoEnt)));
        }
        crate::ktest::diag(format_args!(
            "{total} writes: absorbed {absorbed:?}, the superblock's count raised twice at {sb_twice:?}, the group's \
             at {bg_twice:?}"
        ));
        kassert_eq!(absorbed.len(), 5);
        let (first, last) = (absorbed[0], absorbed[4]);
        kassert!(first > 1 && last < total);
        kassert_eq!(absorbed, (first..=last).collect::<Vec<_>>());
        kassert_eq!(bg_twice, alloc::vec![last - 1, last]);
        kassert_eq!(sb_twice, alloc::vec![last]);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_failed_write_in_a_block_allocation_preserves_eio() {
        // #350: Extent::allocate retries only NoSpace, preserving EIO.
        // #331's partial allocation accounting remains pinned here. The
        // allocation writes the bitmap byte, the descriptor's checksum, then
        // lowers the group's count in memory and writes it, then the
        // superblock's; nothing is put back. So once the bit has landed it
        // leaks (no extent owns it), and:
        // - the checksum write failing (k=2) never lowers either count: both
        //   stay one above the bitmap for good (until e2fsck), every later
        //   descriptor and superblock write storing them so: once the bitmap
        //   fills, #350 returns EIO and makes the volume read-only;
        // - the count's write failing (k=3) lowers the group's count in
        //   memory (the next descriptor write stores it), not the
        //   superblock's, which stays one above for good;
        // - the superblock write failing (k=4) is put right by the next one.
        // Each write of one page's write into a hole of `f` fails in turn;
        // a failure after the allocation is `Io`. Then the page's next
        // writeback, on a new block, stores every count from memory, and
        // what is on disk is pinned per k. `write_page` repeats what
        // `write_back_page` does (`ext4_write_all`, `map_ext4_err`) rather
        // than calling it, to leave out its warning; it pins `ext4plus`, not
        // Lumen's writeback. Under #349 each failed write errors the volume
        // (asserted) and stops the block cache's writeback, so the next
        // writeback's counts land in the cache only (read back by `image`):
        // both writebacks inside one write-type operation, which the cache
        // takes writes from until it ends.
        // Each run's errors=remount-ro line held back (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let setup = {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 276)?;
            m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
            m.fs.sync().map_err(|_| "sync")?;
            image(&m)?
        };
        let page = pattern(PAGE_SIZE, 8);
        /// One page written at 0 into `f`'s hole, as writeback does it.
        fn write_page(m: &Mnt, page: &[u8]) -> Result<(), VfsError> {
            let f = m.root.lookup(b"f")?;
            let ino = NonZeroU32::new(u32::try_from(f.ino()).map_err(|_| VfsError::Inval)?).ok_or(VfsError::Inval)?;
            let inner = m.fs.shared.state.lock();
            let mut disk = Inode::read(&inner.ext4, ino).map_err(map_ext4_err)?;
            ext4_write_all(&inner.ext4, &mut disk, page, 0).map_err(map_ext4_err)
        }
        let (total, bitmap) = {
            let m = mount(setup.clone(), 276)?;
            m.cache.arm_write(0);
            write_page(&m, &page).map_err(|_| "write without a fault")?;
            (m.cache.writes.load(O::Acquire), block_bitmap_offset(&m.fs)?)
        };
        let c0 = counts_4k(&setup, bitmap);
        let (mut leaked, mut above, mut after) = (Vec::new(), Vec::new(), Vec::new());
        for k in 1..=total {
            let m = mount(setup.clone(), 276)?;
            let _op = m.fs.shared.op("writeback");
            m.cache.arm_write(k);
            let res = write_page(&m, &page);
            kassert!(m.cache.writes.load(O::Acquire) >= k); // write k was made, and failed
            m.cache.clear();
            // Whatever it returned, the failed write errored the volume (#349).
            kassert!(m.fs.errored());
            kassert_eq!(res, Err(VfsError::Io));
            if k == 5 {
                // The first write after allocation: exactly one bit taken
                // and both counts lowered once. An extra allocation write
                // would move this boundary and must fail the pin.
                let c = counts_4k(&image(&m)?, bitmap);
                kassert_eq!(c.bits, c0.bits + 1);
                kassert_eq!(c.bg, c0.bg - 1);
                kassert_eq!(c.sb, c0.sb - 1);
            }
            if k > 4 {
                continue; // the allocation completed before this failure
            }
            let c = counts_4k(&image(&m)?, bitmap);
            kassert!(c.sb <= c0.sb && c.bg <= c0.bg && c.bits <= c0.bits + 1);
            let leaked_now = c.bits == c0.bits + 1;
            if leaked_now {
                leaked.push(k);
                if c.bg == c0.bg {
                    above.push(k); // the bit taken, the group's count on disk not lowered
                }
            }
            // The page's next writeback works, on a new block, and stores
            // every count from memory: bits taken, and each count lowered.
            write_page(&m, &page).map_err(|_| "write again")?;
            let c = counts_4k(&image(&m)?, bitmap);
            kassert_eq!(c.bits, c0.bits + if leaked_now { 2 } else { 1 });
            after.push((k, c.bits - c0.bits, c0.bg - c.bg, c0.sb - c.sb));
        }
        crate::ktest::diag(format_args!(
            "{total} writes: EIO at every failed write, a bit leaked at {leaked:?}, the group's count above its bitmap at \
             {above:?}; after the next writeback (k, bits taken, group and superblock counts lowered): {after:?}"
        ));
        kassert_eq!(leaked, alloc::vec![2, 3, 4]);
        kassert_eq!(above, alloc::vec![2, 3]);
        // k=1 clean; k=2 both counts one above for good; k=3 the
        // superblock's one above for good; k=4 put right.
        kassert_eq!(after, alloc::vec![(1, 1, 1, 1), (2, 2, 1, 1), (3, 2, 2, 1), (4, 2, 2, 2)]);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_write_stops_at_the_largest_file_size() {
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 217)?;
        let f = m.root.create(b"edge", NewInode::root(0o644)).map_err(|_| "create")?;
        let max = m.fs.shared.max_file_size;
        kassert_eq!(max, ((1u64 << 32) - 1) * 4096);
        let node = f.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("ext4 inode")?;
        kassert_eq!(node.extend_zeroed_chunk(0, max + 1), Err(VfsError::FBig));
        kassert_eq!(f.stat().map_err(|_| "stat")?.size, 0);
        kassert_eq!(f.write_at(max, b"x").err(), Some(VfsError::FBig));
        kassert_eq!(f.write_at(max - 1, b"xy").map_err(|_| "write at max-1")?, 1);
        kassert_eq!(f.truncate(max + 1).err(), Some(VfsError::FBig));
        f.truncate(0).map_err(|_| "truncate 0")?;
        kassert_eq!(max_file_size(1024, false), (12 + 256 + 256 * 256 + 256 * 256 * 256) * 1024);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_writes_past_the_hard_page_limit_fail() {
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 218)?;
        let f = m.root.create(b"capped", NewInode::root(0o644)).map_err(|_| "create")?;
        // This filesystem isn't in `EXT4_FILESYSTEMS`, so reclaim can't
        // free its pages: three more pages reach the limit.
        let cur = page_cache::ext4_cached_pages();
        page_cache::set_ext4_limits_for_test(Some((usize::MAX, cur + 3)));
        let res = f.write_at(0, &pattern(5 * PAGE_SIZE, 4));
        let res2 = f.write_at(5 * PAGE_SIZE as u64, b"more");
        page_cache::set_ext4_limits_for_test(None);
        kassert_eq!(res.map_err(|_| "capped write")?, 3 * PAGE_SIZE);
        kassert_eq!(res2.err(), Some(VfsError::NoSpc));
        crate::kassert!(!m.fs.errored()); // a refusal writes nothing (#349)
        Ok(())
    }
);

crate::ktest!(
    fn ext4_open_unlink_quota_failure_keeps_reclaimable_data() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use page_cache::{DETACHED_QUOTA, SHARED_TMPFS_QUOTA};

        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 600)?;
        // Reproduce both refusal of already-cached data and a partial detach
        // fault-in rolled back when the next page exceeds the quota. This is
        // the heavy pressure guest's open-unlink failure, scaled to two pages.
        for cold in [false, true] {
            let f = m.root.create(b"quota", NewInode::root(0o644)).map_err(|_| "create")?;
            let data = pattern(2 * PAGE_SIZE, 7);
            f.write_at(0, &data).map_err(|_| "write")?;
            f.sync(false).map_err(|_| "sync")?;
            let inode = m.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live")?;
            if cold {
                kassert_eq!(inode.reclaim_clean_pages(2), 2);
            }
            let cached = page_cache::ext4_cached_pages();
            let shared = SHARED_TMPFS_QUOTA.used_bytes();
            let detached = DETACHED_QUOTA.used_pages();
            let mut reservation = DetachedQuotaGuard::new();
            reservation
                .try_reserve(DETACHED_QUOTA.limit_bytes() / PAGE_SIZE - detached - 1)
                .map_err(|_| "reserve all but one page")?;
            let reserved = DETACHED_QUOTA.used_pages();
            let writes = m.cache.writes.load(Ordering::Acquire);
            f.inc_open_count();
            // Warm the temporary detach allocations, then count physical
            // frames across the same failure: a partially faulted page must
            // be freed, not just removed from the quota counters.
            let first = m.root.unlink(b"quota");
            let frames = crate::mm::frame::free_frames();
            let second = m.root.unlink(b"quota");
            let frames_after = crate::mm::frame::free_frames();
            f.dec_open_count();
            kassert_eq!(first, Err(VfsError::NoSpc));
            kassert_eq!(second, Err(VfsError::NoSpc));
            kassert_eq!(frames_after, frames);
            kassert_eq!(m.cache.writes.load(Ordering::Acquire), writes);
            kassert_eq!(DETACHED_QUOTA.used_pages(), reserved);
            kassert_eq!(SHARED_TMPFS_QUOTA.used_bytes(), shared);
            kassert_eq!(page_cache::ext4_cached_pages(), cached);
            kassert!(!f.is_detached());
            kassert!(!m.fs.errored());
            kassert_eq!(m.root.lookup(b"quota").map_err(|_| "entry retained")?.lock_id(), f.lock_id());
            let mut read = vec![0; data.len()];
            kassert_eq!(f.read_at(0, &mut read).map_err(|_| "read after refusal")?, data.len());
            kassert_eq!(read, data);
            // The failed detach leaves ordinary linked cache pages, which
            // reclaim can still release. Closing also lets unlink bypass the
            // detached quota even while it remains full.
            let frames = crate::mm::frame::free_frames();
            kassert_eq!(inode.reclaim_clean_pages(2), 2);
            kassert_eq!(crate::mm::frame::free_frames(), frames + 2);
            m.root.unlink(b"quota").map_err(|_| "closed unlink")?;
            kassert_eq!(DETACHED_QUOTA.used_pages(), reserved);
            drop(reservation);
            kassert_eq!(DETACHED_QUOTA.used_pages(), detached);
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_open_unlink_of_a_sparse_file_scans_a_bounded_range() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 219)?;
        // 64 MiB apparent, one byte of data at the start.
        let f = m.root.create(b"sparse", NewInode::root(0o644)).map_err(|_| "create")?;
        f.write_at(0, b"S").map_err(|_| "write")?;
        f.truncate(64 << 20).map_err(|_| "extend")?;
        f.sync(false).map_err(|_| "sync")?;
        let f4 = m.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live")?;
        f4.reclaim_clean_pages(16);
        f.inc_open_count();
        m.cache.reads.store(0, O::Release);
        m.root.unlink(b"sparse").map_err(|_| "unlink")?;
        let reads = m.cache.reads.load(O::Acquire);
        crate::ktest::diag(format_args!("reads during the unlink: {reads}"));
        kassert!(reads < 200); // not one per page of the 16384
        kassert!(f.is_detached());
        let mut b = [0u8; 2];
        kassert_eq!(f.read_at(0, &mut b).map_err(|_| "read")?, 2);
        kassert_eq!(&b, b"S\0");
        // Larger than the scan limit, data only at the start: the stop once
        // the data blocks are covered ends the scan long before the limit.
        let big = m.root.create(b"sparse_big", NewInode::root(0o644)).map_err(|_| "create big")?;
        big.write_at(0, b"B").map_err(|_| "write big")?;
        big.truncate((DETACHED_SCAN_LIMIT_PAGES as u64 + 1024) * PAGE_SIZE as u64).map_err(|_| "extend big")?;
        big.sync(false).map_err(|_| "sync big")?;
        m.fs.lookup_live_by_lock_id(big.lock_id()).ok_or("live big")?.reclaim_clean_pages(16);
        big.inc_open_count();
        m.root.unlink(b"sparse_big").map_err(|_| "unlink big")?;
        kassert!(big.is_detached());
        kassert_eq!(big.read_at(0, &mut b).map_err(|_| "read big")?, 2);
        kassert_eq!(&b, b"B\0");
        big.dec_open_count();
        f.dec_open_count();

        // Data past the scan limit: refused rather than scanned for good.
        let g = m.root.create(b"far", NewInode::root(0o644)).map_err(|_| "create far")?;
        let far = (DETACHED_SCAN_LIMIT_PAGES as u64 + 16) * PAGE_SIZE as u64;
        g.write_at(far, b"F").map_err(|_| "write far")?;
        g.sync(false).map_err(|_| "sync far")?;
        let g4 = m.fs.lookup_live_by_lock_id(g.lock_id()).ok_or("live far")?;
        g4.reclaim_clean_pages(16);
        g.inc_open_count();
        kassert_eq!(m.root.unlink(b"far").err(), Some(VfsError::NoSpc));
        kassert!(!g.is_detached());
        kassert!(m.root.lookup(b"far").is_ok());
        g.dec_open_count();
        Ok(())
    }
);

crate::ktest!(
    fn ext4_dir_record_reads_each_kind_of_record_and_refuses_malformed_ones() {
        // Over hand-made bytes: a live record, free space (inode 0), the
        // checksum tail, and each malformed record.
        use crate::kassert_eq;
        let rec = |ino: u32, rec_len: u16, name: &[u8]| {
            let mut r = alloc::vec![0u8; usize::from(rec_len).max(8)];
            r[..4].copy_from_slice(&ino.to_le_bytes());
            r[4..6].copy_from_slice(&rec_len.to_le_bytes());
            r[6] = name.len() as u8;
            r[7] = 1;
            let end = (8 + name.len()).min(r.len());
            r[8..end].copy_from_slice(&name[..end - 8]);
            r
        };
        // A block: "ab" (inode 12, 12 bytes), free space (16), then the
        // checksum tail (inode 0, 12 bytes, file type 0xde).
        let mut block = rec(12, 12, b"ab");
        block.extend(rec(0, 16, b""));
        let mut tail = rec(0, 12, b"");
        tail[7] = 0xde;
        block.extend(tail);
        kassert_eq!(dir_record(&block, 0), Ok((12, Some((12, &b"ab"[..])))));
        kassert_eq!(dir_record(&block, 12), Ok((16, None)));
        kassert_eq!(dir_record(&block, 28), Ok((12, None)));
        // Malformed: too short a header, rec_len < 8, past the block, a name
        // past its record.
        kassert_eq!(dir_record(&block, 36), Err(BadRecord::ShortHeader));
        kassert_eq!(dir_record(&block[..4], 0), Err(BadRecord::ShortHeader));
        kassert_eq!(dir_record(&rec(12, 4, b""), 0), Err(BadRecord::RecLenTooSmall));
        kassert_eq!(dir_record(&rec(12, 0, b""), 0), Err(BadRecord::RecLenTooSmall));
        kassert_eq!(dir_record(&rec(12, 16, b"ab")[..12], 0), Err(BadRecord::PastBlock));
        kassert_eq!(dir_record(&rec(12, 12, b"abcdef"), 0), Err(BadRecord::NamePastRecord));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_names_that_are_not_utf8_are_listed_looked_up_renamed_and_removed() {
        // #268: names are bytes. On `ktest_ext4_non_utf8`'s image, the name
        // made not UTF-8 on disk is listed and looked up like its siblings;
        // on a writable volume with one, it is renamed (to another name that
        // isn't UTF-8, which reaches the disk), unlinked, and its directory
        // then removes as empty.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let ro = crate::vfs::ktest_ext4_non_utf8(220)?;
        let root = ro.root_inode();
        let mut out = Vec::new();
        root.readdir(0, &mut out, 16).map_err(|_| "readdir")?;
        let listed = out.iter().find(|e| e.name == b"\xff\xfe").ok_or("the name that isn't UTF-8 is listed")?;
        let a0 = root.lookup(b"a0").map_err(|_| "lookup a0")?;
        kassert_eq!(listed.ino, a0.ino());
        kassert_eq!(root.lookup(b"\xff\xfe").map_err(|_| "lookup ff fe")?.ino(), a0.ino());
        kassert_eq!(root.lookup(b"a3").err(), Some(VfsError::NoEnt));

        // A writable volume whose `d/zqxj` is renamed on disk to `ff fe x j`.
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 244)?;
        let d = m.root.mkdir(b"d", NewInode::root(0o755)).map_err(|_| "mkdir d")?;
        let f = d.create(b"zqxj", NewInode::root(0o644)).map_err(|_| "create")?;
        f.write_at(0, b"odd").map_err(|_| "write")?;
        f.sync(false).map_err(|_| "sync")?;
        drop((f, d));
        let mut img = image(&m)?;
        drop(m);
        let at = img.windows(4).position(|w| w == b"zqxj").ok_or("the entry on disk")?;
        kassert!(img.windows(4).filter(|w| *w == b"zqxj").count() == 1);
        img[at] = 0xff;
        img[at + 1] = 0xfe;
        let m = mount(img, 270)?;
        let d = m.root.lookup(b"d").map_err(|_| "lookup d")?;
        let mut out = Vec::new();
        d.readdir(0, &mut out, 16).map_err(|_| "readdir d")?;
        kassert!(out.iter().map(|e| e.name.as_slice()).eq([&b"."[..], b"..", b"\xff\xfexj"]));
        kassert_eq!(read_all(&d.lookup(b"\xff\xfexj").map_err(|_| "lookup ff fe x j")?)?, b"odd".to_vec());
        // Non-empty: rmdir refuses.
        kassert_eq!(m.root.rmdir(b"d").err(), Some(VfsError::NotEmpty));
        d.rename(b"\xff\xfexj", &d, b"\x80\xc3", RenameFlags(0)).map_err(|_| "rename")?;
        kassert_eq!(d.lookup(b"\xff\xfexj").err(), Some(VfsError::NoEnt));
        let on_disk = remount_ro(&m, 271)?;
        let ro_d = on_disk.root_inode().lookup(b"d").map_err(|_| "ro lookup d")?;
        kassert_eq!(read_all(&ro_d.lookup(b"\x80\xc3").map_err(|_| "ro lookup the new name")?)?, b"odd".to_vec());
        d.unlink(b"\x80\xc3").map_err(|_| "unlink")?;
        drop(d);
        m.root.rmdir(b"d").map_err(|_| "rmdir once empty")?;
        kassert_eq!(m.root.lookup(b"d").err(), Some(VfsError::NoEnt));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_an_unsigned_hash_volume_mounts_writable_and_hashes_names_unsigned() {
        // #313 (#308's guard before it): on a volume whose superblock says
        // its htree directories hash unsigned, the vendored `ext4plus`
        // hashes names unsigned. Asked for a writable mount, it is writable
        // (warning nothing); every name `/d` lists, the three with bytes of
        // 0x80 or above too (filed in leaves their signed hashes don't lead
        // to), is looked up by its hash alone (no walk: a read error in the
        // leaf the signed hash leads to doesn't touch it); names with high
        // bytes are created (splitting a leaf, its entries rehashed), found
        // again on a fresh mount, unlinked and a directory removed. With
        // neither hash flag (and `dir_index`) the volume mounts read-only and
        // a non-ASCII miss in an htree directory walks it; with the flag set
        // to signed, the three are ENOENT (the flag drives the hash).
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        /// The blocks `dir.lookup(name)` reads (cache hits too) when `name`
        /// isn't there.
        fn miss_reads(m: &Mnt, dir: &Arc<dyn VfsInode>, name: &[u8]) -> Result<usize, &'static str> {
            let before = m.cache.reads.load(Ordering::Acquire);
            kassert_eq!(dir.lookup(name).err(), Some(VfsError::NoEnt));
            Ok(m.cache.reads.load(Ordering::Acquire) - before)
        }
        let m = mount(UNSIGNED_HASH_IMAGE.to_vec(), 308)?;
        kassert!(!m.fs.read_only());
        let d = m.root.lookup(b"d").map_err(|_| "lookup d")?;
        {
            let inner = m.fs.shared.state.lock();
            let disk = Inode::read(&inner.ext4, ext4_inode(&d)?.disk_inode_index()).map_err(|_| "read d")?;
            kassert!(disk.flags().contains(InodeFlags::DIRECTORY_HTREE));
        }
        let mut out = Vec::new();
        d.readdir(0, &mut out, 256).map_err(|_| "readdir d")?;
        // `.`, `..`, 80 `entry-number-NN` and the three.
        kassert_eq!(out.len(), 85);
        /// Every name in `listed` (`.` and `..` aside) is looked up in `dir`
        /// to the inode listed.
        fn finds_all(dir: &Arc<dyn VfsInode>, listed: &[DirEntry], what: &'static str) -> Result<(), &'static str> {
            for entry in listed.iter().filter(|e| e.name != b"." && e.name != b"..") {
                kassert_eq!(dir.lookup(&entry.name).map_err(|_| what)?.ino(), entry.ino);
            }
            Ok(())
        }
        finds_all(&d, &out, "a listed name isn't found")?;
        for (name, contents) in UNSIGNED_HASH_NAMES {
            kassert!(out.iter().any(|e| e.name == name));
            kassert_eq!(read_all(&d.lookup(name).map_err(|_| "lookup a name with high bytes")?)?, contents.to_vec());
        }

        // A miss is ENOENT, by the hash alone: a non-ASCII miss in `/d`
        // reads as many blocks as an ASCII one (the root block and a leaf).
        let non_ascii = miss_reads(&m, &d, b"\xff\xfe-od")?;
        let ascii = miss_reads(&m, &d, b"entry-number-80")?;
        crate::ktest::diag(format_args!("/d misses read {non_ascii} (non-ASCII) and {ascii} (ASCII) blocks"));
        kassert_eq!(non_ascii, ascii);
        // `\xff\xfe-odd`'s unsigned hash leads to logical leaf 2 (block 135),
        // where it sits; its signed hash to leaf 1 (block 93). A read error
        // in leaf 1 leaves the lookup alone; one in leaf 2 is EIO.
        m.cache.fail_reads_in(93 * 1024, 94 * 1024, 1);
        kassert!(d.lookup(b"\xff\xfe-odd").is_ok());
        m.cache.clear();
        m.cache.fail_reads_in(135 * 1024, 136 * 1024, 1);
        kassert_eq!(d.lookup(b"\xff\xfe-odd").err(), Some(VfsError::Io));
        m.cache.clear();

        // `unsigned_hash_split_names`: the second splits leaf 1, rehashing
        // its 35 entries (`é-utf8` among them).
        let split_names = unsigned_hash_split_names();
        // `stat` gives the size the create that split a leaf left (#357).
        let size_before = d.stat().map_err(|_| "stat d")?.size;
        for (i, name) in split_names.iter().enumerate() {
            kassert_eq!(name.len(), 110);
            let f = d.create(name, NewInode::root(0o644)).map_err(|_| "create a name with high bytes")?;
            f.write_at(0, &[b'0' + i as u8]).map_err(|_| "write")?;
            f.sync(false).map_err(|_| "sync")?;
        }
        let size_after = d.stat().map_err(|_| "stat d after")?.size;
        crate::ktest::diag(format_args!("/d grew from {size_before} to {size_after} bytes"));
        kassert_eq!(size_after, size_before + 1024);
        let sub = d.mkdir(b"\x80-dir", NewInode::root(0o755)).map_err(|_| "mkdir a name with high bytes")?;
        kassert_eq!(d.lookup(b"\x80-dir").map_err(|_| "lookup the new directory")?.ino(), sub.ino());
        drop(sub);
        finds_all(&d, &out, "an old name isn't found after the split")?;
        for (i, name) in split_names.iter().enumerate() {
            kassert_eq!(read_all(&d.lookup(name).map_err(|_| "lookup a new name")?)?, vec![b'0' + i as u8]);
        }
        // Found again from the disk, through a fresh mount.
        let on_disk = remount_ro(&m, 313)?;
        let ro_d = on_disk.root_inode().lookup(b"d").map_err(|_| "ro lookup d")?;
        finds_all(&ro_d, &out, "ro: an old name isn't found")?;
        for (i, name) in split_names.iter().enumerate() {
            kassert_eq!(read_all(&ro_d.lookup(name).map_err(|_| "ro: lookup a new name")?)?, vec![b'0' + i as u8]);
        }
        kassert!(ro_d.lookup(b"\x80-dir").is_ok());
        drop((ro_d, on_disk));
        // Unlink and rmdir.
        for (name, _) in UNSIGNED_HASH_NAMES {
            d.unlink(name).map_err(|_| "unlink a name with high bytes")?;
            kassert_eq!(d.lookup(name).err(), Some(VfsError::NoEnt));
        }
        d.unlink(&split_names[1]).map_err(|_| "unlink a new name")?;
        d.rmdir(b"\x80-dir").map_err(|_| "rmdir a name with high bytes")?;
        let on_disk = remount_ro(&m, 314)?;
        let ro_d = on_disk.root_inode().lookup(b"d").map_err(|_| "ro lookup d (2)")?;
        for name in UNSIGNED_HASH_NAMES.iter().map(|(n, _)| *n).chain([&split_names[1][..], b"\x80-dir"]) {
            kassert_eq!(ro_d.lookup(name).err(), Some(VfsError::NoEnt));
        }
        kassert!(ro_d.lookup(&split_names[2]).is_ok());
        drop((ro_d, on_disk, d, m));

        // The same bytes with `s_flags` changed.
        let s_flags = 1024 + S_FLAGS_OFFSET;
        let with_s_flags = |value: u8, dir_index: bool| {
            let mut img = UNSIGNED_HASH_IMAGE.to_vec();
            img[s_flags] = value;
            if !dir_index {
                img[1024 + COMPAT_OFFSET] &= !(COMPAT_DIR_INDEX as u8);
            }
            img
        };
        kassert_eq!(UNSIGNED_HASH_IMAGE[s_flags], 0x2);
        kassert_eq!(UNSIGNED_HASH_IMAGE[1024 + COMPAT_OFFSET] as u32 & COMPAT_DIR_INDEX, COMPAT_DIR_INDEX);

        // Neither hash flag, with `dir_index`: Linux may have indexed `/d`
        // unsigned without leaving a flag, so the volume mounts read-only
        // (its warning, naming the flags' absence, is pinned by
        // test_ktest.py's VFS_EXACT_LINES); every listed name is looked up,
        // the three by a walk after `ext4plus`'s signed hash misses them.
        let m = mount(with_s_flags(0x0, true), 310)?;
        kassert!(m.fs.read_only());
        let d = m.root.lookup(b"d").map_err(|_| "lookup d (no flag)")?;
        finds_all(&d, &out, "a listed name isn't found (no flag)")?;
        for (name, contents) in UNSIGNED_HASH_NAMES {
            kassert_eq!(
                read_all(&d.lookup(name).map_err(|_| "lookup a name with high bytes (no flag)")?)?,
                contents.to_vec()
            );
            kassert_eq!(d.unlink(name).err(), Some(VfsError::RoFs));
        }
        // A non-ASCII miss in `/d` (htree) walks every block, so it reads
        // more than an ASCII miss (a hash lookup); in `/` (one linear block)
        // the two read alike.
        let non_ascii = miss_reads(&m, &d, b"\xff\xfe-od")?;
        let ascii = miss_reads(&m, &d, b"entry-number-80")?;
        crate::ktest::diag(format_args!("no flag: /d misses read {non_ascii} (non-ASCII) and {ascii} (ASCII) blocks"));
        kassert!(ascii < non_ascii);
        kassert_eq!(miss_reads(&m, &m.root, b"\xff\xfe-od")?, miss_reads(&m, &m.root, b"absent")?);
        // A read error during the walk is EIO, never ENOENT: `\xff\xfe-odd`'s
        // signed hash leads to leaf 1 (block 93), so the walk is the first to
        // read leaf 2 (block 135, where the entry sits).
        m.cache.fail_reads_in(135 * 1024, 136 * 1024, 1);
        kassert_eq!(d.lookup(b"\xff\xfe-odd").err(), Some(VfsError::Io));
        m.cache.clear();
        kassert!(d.lookup(b"\xff\xfe-odd").is_ok());
        // And only a miss walks: a read error in the hash lookup itself (leaf
        // 1, block 93) is that error, not a walk that would find the name.
        m.cache.fail_reads_in(93 * 1024, 94 * 1024, 1);
        kassert_eq!(d.lookup(b"\xff\xfe-odd").err(), Some(VfsError::Io));
        m.cache.clear();
        kassert_eq!(m.root.rmdir(b"d").err(), Some(VfsError::RoFs));
        kassert_eq!(d.create(b"new", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        drop((d, m));

        // Neither flag without `dir_index` mounts writable, warning nothing.
        let m = mount(with_s_flags(0x0, false), 311)?;
        kassert!(!m.fs.read_only());
        drop(m);

        // A journal needing recovery outranks neither hash flag: its warning
        // names the journal and shows no `s_flags` (pinned likewise).
        let mut img = with_s_flags(0x0, true);
        img[1024 + 0x60] |= 0x4; // incompat RECOVERY
        let m = mount(img, 312)?;
        kassert!(m.fs.read_only());
        drop(m);

        // Both flags: unsigned, as Linux reads it (0x2 first). Writable,
        // warning nothing, and the three found by their unsigned hashes.
        let m = mount(with_s_flags(0x3, true), 315)?;
        kassert!(!m.fs.read_only());
        let d = m.root.lookup(b"d").map_err(|_| "lookup d (both flags)")?;
        for (name, contents) in UNSIGNED_HASH_NAMES {
            kassert_eq!(read_all(&d.lookup(name).map_err(|_| "lookup (both flags)")?)?, contents.to_vec());
        }
        drop((d, m));

        // The flag set to signed (`/d` still indexed by the unsigned hash):
        // the volume mounts writable, warning nothing, and gets no walk:
        // `ext4plus`'s signed hash misses each of the three. An ASCII name
        // hashes alike either way.
        let m = mount(with_s_flags(0x1, true), 309)?;
        kassert!(!m.fs.read_only());
        let d = m.root.lookup(b"d").map_err(|_| "lookup d (signed)")?;
        for (name, _) in UNSIGNED_HASH_NAMES {
            kassert_eq!(d.lookup(name).err(), Some(VfsError::NoEnt));
        }
        kassert!(d.lookup(b"entry-number-42").is_ok());
        // In `/`, not `/d`: a name added to `/d` would be filed by the signed
        // hash in a directory indexed by the unsigned one.
        m.root.create(b"new", NewInode::root(0o644)).map_err(|_| "create on the signed volume")?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_directory_grown_by_ext4plus_stats_its_size_on_disk() {
        // #357: `ext4plus` grows a directory by a block inside `Dir::link`
        // (an entry that doesn't fit a linear directory, an htree leaf
        // split). After a create, link, rename into it, mkdir or symlink that
        // grew it, `stat` gives the size and blocks its inode on disk has, as
        // a fresh mount does, from memory (it answers alike while reads of
        // the inode fail). A removed directory's `stat` keeps its own
        // values, even once its inode number is another file's.
        use self::ktest_util::*;
        use crate::kassert_eq;
        /// `dir`'s (size, 512-byte blocks) by `stat`.
        fn by_stat(dir: &Arc<dyn VfsInode>) -> Result<(u64, u64), &'static str> {
            let st = dir.stat().map_err(|_| "stat")?;
            Ok((st.size, st.blocks))
        }
        /// `dir`'s (size, 512-byte blocks) from its inode on disk.
        fn on_disk(m: &Mnt, dir: &Arc<dyn VfsInode>) -> Result<(u64, u64), &'static str> {
            let inner = m.fs.shared.state.lock();
            let disk = Inode::read(&inner.ext4, ext4_inode(dir)?.disk_inode_index()).map_err(|_| "read")?;
            Ok((disk.size_in_bytes(), disk.blocks()))
        }
        /// `stat` agrees with the disk and with a fresh mount, and the
        /// directory grew by one block.
        fn grew_by_a_block(
            m: &Mnt,
            dir: &Arc<dyn VfsInode>,
            name: &[u8],
            before: (u64, u64),
            block: u64,
            minor: u32,
        ) -> Result<(), &'static str> {
            let (stat, disk) = (by_stat(dir)?, on_disk(m, dir)?);
            crate::ktest::diag(format_args!(
                "{}: {before:?} -> stat {stat:?}, disk {disk:?}",
                lumen_vfs::Escaped(name)
            ));
            kassert_eq!(disk.0, before.0 + block);
            kassert_eq!(stat, disk);
            let ro = remount_ro(m, minor)?;
            kassert_eq!(by_stat(&ro.root_inode().lookup(name).map_err(|_| "ro lookup")?)?, disk);
            Ok(())
        }
        /// `stat` reads only memory: with every read of `dir`'s inode
        /// failing, it still answers, alike.
        fn stats_from_memory(m: &Mnt, dir: &Arc<dyn VfsInode>) -> Result<(), &'static str> {
            let at = inode_offset(&m.fs, ext4_inode(dir)?.disk_ino)?;
            let before = by_stat(dir)?;
            m.cache.fail_reads_in(at, at + 1, usize::MAX);
            let during = by_stat(dir);
            m.cache.clear();
            kassert_eq!(during?, before);
            Ok(())
        }
        // A 255-byte name: 264 bytes of entry, so 15 fill a 4 KiB block of a
        // linear directory after `.` and `..` (24 bytes), and a 16th grows it.
        let long = |c: u8| [&[c][..], &[b'x'; 254][..]].concat();
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 357)?;
        // Hard links (the image has few free inodes): 16 grow `lin`.
        let lin = m.root.mkdir(b"lin", NewInode::root(0o755)).map_err(|_| "mkdir lin")?;
        let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
        let before = by_stat(&lin)?;
        for c in b'a'..b'a' + 16 {
            lin.link(&long(c), &f).map_err(|_| "link")?;
        }
        grew_by_a_block(&m, &lin, b"lin", before, 4096, 358)?;
        // Renames into `ren`: 16 of `lin`'s links, moved.
        let ren = m.root.mkdir(b"ren", NewInode::root(0o755)).map_err(|_| "mkdir ren")?;
        let before = by_stat(&ren)?;
        for c in b'a'..b'a' + 16 {
            lin.rename(&long(c), &ren, &long(c), RenameFlags(0)).map_err(|_| "rename")?;
        }
        grew_by_a_block(&m, &ren, b"ren", before, 4096, 359)?;
        // 15 links, then a mkdir grows `mk`; then a symlink grows `sy`.
        for (dir_name, last) in [(&b"mk"[..], 0u8), (b"sy", 1)] {
            let dir = m.root.mkdir(dir_name, NewInode::root(0o755)).map_err(|_| "mkdir")?;
            for c in b'a'..b'a' + 15 {
                dir.link(&long(c), &f).map_err(|_| "link")?;
            }
            let before = by_stat(&dir)?;
            if last == 0 {
                dir.mkdir(&long(b'z'), NewInode::root(0o755)).map_err(|_| "mkdir the 16th")?;
            } else {
                dir.symlink(&long(b'z'), b"f", NewInode::root(0o777)).map_err(|_| "symlink the 16th")?;
            }
            grew_by_a_block(&m, &dir, dir_name, before, 4096, 360 + u32::from(last))?;
        }

        // A removed directory still held: `stat` keeps its own values, even
        // once a new file takes its inode number.
        let gone = m.root.mkdir(b"gone", NewInode::root(0o755)).map_err(|_| "mkdir gone")?;
        let held = by_stat(&gone)?;
        m.root.rmdir(b"gone").map_err(|_| "rmdir gone")?;
        let reuse = m.root.create(b"reuse", NewInode::root(0o644)).map_err(|_| "create reuse")?;
        kassert_eq!(ext4_inode(&reuse)?.disk_ino, ext4_inode(&gone)?.disk_ino);
        kassert_eq!(by_stat(&gone)?, held);
        kassert_eq!(gone.stat().map_err(|_| "stat gone")?.inode_type, InodeType::Dir);
        stats_from_memory(&m, &lin)?;
        stats_from_memory(&m, &ren)?;
        drop((gone, reuse, f, lin, ren, m));

        // An htree directory: `unsigned_hash_split_names` split leaf 1 of
        // UNSIGNED_HASH_IMAGE's `/d`.
        let m = mount(UNSIGNED_HASH_IMAGE.to_vec(), 362)?;
        let d = m.root.lookup(b"d").map_err(|_| "lookup d")?;
        let before = by_stat(&d)?;
        for name in unsigned_hash_split_names() {
            d.create(&name, NewInode::root(0o644)).map_err(|_| "create")?;
        }
        grew_by_a_block(&m, &d, b"d", before, 1024, 363)?;
        stats_from_memory(&m, &d)?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_failed_page_writeback_errors_the_volume_as_eio() {
        // The first page's allocation preserves its EIO (#350); the
        // volume goes read-only and writeback stops there (#349), leaving
        // the other pages dirty in memory, never written.
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 239)?;
        let f = m.root.create(b"pages", NewInode::root(0o644)).map_err(|_| "create")?;
        let data = pattern(3 * PAGE_SIZE, 5);
        f.write_at(0, &data).map_err(|_| "write")?;
        m.cache.arm_write(1); // the first page's block allocation, as it happens
        kassert_eq!(f.sync(false), Err(VfsError::Io));
        crate::kassert!(m.fs.errored());
        m.cache.clear();
        let f4 = m.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live")?;
        kassert_eq!(f4.reclaim_clean_pages(16), 0); // none written
        // No retry writes them.
        crate::kassert!(went_read_only(&m));
        kassert_eq!(f.sync(false).err(), Some(VfsError::Io));
        kassert_eq!(read_all(&f)?, data);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_corrupt_block_address_is_an_io_error() {
        use crate::kassert_eq;
        for e in [BlockError::OutOfRange, BlockError::Unaligned] {
            kassert_eq!(map_ext4_err(Ext4Error::Io(box_bcache_err(e))), VfsError::Io);
        }
        kassert_eq!(map_ext4_err(Ext4Error::Io(box_bcache_err(BlockError::ReadOnly))), VfsError::RoFs);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_reclaim_dirty_preserves_dirty_on_write_error() {
        use self::ktest_util::*;
        use crate::kassert_eq;
        use core::sync::atomic::Ordering as O;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 222)?;
        let f = m.root.create(b"r", NewInode::root(0o644)).map_err(|_| "create")?;
        let data = pattern(2 * PAGE_SIZE, 9);
        f.write_at(0, &data).map_err(|_| "write")?;
        let f4 = m.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live")?;
        m.cache.fail_writes.store(true, O::Release);
        kassert_eq!(f4.reclaim_dirty_pages(16), 0);
        kassert_eq!(f4.reclaim_clean_pages(16), 0); // nothing was dropped as clean
        m.cache.clear();
        // Then the volume went read-only (#349): the pages stay dirty, in
        // memory, never written or dropped.
        crate::kassert!(went_read_only(&m));
        kassert_eq!(f.sync(false).err(), Some(VfsError::Io));
        kassert_eq!(f4.reclaim_dirty_pages(16), 0);
        kassert_eq!(read_all(&f)?, data);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_flush_persists_mtime() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 224)?;
        let f = m.root.create(b"t", NewInode::root(0o644)).map_err(|_| "create")?;
        f.sync(false).map_err(|_| "sync 1")?;
        let created = f.stat().map_err(|_| "stat 1")?.mtime;
        crate::time::sleep(2_000_000);
        f.write_at(0, b"later").map_err(|_| "write")?;
        let written = f.stat().map_err(|_| "stat 2")?.mtime;
        kassert!(written != created);
        f.sync(false).map_err(|_| "sync 2")?;
        let ro = remount_ro(&m, 225)?;
        let on_disk = ro.root_inode().lookup(b"t").map_err(|_| "ro lookup")?.stat().map_err(|_| "ro stat")?.mtime;
        kassert_eq!(on_disk, written);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_cross_directory_rename_moves_the_parent_link() {
        use self::ktest_util::*;
        use crate::kassert_eq;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 226)?;
        let a = m.root.mkdir(b"a", NewInode::root(0o755)).map_err(|_| "mkdir a")?;
        let b = m.root.mkdir(b"b", NewInode::root(0o755)).map_err(|_| "mkdir b")?;
        a.mkdir(b"sub", NewInode::root(0o755)).map_err(|_| "mkdir sub")?;
        kassert_eq!(a.stat().map_err(|_| "stat a")?.nlink, 3);
        a.rename(b"sub", &b, b"sub", RenameFlags(0)).map_err(|_| "rename")?;
        kassert_eq!(a.stat().map_err(|_| "stat a")?.nlink, 2);
        kassert_eq!(b.stat().map_err(|_| "stat b")?.nlink, 3);
        m.fs.sync().map_err(|_| "sync")?;
        let ro = remount_ro(&m, 227)?;
        let ro_root = ro.root_inode();
        kassert_eq!(ro_root.lookup(b"a").map_err(|_| "ro a")?.stat().map_err(|_| "ro stat a")?.nlink, 2);
        let ro_b = ro_root.lookup(b"b").map_err(|_| "ro b")?;
        kassert_eq!(ro_b.stat().map_err(|_| "ro stat b")?.nlink, 3);
        let ro_sub = ro_b.lookup(b"sub").map_err(|_| "ro sub")?;
        kassert_eq!(ro_sub.lookup(b"..").map_err(|_| "ro ..")?.ino(), ro_b.ino());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_failed_rename_over_keeps_the_target() {
        // Fail each write of a rename over an existing target once, for each
        // kind of target, closed and held open. If the source didn't land at
        // the target's name, the rename reported an error and the target is
        // still there, with its data and link counts, and nothing was
        // allocated or freed (as a read-only remount sees it). If it landed,
        // the source is at the name and its old name is gone.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use self::{SWEPT_DST as DST, SWEPT_SRC as SRC};
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        const LINK: &[u8] = b"inline/target";
        // The adapter keeps no inode alive by itself (the VFS's inode cache
        // does that): hold each one until the fixture is synced.
        fn file(
            dir: &Arc<dyn VfsInode>,
            name: &str,
            data: &[u8],
            keep: &mut Vec<Arc<dyn VfsInode>>,
        ) -> Result<(), &'static str> {
            let f = dir.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create")?;
            kassert_eq!(f.write_at(0, data).map_err(|_| "write")?, data.len());
            keep.push(f);
            Ok(())
        }
        type Parents = (Arc<dyn VfsInode>, Arc<dyn VfsInode>);
        // Where the rename goes: (source parent, target parent), `a` and `b`
        // for the cross-directory kinds, else the root for both.
        fn parents(root: &Arc<dyn VfsInode>, kind: &str) -> Result<Parents, &'static str> {
            if kind.starts_with("cross") {
                Ok((root.lookup(b"a").map_err(|_| "a")?, root.lookup(b"b").map_err(|_| "b")?))
            } else {
                Ok((Arc::clone(root), Arc::clone(root)))
            }
        }
        fn is_target(inode: &Arc<dyn VfsInode>, kind: &str) -> Result<bool, &'static str> {
            Ok(match kind {
                "symlink" => inode.readlink().map_err(|_| "readlink")? == LINK,
                "dir" | "crossdir" => inode.inode_type() == InodeType::Dir && inode.lookup(b"inner").is_err(),
                _ => read_all(inode)? == DST,
            })
        }
        fn is_source(inode: &Arc<dyn VfsInode>, kind: &str) -> Result<bool, &'static str> {
            Ok(match kind {
                "dir" | "crossdir" => read_all(&inode.lookup(b"inner").map_err(|_| "inner")?)? == SRC,
                _ => read_all(inode)? == SRC,
            })
        }
        let quota_before = page_cache::DETACHED_QUOTA.used_pages();
        let mut minor = 240;
        for kind in ["file", "cross", "linked", "symlink", "dir", "crossdir"] {
            let is_dir = kind.ends_with("dir");
            // Whether the target loses its last link, and the blocks it holds.
            let (last_link, target_blocks) = match kind {
                "linked" => (false, 0),
                "symlink" => (true, 0),
                _ => (true, 1),
            };
            let img = {
                let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), minor)?;
                if kind.starts_with("cross") {
                    m.root.mkdir(b"a", NewInode::root(0o755)).map_err(|_| "mkdir a")?;
                    m.root.mkdir(b"b", NewInode::root(0o755)).map_err(|_| "mkdir b")?;
                }
                let (sp, dp) = parents(&m.root, kind)?;
                let mut keep = Vec::new();
                if is_dir {
                    let src = sp.mkdir(b"src", NewInode::root(0o755)).map_err(|_| "mkdir src")?;
                    file(&src, "inner", SRC, &mut keep)?;
                    dp.mkdir(b"dst", NewInode::root(0o755)).map_err(|_| "mkdir dst")?;
                } else {
                    file(&sp, "src", SRC, &mut keep)?;
                    if kind == "symlink" {
                        dp.symlink(b"dst", LINK, NewInode::root(0o777)).map_err(|_| "symlink")?;
                    } else {
                        file(&dp, "dst", DST, &mut keep)?;
                    }
                    if kind == "linked" {
                        let dst = dp.lookup(b"dst").map_err(|_| "dst")?;
                        dp.link(b"dst2", &dst).map_err(|_| "link dst2")?;
                    }
                }
                m.fs.sync().map_err(|_| "sync")?;
                drop(keep);
                image(&m)?
            };
            for open in [false, true] {
                let mut k = 1;
                let mut kept = 0;
                loop {
                    let m = mount(img.clone(), minor)?;
                    let (sp, dp) = parents(&m.root, kind)?;
                    let src = sp.lookup(b"src").map_err(|_| "src")?;
                    let dst = dp.lookup(b"dst").map_err(|_| "dst")?;
                    let (src_ino, dst_ino) = (src.ino(), dst.ino());
                    if open {
                        dst.inc_open_count();
                    }
                    let before = (free_inodes(&m.fs), free_blocks(&m.fs));
                    m.cache.arm_write(k);
                    let res = sp.rename(b"src", &dp, b"dst", RenameFlags(0));
                    let reached = m.cache.writes.load(O::Acquire) >= k;
                    m.cache.clear();
                    let ro = remount_ro(&m, minor + 1)?;
                    let (ro_sp, ro_dp) = parents(&ro.root_inode(), kind)?;
                    let at_dst = ro_dp.lookup(b"dst").map_err(|_| "ro dst")?;
                    if at_dst.ino() == dst_ino {
                        // The source didn't land: an error, and nothing changed.
                        kassert!(res.is_err());
                        kept += 1;
                        if !is_target(&at_dst, kind)? {
                            crate::ktest::diag(format_args!(
                                "{kind} open={open} k={k} res={res:?}: target reads {:?}",
                                read_all(&at_dst).map(|v| alloc::string::String::from_utf8_lossy(&v).into_owned())
                            ));
                        }
                        kassert!(is_target(&at_dst, kind)?);
                        let ro_src = ro_sp.lookup(b"src").map_err(|_| "ro src")?;
                        kassert_eq!(ro_src.ino(), src_ino);
                        kassert!(is_source(&ro_src, kind)?);
                        kassert_eq!((free_inodes(&ro), free_blocks(&ro)), before);
                        kassert!(!dst.is_detached());
                        kassert_eq!(dst.stat().map_err(|_| "stat dst")?.nlink, at_dst.stat().map_err(|_| "ro")?.nlink);
                        kassert_eq!(src.stat().map_err(|_| "stat src")?.nlink, ro_src.stat().map_err(|_| "ro")?.nlink);
                        kassert_eq!(sp.stat().map_err(|_| "stat sp")?.nlink, ro_sp.stat().map_err(|_| "ro")?.nlink);
                        kassert_eq!(dp.stat().map_err(|_| "stat dp")?.nlink, ro_dp.stat().map_err(|_| "ro")?.nlink);
                        kassert_eq!(dp.lookup(b"dst").map_err(|_| "live dst")?.ino(), dst_ino);
                    } else {
                        // The source landed (`Ok`, or an error after it did).
                        kassert_eq!(at_dst.ino(), src_ino);
                        kassert!(is_source(&at_dst, kind)?);
                        kassert!(ro_sp.lookup(b"src").is_err());
                        if kind == "linked" {
                            let other = ro_dp.lookup(b"dst2").map_err(|_| "ro dst2")?;
                            kassert_eq!(other.ino(), dst_ino);
                            kassert!(is_target(&other, kind)?);
                            kassert_eq!(dst.stat().map_err(|_| "stat dst")?.nlink, 1);
                            kassert_eq!(dp.lookup(b"dst2").map_err(|_| "dst2")?.stat().map_err(|_| "stat")?.nlink, 1);
                            // A fault on the count's own write leaves the disk
                            // one high for good (the volume read-only, #349;
                            // the true count is kept in memory, and logged).
                            if !reached {
                                kassert_eq!(other.stat().map_err(|_| "ro")?.nlink, 1);
                            }
                        } else if open {
                            kassert!(dst.is_detached());
                            kassert!(is_target(&dst, kind)?);
                        } else {
                            kassert_eq!(dst.stat().map_err(|_| "stat dst")?.nlink, 0);
                        }
                        // Freed, or (a fault while freeing it) left for e2fsck.
                        kassert!(free_inodes(&ro) >= before.0);
                        if res.is_ok() && !reached {
                            // No fault at all: exactly the target's inode and
                            // blocks came back, and memory agrees with disk.
                            let freed = u32::from(last_link);
                            kassert_eq!(
                                (free_inodes(&ro), free_blocks(&ro)),
                                (before.0 + freed, before.1 + target_blocks)
                            );
                            kassert_eq!(
                                src.stat().map_err(|_| "stat src")?.nlink,
                                at_dst.stat().map_err(|_| "ro")?.nlink
                            );
                            kassert_eq!(sp.stat().map_err(|_| "stat sp")?.nlink, ro_sp.stat().map_err(|_| "ro")?.nlink);
                            kassert_eq!(dp.stat().map_err(|_| "stat dp")?.nlink, ro_dp.stat().map_err(|_| "ro")?.nlink);
                        }
                    }
                    drop((src, dst, sp, dp, at_dst, ro_sp, ro_dp, ro, m));
                    kassert_eq!(page_cache::DETACHED_QUOTA.used_pages(), quota_before);
                    if !reached {
                        kassert!(res.is_ok());
                        break; // every write of this rename has been failed once
                    }
                    k += 1;
                }
                crate::ktest::diag(format_args!("{kind} open={open}: {} writes, target kept {kept}", k - 1));
                kassert!(kept >= 1);
            }
            minor += 2;
        }
        Ok(())
    }
);

/// The renames the read-fault and put-back sweeps fail, each from `a/s`
/// into `b`: the kind's name, whether the source is a directory, the name
/// it goes to in `b` (`t`: there is a target there, of the source's type),
/// and whether it is an exchange.
#[cfg(feature = "ktest")]
const SWEPT_RENAMES: [(&str, bool, &[u8], bool); 6] = [
    ("move", false, b"s", false),
    ("movedir", true, b"s", false),
    ("exchange", false, b"t", true),
    ("exchangedir", true, b"t", true),
    ("over", false, b"t", false),
    ("overdir", true, b"t", false),
];

/// An image with directories `a` and `b`, `a/s` and (when `target`) `b/t`:
/// files holding `SRC` and `DST`, or directories, `a/s` holding a file
/// `inner` (a target directory must be empty).
#[cfg(feature = "ktest")]
fn swept_rename_image(is_dir: bool, target: bool, minor: u32) -> Result<Vec<u8>, &'static str> {
    use self::ktest_util::*;
    let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), minor)?;
    let a = m.root.mkdir(b"a", NewInode::root(0o755)).map_err(|_| "mkdir a")?;
    let b = m.root.mkdir(b"b", NewInode::root(0o755)).map_err(|_| "mkdir b")?;
    let mut keep = Vec::new();
    let file = |dir: &Arc<dyn VfsInode>, name: &[u8], data: &[u8]| -> Result<Arc<dyn VfsInode>, &'static str> {
        let f = dir.create(name, NewInode::root(0o644)).map_err(|_| "create")?;
        crate::kassert_eq!(f.write_at(0, data).map_err(|_| "write")?, data.len());
        Ok(f)
    };
    if is_dir {
        let s = a.mkdir(b"s", NewInode::root(0o755)).map_err(|_| "mkdir s")?;
        keep.push(file(&s, b"inner", SWEPT_SRC)?);
        keep.push(s);
        if target {
            keep.push(b.mkdir(b"t", NewInode::root(0o755)).map_err(|_| "mkdir t")?);
        }
    } else {
        keep.push(file(&a, b"s", SWEPT_SRC)?);
        if target {
            keep.push(file(&b, b"t", SWEPT_DST)?);
        }
    }
    m.fs.sync().map_err(|_| "sync")?;
    drop((keep, a, b));
    image(&m)
}

#[cfg(feature = "ktest")]
const SWEPT_SRC: &[u8] = b"SOURCE";
#[cfg(feature = "ktest")]
const SWEPT_DST: &[u8] = b"TARGET-DATA";

/// Two directories' inodes.
#[cfg(feature = "ktest")]
type DirPair = (Arc<dyn VfsInode>, Arc<dyn VfsInode>);

/// The swept renames' directories `a` and `b` under `root`.
#[cfg(feature = "ktest")]
fn swept_dirs(root: &Arc<dyn VfsInode>) -> Result<DirPair, &'static str> {
    Ok((root.lookup(b"a").map_err(|_| "a")?, root.lookup(b"b").map_err(|_| "b")?))
}

/// Each inode's change and modification times, in memory.
#[cfg(feature = "ktest")]
fn change_times(inodes: &[&Arc<dyn VfsInode>]) -> Result<Vec<(Timespec, Timespec)>, &'static str> {
    inodes.iter().map(|i| i.stat().map(|st| (st.ctime, st.mtime)).map_err(|_| "stat times")).collect()
}

/// How many writes the swept rename of `a/s` to `b/<dst_name>` (`a/<dst_name>`
/// when `within`) makes on `img` without a fault.
#[cfg(feature = "ktest")]
fn swept_writes(
    img: &[u8],
    minor: u32,
    within: bool,
    dst_name: &[u8],
    flags: RenameFlags,
) -> Result<usize, &'static str> {
    use self::ktest_util::mount;
    let m = mount(img.to_vec(), minor)?;
    let (a, b) = swept_dirs(&m.root)?;
    m.cache.arm_write(0);
    a.rename(b"s", if within { &a } else { &b }, dst_name, flags).map_err(|_| "rename without a fault")?;
    Ok(m.cache.writes.load(core::sync::atomic::Ordering::Acquire))
}

/// Whether `inode` is the swept rename's source (`SRC`, or a directory
/// holding it as `inner`) or target (`DST`, or an empty directory).
#[cfg(feature = "ktest")]
fn swept_holds(inode: &Arc<dyn VfsInode>, source: bool) -> Result<bool, &'static str> {
    use self::ktest_util::read_all;
    Ok(match (inode.inode_type() == InodeType::Dir, source) {
        (true, true) => read_all(&inode.lookup(b"inner").map_err(|_| "inner")?)? == SWEPT_SRC,
        (true, false) => inode.lookup(b"inner").is_err(),
        (false, true) => read_all(inode)? == SWEPT_SRC,
        (false, false) => read_all(inode)? == SWEPT_DST,
    })
}

crate::ktest!(
    fn ext4_failed_rename_that_cant_read_back_keeps_every_entry() {
        // Fail each write of a rename once, with reads failing after it:
        // every read, or only the blocks past the inode table (directories
        // and data), so the undo can't read back which entries exist (the
        // read-failure arms of the exchange's and the move's undo, and of
        // a replaced target's retirement); and, for a move without a target,
        // two writes, the second within three of the first, reads failing
        // only after the second. For each kind of `SWEPT_RENAMES`:
        // - a rename that didn't complete reported an error, moved no
        //   time, and left a target it would have replaced with its count
        //   (put back, or nameless if that failed), not freed;
        // - each name left holds its inode's data, and an inode left with
        //   no name (an undo that couldn't read its entries back, logged)
        //   is still allocated, for e2fsck, unless it is a target the
        //   source replaced;
        // - each count in memory is at least the entries on disk (a count
        //   too low frees an inode still named), and once the rename
        //   completed, each parent's is exactly what its entries call for;
        // - the volume went read-only (#349), so nothing more is written;
        // - for each kind and mode, at least one fault left the undo
        //   unable to read back (a nameless inode, or a move's source left
        //   at both names), so reads really failed; and for a move without
        //   a target, every read failing, at least one pair reached
        //   `roll_back`'s read-failure arm.
        // A move's source left at both names is checked as any other state
        // (#322: its count, and its new parent's for a directory, are those
        // with both names, whichever undo left it there).
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let quota_before = page_cache::DETACHED_QUOTA.used_pages();
        let past_itable = ROOT_DIR_BLOCK_4K * 4096;
        for (kind, is_dir, dst_name, exchange) in SWEPT_RENAMES {
            let target = dst_name == b"t";
            let img = swept_rename_image(is_dir, target, 254)?;
            let flags = RenameFlags(if exchange { RenameFlags::EXCHANGE } else { 0 });
            let total = swept_writes(&img, 254, false, dst_name, flags)?;
            // Each write failing alone; and, for a move without a target, two
            // (the second within three of the first) with reads failing only
            // after the second, so the undo of the first can read its
            // entries and then fails itself unread (`roll_back`'s
            // read-failure arm; a rename over a target reaches the same arm,
            // after more writes, and is left to the single faults to keep
            // the run short).
            let pairs = (1..=total)
                .filter(|_| !exchange && !target)
                .flat_map(|c1| (c1 + 1..=c1 + 3).map(move |c2| (c1, Some(c2))));
            let faults: Vec<(usize, Option<usize>)> = (1..=total).map(|k| (k, None)).chain(pairs).collect();
            // The pairs reach `roll_back`'s read-failure arm when, every read
            // failing, the source is left with a floor of the count with
            // both names and no ceiling (the arm's failed raise; a pin from
            // a failed write would bring a ceiling). Only a move without a
            // target is counted: nothing else before its link keeps a floor.
            let both = u32::from(two_name_links(is_dir));
            let counts_unread_undo = !exchange && !target;
            for all_reads in [true, false] {
                let (mut errs, mut nameless, mut doubled, mut unread_undo) = (0, 0, 0, 0);
                for &(c1, c2) in &faults {
                    let m = mount(img.clone(), 254)?;
                    let (a, b) = swept_dirs(&m.root)?;
                    let s = a.lookup(b"s").map_err(|_| "s")?;
                    let t = if target { Some(b.lookup(b"t").map_err(|_| "t")?) } else { None };
                    let t_links = match &t {
                        Some(t) => t.stat().map_err(|_| "stat t")?.nlink,
                        None => 0,
                    };
                    let stamped: Vec<&Arc<dyn VfsInode>> = [&s, &a, &b].into_iter().chain(t.as_ref()).collect();
                    let times_before = change_times(&stamped)?;
                    set_clock(&m.fs, Some(Timespec { sec: 1_900_000_000, nsec: 0 }));
                    match c2 {
                        Some(c2) => {
                            m.cache.arm_write_pair(c1, c2);
                            m.cache.reads_fail_from_fault(2);
                        }
                        None => m.cache.arm_write(c1),
                    }
                    if all_reads {
                        m.cache.reads_fail_after_write_fault.store(true, O::Release);
                    } else {
                        m.cache.fail_reads_in(past_itable, u64::MAX, 0);
                        m.cache.range_reads_fail_after_write_fault.store(true, O::Release);
                    }
                    let res = a.rename(b"s", &b, dst_name, flags);
                    m.cache.clear();
                    errs += usize::from(res.is_err());
                    if counts_unread_undo && all_reads && c2.is_some() {
                        let s_ino = u32::try_from(s.ino()).map_err(|_| "ino")?;
                        let inner = m.fs.shared.state.lock();
                        unread_undo +=
                            usize::from(inner.nlink.floor(s_ino) >= both && inner.nlink.ceiling(s_ino).is_none());
                    }

                    // Which names hold which inode, on disk.
                    let ro = remount_ro(&m, 255)?;
                    let (ro_a, ro_b) = swept_dirs(&ro.root_inode())?;
                    let at_src = ro_a.lookup(b"s").ok();
                    let at_dst = ro_b.lookup(dst_name).ok();
                    let names_of = |ino: u64| {
                        u32::from(at_src.as_ref().is_some_and(|i| i.ino() == ino))
                            + u32::from(at_dst.as_ref().is_some_and(|i| i.ino() == ino))
                    };
                    let s_names = names_of(s.ino());
                    let t_at_src = t.as_ref().is_some_and(|t| at_src.as_ref().is_some_and(|i| i.ino() == t.ino()));
                    let completed = at_dst.as_ref().is_some_and(|i| i.ino() == s.ino())
                        && if exchange { t_at_src } else { at_src.is_none() };
                    if !completed {
                        kassert!(res.is_err());
                        kassert_eq!(change_times(&stamped)?, times_before);
                        if let Some(t) = t.as_ref().filter(|_| !exchange) {
                            kassert_eq!(t.stat().map_err(|_| "stat t")?.nlink, t_links);
                            kassert!(!t.is_detached());
                        }
                    }
                    drop(stamped);
                    doubled += usize::from(!exchange && s_names == 2);
                    for (inode, source) in core::iter::once((&s, true)).chain(t.as_ref().map(|t| (t, false))) {
                        for at in [&at_src, &at_dst].into_iter().flatten().filter(|i| i.ino() == inode.ino()) {
                            kassert!(swept_holds(at, source)?);
                        }
                        if names_of(inode.ino()) == 0 && (source || exchange || !completed) {
                            nameless += 1;
                            kassert!(still_allocated(&ro, inode)?);
                        }
                    }
                    // Counts in memory: never below the entries on disk.
                    let dir_extra = u32::from(is_dir);
                    let subdirs = |at: &Option<Arc<dyn VfsInode>>| {
                        u32::from(at.as_ref().is_some_and(|i| i.inode_type() == InodeType::Dir))
                    };
                    kassert!(s.stat().map_err(|_| "stat s")?.nlink >= s_names + dir_extra);
                    kassert!(b.stat().map_err(|_| "stat b")?.nlink >= 2 + subdirs(&at_dst));
                    if let Some(t) = &t {
                        let t_names = names_of(t.ino());
                        if t_names > 0 {
                            kassert!(t.stat().map_err(|_| "stat t")?.nlink >= t_names + dir_extra);
                        }
                    }
                    kassert!(a.stat().map_err(|_| "stat a")?.nlink >= 2 + subdirs(&at_src));
                    if completed {
                        kassert_eq!(a.stat().map_err(|_| "stat a")?.nlink, 2 + subdirs(&at_src));
                        kassert_eq!(b.stat().map_err(|_| "stat b")?.nlink, 2 + subdirs(&at_dst));
                    }
                    drop((ro_a, ro_b, at_src, at_dst, ro));

                    // The volume went read-only (#349; a create refused):
                    // nothing new can take a number.
                    kassert!(went_read_only(&m));
                    let removed = if is_dir { b.rmdir(dst_name) } else { a.unlink(b"s") };
                    kassert!(removed.is_err());
                    drop((s, t, a, b, m));
                    kassert_eq!(page_cache::DETACHED_QUOTA.used_pages(), quota_before);
                }
                crate::ktest::diag(format_args!(
                    "{kind}, {}: {total} writes, {} faults, {errs} failed, {nameless} inodes left nameless, \
                     {doubled} sources left at both names, {unread_undo} undos of the link unread",
                    if all_reads { "every read failing" } else { "reads past the inode table failing" },
                    faults.len()
                ));
                kassert!(errs >= 1);
                kassert!(nameless + doubled >= 1);
                if counts_unread_undo && all_reads {
                    kassert!(unread_undo >= 1);
                }
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_failed_rename_over_whose_put_back_fails_leaves_the_target_allocated() {
        // A rename over a target (a file, a directory) between directories,
        // with two writes failing (the second within six of the first) or
        // every write from one on: when the move fails and so does putting
        // the target back, the target has no name but keeps its inode, its
        // data and its count (for e2fsck's lost+found; logged), nothing is
        // freed, the source stays where it was, and the rename reported an
        // error.
        // Otherwise the target is back at its name or the source took it.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let quota_before = page_cache::DETACHED_QUOTA.used_pages();
        for (kind, is_dir) in [("over", false), ("overdir", true)] {
            let img = swept_rename_image(is_dir, true, 256)?;
            let total = swept_writes(&img, 256, false, b"t", RenameFlags(0))?;
            let faults = (1..=total)
                .flat_map(|c1| (c1 + 1..=c1 + 6).map(move |c2| (c1, Some(c2))))
                .chain((1..=total).map(|k| (k, None)));
            let (mut orphaned, mut kept, mut landed) = (0, 0, 0);
            for (c1, c2) in faults {
                let m = mount(img.clone(), 256)?;
                let (a, b) = swept_dirs(&m.root)?;
                let s = a.lookup(b"s").map_err(|_| "s")?;
                let t = b.lookup(b"t").map_err(|_| "t")?;
                let t_links = t.stat().map_err(|_| "stat t")?.nlink;
                let before = (free_inodes(&m.fs), free_blocks(&m.fs));
                match c2 {
                    Some(c2) => m.cache.arm_write_pair(c1, c2),
                    None => m.cache.arm_write_from(c1),
                }
                let res = a.rename(b"s", &b, b"t", RenameFlags(0));
                m.cache.clear();
                let ro = remount_ro(&m, 257)?;
                let (ro_a, ro_b) = swept_dirs(&ro.root_inode())?;
                let src_kept = ro_a.lookup(b"s").is_ok_and(|i| i.ino() == s.ino());
                match ro_b.lookup(b"t") {
                    Ok(at) if at.ino() == s.ino() && !src_kept => {
                        landed += 1;
                        kassert!(swept_holds(&at, true)?);
                        kassert!(ro_a.lookup(b"s").is_err());
                    }
                    Ok(at) if at.ino() == t.ino() => {
                        kept += 1;
                        kassert!(res.is_err());
                        kassert!(swept_holds(&at, false)?);
                        kassert_eq!(ro_a.lookup(b"s").map_err(|_| "ro s")?.ino(), s.ino());
                    }
                    // The move failed and so did the put-back: the source
                    // where it was (and at the target's name too when the
                    // move's undo failed as well).
                    at => {
                        orphaned += 1;
                        kassert!(res.is_err());
                        kassert!(at.as_ref().map_or(true, |at| at.ino() == s.ino() && src_kept));
                        let at = ro_a.lookup(b"s").map_err(|_| "ro s")?;
                        kassert_eq!(at.ino(), s.ino());
                        kassert!(swept_holds(&at, true)?);
                        kassert!(still_allocated(&ro, &t)?);
                        kassert_eq!((free_inodes(&ro), free_blocks(&ro)), before);
                        kassert!(!t.is_detached());
                        kassert_eq!(t.stat().map_err(|_| "stat t")?.nlink, t_links);
                        kassert!(swept_holds(&t, false)?);
                    }
                }
                drop((s, t, a, b, ro_a, ro_b, ro, m));
                kassert_eq!(page_cache::DETACHED_QUOTA.used_pages(), quota_before);
            }
            crate::ktest::diag(format_args!(
                "{kind}: {total} writes; target orphaned {orphaned}, kept {kept}, replaced {landed}"
            ));
            kassert!(orphaned >= 1 && kept >= 1 && landed >= 1);
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_directory_move_that_commits_before_failing_fixes_its_parents() {
        // A directory move from `a` to `b` (to a free name, and over an
        // empty directory) and within `a`, with each write in turn landing
        // on the disk but reporting an error, as a device can. Wherever the
        // move committed (the source at its new name, the old name gone),
        // error or not, its parents are fixed as after a move that
        // succeeded (#323): the source's `..` names its new parent, and each
        // parent's count, on disk and in memory, is what its entries call
        // for. Each kind has at least one such move that reported an error
        // (the writes failing in turn include the unlink's own removal of
        // the old entry, the `NotFound` arm's case, and the fix-ups' writes).
        // Two writes landing and failing (the second within three of the
        // first) reach the `NotFound` arm's fix-ups failing too, which it
        // logs; the same holds then.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let nlink = |i: &Arc<dyn VfsInode>| i.stat().map(|st| st.nlink).map_err(|_| "stat");
        // (kind, a target in `b`, the new name, within `a`)
        let kinds: [(&str, bool, &[u8], bool); 3] =
            [("movedir", false, b"s", false), ("overdir", true, b"t", false), ("withindir", false, b"s2", true)];
        for (kind, target, dst_name, within) in kinds {
            let img = swept_rename_image(true, target, 258)?;
            let total = swept_writes(&img, 258, within, dst_name, RenameFlags(0))?;
            let pairs = (1..=total).flat_map(|k| (k + 1..=k + 3).map(move |k2| (k, Some(k2))));
            let (mut committed, mut committed_err) = (0, 0);
            for (k, k2) in (1..=total).map(|k| (k, None)).chain(pairs) {
                let m = mount(img.clone(), 258)?;
                let (a, b) = swept_dirs(&m.root)?;
                let s = a.lookup(b"s").map_err(|_| "s")?;
                let to = if within { &a } else { &b };
                match k2 {
                    Some(k2) => m.cache.arm_write_pair(k, k2),
                    None => m.cache.arm_write(k),
                }
                m.cache.failed_writes_land();
                let res = a.rename(b"s", to, dst_name, RenameFlags(0));
                m.cache.clear();
                let ro = remount_ro(&m, 259)?;
                let (ro_a, ro_b) = swept_dirs(&ro.root_inode())?;
                let ro_to = if within { &ro_a } else { &ro_b };
                let moved = ro_to.lookup(dst_name).ok().filter(|i| i.ino() == s.ino());
                if let Some(moved) = moved.filter(|_| ro_a.lookup(b"s").is_err()) {
                    committed += 1;
                    committed_err += usize::from(res.is_err());
                    kassert_eq!(moved.lookup(b"..").map_err(|_| "ro ..")?.ino(), ro_to.ino());
                    // Within `a`, `a` keeps its subdirectory; between them,
                    // `b` gains it (in place of the target it replaced).
                    let want = if within { (3, 3, 2, 2) } else { (2, 2, 3, 3) };
                    let got = (nlink(&ro_a)?, nlink(&a)?, nlink(&ro_b)?, nlink(&b)?);
                    if got != want {
                        crate::ktest::diag(format_args!(
                            "{kind} k={k} {k2:?} res={res:?}: (a on disk, in memory, b on disk, in memory) {got:?}"
                        ));
                    }
                    kassert_eq!(got, want);
                }
                drop((s, a, b, ro_a, ro_b, ro, m));
            }
            crate::ktest::diag(format_args!(
                "{kind}: {total} writes; committed {committed}, {committed_err} of them with an error"
            ));
            kassert!(committed_err >= 1);
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_failed_exchange_never_writes_a_zero_count_onto_a_nameless_inode() {
        // An exchange (of files, of directories) between `a` and `b`, with
        // three writes failing (each within four of the one before) or every
        // write from one on, so that the undo's own writes and its retries
        // fail too; and again with every read failing from the third failed
        // write on, so that the undo's retries run and then can't read their
        // entries back. Each name left holds its inode's data, each count in
        // memory is at least the names on disk (a file left at both names
        // keeps it, on disk with its bounds too: #322's class; the volume
        // then goes read-only, #349), and an inode the undo leaves with no
        // name keeps a count above 0, on disk (allocated, for e2fsck's
        // lost+found, which a count of 0 would clear instead: #323) and in
        // memory. At least one fault leaves a file nameless, and with reads
        // failing at least one leaves a file at both names.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::kassert;
        use core::sync::atomic::Ordering as O;
        let quota_before = page_cache::DETACHED_QUOTA.used_pages();
        let flags = RenameFlags(RenameFlags::EXCHANGE);
        for (kind, is_dir) in [("exchange", false), ("exchangedir", true)] {
            let img = swept_rename_image(is_dir, true, 260)?;
            let total = swept_writes(&img, 260, false, b"t", flags)?;
            let faults: Vec<(usize, Option<(usize, usize)>)> = (1..=total)
                .flat_map(|c1| {
                    (c1 + 1..=c1 + 4).flat_map(move |c2| (c2 + 1..=c2 + 4).map(move |c3| (c1, Some((c2, c3)))))
                })
                .chain((1..=total).map(|k| (k, None)))
                .collect();
            for reads_fail in [false, true] {
                let (mut runs, mut nameless, mut doubled) = (0, 0, 0);
                for &(c1, rest) in &faults {
                    let m = mount(img.clone(), 260)?;
                    let (a, b) = swept_dirs(&m.root)?;
                    let s = a.lookup(b"s").map_err(|_| "s")?;
                    let t = b.lookup(b"t").map_err(|_| "t")?;
                    match rest {
                        Some((c2, c3)) => m.cache.arm_write_triple(c1, c2, c3),
                        None => m.cache.arm_write_from(c1),
                    }
                    if reads_fail {
                        m.cache.reads_fail_after_write_fault.store(true, O::Release);
                        m.cache.reads_fail_from_fault(3);
                    }
                    let res = a.rename(b"s", &b, b"t", flags);
                    // Reads were failing by the undo's end (its last probe).
                    let reads_failed = m.cache.fail_reads.load(O::Acquire);
                    m.cache.clear();
                    runs += 1;
                    let ro = remount_ro(&m, 261)?;
                    let (ro_a, ro_b) = swept_dirs(&ro.root_inode())?;
                    let at = [ro_a.lookup(b"s").ok(), ro_b.lookup(b"t").ok()];
                    for (inode, source) in [(&s, true), (&t, false)] {
                        let names: Vec<&Arc<dyn VfsInode>> =
                            at.iter().flatten().filter(|i| i.ino() == inode.ino()).collect();
                        for name in &names {
                            kassert!(swept_holds(name, source)?);
                        }
                        let links = inode.stat().map_err(|_| "stat")?.nlink;
                        let names_n = u32::try_from(names.len()).map_err(|_| "names")?;
                        if links < names_n + u32::from(is_dir) {
                            crate::ktest::diag(format_args!(
                                "{kind} reads_fail={reads_fail} faults {c1} {rest:?} res={res:?}: inode {} has {names_n} \
                             names, {links} links in memory, {:?} on disk",
                                inode.ino(),
                                raw_mode_and_links(&ro, u32::try_from(inode.ino()).map_err(|_| "ino")?)?
                            ));
                        }
                        kassert!(links >= names_n + u32::from(is_dir));
                        if names_n == 2 {
                            doubled += usize::from(!reads_fail || reads_failed);
                            // What a later operation reads back (the disk with
                            // the bounds applied) keeps both names too, not
                            // only the count in memory (#322's class).
                            let ino = u32::try_from(inode.ino()).map_err(|_| "ino")?;
                            let raw = raw_mode_and_links(&m.fs, ino)?.1;
                            let bounded = m.fs.shared.state.lock().nlink.apply(ino, u32::from(raw));
                            if bounded < names_n + u32::from(is_dir) {
                                crate::ktest::diag(format_args!(
                                    "{kind} reads_fail={reads_fail} faults {c1} {rest:?}: inode {ino} at both names, \
                                     {raw} links on disk, {bounded} with its bounds"
                                ));
                            }
                            kassert!(bounded >= names_n + u32::from(is_dir));
                        }
                        if names.is_empty() {
                            nameless += 1;
                            let allocated = still_allocated(&ro, inode)?;
                            if !allocated || links == 0 {
                                crate::ktest::diag(format_args!(
                                    "{kind} faults {c1} {rest:?} res={res:?}: inode {} has no name, links {:?} on disk, \
                                 {links} in memory",
                                    inode.ino(),
                                    raw_mode_and_links(&ro, u32::try_from(inode.ino()).map_err(|_| "ino")?)?
                                ));
                            }
                            kassert!(allocated);
                            kassert!(links >= 1);
                        }
                    }
                    // The volume went read-only (#349): no name comes off.
                    kassert!(went_read_only(&m));
                    kassert!(a.unlink(b"s").is_err());
                    drop((s, t, a, b, at, ro_a, ro_b, ro, m));
                    crate::kassert_eq!(page_cache::DETACHED_QUOTA.used_pages(), quota_before);
                }
                crate::ktest::diag(format_args!(
                    "{kind}, reads failing {reads_fail}: {total} writes, {runs} runs; {nameless} inodes left nameless, \
                 {doubled} at both names"
                ));
                if !is_dir {
                    kassert!(nameless >= 1);
                    if reads_fail {
                        kassert!(doubled >= 1);
                    }
                }
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_rmdir_whose_parent_cant_be_read_back_still_lowers_its_count_and_stamps_it() {
        // `rmdir a/sub` with reads of `a`'s inode failing, in two legs:
        // - one read failing, each in turn (the ones before it passing);
        // - each write failing in turn, and every read of `a`'s inode after
        //   it but the first zero to three, so that an unlink failing after
        //   it took the entry out (in `delete_file`) finds the entry gone
        //   and then can't read `a` to lower its count, or (none passing)
        //   can't read `a` to look for the entry at all.
        // Where `sub` went, `sub` is never kept live (no single failed write
        // leaves `delete_file` stopped before its first free, as the unlink
        // ktest's pairs do), `a`'s count in memory is what its entries call
        // for (2), kept as a pin while the disk says otherwise (#325,
        // logged), and its times moved; where `sub` stayed, the rmdir failed
        // and `a` is as it was. A `sub` zeroed on disk is dead in memory (a
        // count of 0). With no read of `a` passing (skip 0, a write failing)
        // and `sub`'s entry gone, a `sub` whose blocks `delete_file` had
        // begun freeing, not yet zeroed, is forgotten like a zeroed one
        // (#330); a write fault makes the volume read-only (#349), so
        // nothing made afterwards can get its blocks. Each leg has at least
        // one rmdir that took the entry out and then couldn't read `a` back,
        // and the second at least one that took rmdir's zeroed-child arm and
        // one that forgot `sub` for its freed blocks.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let img = {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 262)?;
            let a = m.root.mkdir(b"a", NewInode::root(0o755)).map_err(|_| "mkdir a")?;
            a.mkdir(b"sub", NewInode::root(0o755)).map_err(|_| "mkdir sub")?;
            m.fs.sync().map_err(|_| "sync")?;
            drop(a);
            image(&m)?
        };
        let total = {
            let m = mount(img.clone(), 262)?;
            let a = m.root.lookup(b"a").map_err(|_| "a")?;
            m.cache.arm_write(0);
            a.rmdir(b"sub").map_err(|_| "rmdir without a fault")?;
            m.cache.writes.load(O::Acquire)
        };
        let now = Timespec { sec: 1_900_000_000, nsec: 0 };
        // (skip, a write to fail): the first leg's runs, then the second's.
        let first = (0..=64).map(|skip| (skip, None));
        let second = (1..=total).flat_map(|k| (0..=3).map(move |skip| (skip, Some(k))));
        let (mut gone, mut unread, mut freed_unread) = ([0; 2], [0; 2], 0);
        let (mut blocks_freed, mut aliasing_checked, mut kept) = (0, 0, 0);
        let mut first_done = false;
        for (skip, write) in first.chain(second) {
            if first_done && write.is_none() {
                continue;
            }
            let leg = usize::from(write.is_some());
            let m = mount(img.clone(), 262)?;
            let a = m.root.lookup(b"a").map_err(|_| "a")?;
            let sub = a.lookup(b"sub").map_err(|_| "sub")?;
            let a_ino = u32::try_from(a.ino()).map_err(|_| "ino")?;
            let off = inode_offset(&m.fs, a_ino)?;
            let times_before = change_times(&[&a])?;
            set_clock(&m.fs, Some(now));
            match write {
                None => m.cache.fail_reads_in_after(off, off + 1, skip, 1),
                Some(k) => {
                    m.cache.fail_reads_in_after(off, off + 1, skip, 0);
                    m.cache.range_reads_fail_after_write_fault.store(true, O::Release);
                    m.cache.arm_write(k);
                }
            }
            let free_before = free_blocks(&m.fs);
            let zeroed_arm_before = ZEROED_ARM.load(O::Relaxed);
            let freed_arm_before = FREED_BLOCKS_ARM.load(O::Relaxed);
            let res = a.rmdir(b"sub");
            let took_zeroed_arm = ZEROED_ARM.load(O::Relaxed) != zeroed_arm_before;
            let forgot_for_blocks = FREED_BLOCKS_ARM.load(O::Relaxed) != freed_arm_before;
            let left = m.cache.range_reads_left();
            // The first leg's one read failed; the second's write failed and
            // then a read of `a` did.
            let failed_a_read = if write.is_none() { left == 0 } else { left != 0 && left < usize::MAX };
            m.cache.clear();
            if write.is_none() && !failed_a_read {
                res.map_err(|_| "rmdir without a fault")?;
                first_done = true;
                continue;
            }
            let ro = remount_ro(&m, 263)?;
            let ro_a = ro.root_inode().lookup(b"a").map_err(|_| "ro a")?;
            let nlink = a.stat().map_err(|_| "stat a")?.nlink;
            let times = change_times(&[&a])?;
            // Freed: `delete_file` zeroed its mode. (A count of 0 alone is
            // `Dir::unlink`'s first write, the entry maybe still there.)
            let sub_freed = raw_mode_and_links(&ro, u32::try_from(sub.ino()).map_err(|_| "ino")?)?.0 == 0;
            if sub_freed {
                // Never kept live: dead in memory.
                let sub_nlink = sub.stat().map_err(|_| "stat sub")?.nlink;
                if sub_nlink != 0 {
                    crate::ktest::diag(format_args!(
                        "skip={skip} write={write:?} res={res:?}: sub freed on disk, {sub_nlink} links in memory"
                    ));
                }
                kassert_eq!(sub_nlink, 0);
            }
            // A write fault made the volume read-only (#349); a read fault
            // alone doesn't.
            if write.is_some() {
                kassert!(went_read_only(&m));
            } else {
                kassert!(!m.fs.errored());
            }
            let sub_gone = ro_a.lookup(b"sub").is_err();
            let sub_kept = sub.stat().map_err(|_| "stat sub")?.nlink != 0;
            let free_after = free_blocks(&ro);
            // A `sub` forgotten for its freed blocks is dead in memory.
            kassert!(!(forgot_for_blocks && sub_kept));
            if sub_gone && sub_kept {
                // Gone on disk yet kept live (the cautious arm): no run here
                // does (asserted after the loop), so nothing else is checked.
                kept += 1;
                crate::ktest::diag(format_args!(
                    "skip={skip} write={write:?} res={res:?}: sub gone and kept live, free blocks {free_before} -> \
                     {free_after}"
                ));
            } else if sub_gone {
                gone[leg] += 1;
                // A read of `a`'s inode failed after the entry went, the
                // parent's own write (the last) excepted.
                unread[leg] += usize::from(res.is_err() && failed_a_read && write.is_none_or(|k| k < total));
                freed_unread += usize::from(took_zeroed_arm && sub_freed && res.is_err());
                let on_disk = ro_a.stat().map_err(|_| "ro stat a")?.nlink;
                let pin = m.fs.shared.state.lock().nlink.ceiling(a_ino);
                if nlink != 2 || times != [(now, now)] || (on_disk != 2 && pin != Some(2)) {
                    crate::ktest::diag(format_args!(
                        "skip={skip} write={write:?} res={res:?}: sub gone, a has {nlink} links in memory, \
                         {on_disk} on disk, pinned {pin:?}"
                    ));
                }
                kassert_eq!(nlink, 2);
                kassert_eq!(times, [(now, now)]);
                // A disk left at the old count is corrected by the pin.
                kassert!(on_disk == 2 || pin == Some(2));
            } else {
                kassert!(res.is_err());
                kassert_eq!(nlink, 3);
                kassert_eq!(times, times_before);
            }
            if sub_gone && skip == 0 && write.is_some() {
                // A directory made now could get blocks `sub` had (#330),
                // but nothing is made now: the volume is read-only (#349),
                // and so is a create in `sub`.
                aliasing_checked += 1;
                blocks_freed += usize::from(forgot_for_blocks);
                kassert_eq!(m.root.mkdir(b"x", NewInode::root(0o755)).err(), Some(VfsError::RoFs));
                kassert!(sub.create(b"evil", NewInode::root(0o644)).is_err());
            }
            drop((a, sub, ro_a, ro, m));
        }
        crate::ktest::diag(format_args!(
            "one read of a failing: sub removed {}, {} then a unread; {total} writes failing: sub removed {}, {} then \
             a unread, {freed_unread} through the zeroed-child arm",
            gone[0], unread[0], gone[1], unread[1]
        ));
        crate::ktest::diag(format_args!(
            "rmdir, a unread from the fault on: {aliasing_checked} with sub gone, {blocks_freed} forgetting sub for \
             its freed blocks, {kept} keeping it live"
        ));
        kassert!(freed_unread >= 1);
        kassert!(blocks_freed >= 1);
        kassert_eq!(kept, 0);
        // The first leg ended: an rmdir with no read of `a` left to fail.
        if !first_done {
            crate::ktest::diag(format_args!("rmdir read a's inode more than 64 times: the first leg never ended"));
        }
        kassert!(first_done);
        kassert!(unread[0] >= 1 && unread[1] >= 1);
        // A third leg: each write failing, and reads from the block bitmap
        // through `a`'s inode failing after it (`sub`'s inode, after `a`'s,
        // stays readable). Where `sub` went, it is kept live only when
        // whether its blocks were freed can't be told, logged, at least once.
        let (mut gone_unread, mut undecided_runs) = (0, 0);
        for k in 1..=total {
            let m = mount(img.clone(), 262)?;
            let a = m.root.lookup(b"a").map_err(|_| "a")?;
            let sub = a.lookup(b"sub").map_err(|_| "sub")?;
            let a_off = inode_offset(&m.fs, u32::try_from(a.ino()).map_err(|_| "ino")?)?;
            let sub_off = inode_offset(&m.fs, u32::try_from(sub.ino()).map_err(|_| "ino")?)?;
            let bitmap = block_bitmap_offset(&m.fs)?;
            kassert!(bitmap < a_off && a_off < sub_off);
            m.cache.fail_reads_in_after(bitmap, a_off + 1, 0, 0);
            m.cache.range_reads_fail_after_write_fault.store(true, O::Release);
            m.cache.arm_write(k);
            let undecided_before = UNDECIDED_ARM.load(O::Relaxed);
            let res = a.rmdir(b"sub");
            let undecided = UNDECIDED_ARM.load(O::Relaxed) != undecided_before;
            m.cache.clear();
            let ro = remount_ro(&m, 263)?;
            let gone = ro.root_inode().lookup(b"a").map_err(|_| "ro a")?.lookup(b"sub").is_err();
            let sub_kept = sub.stat().map_err(|_| "stat sub")?.nlink != 0;
            if gone && sub_kept && !undecided {
                crate::ktest::diag(format_args!(
                    "bitmap unreadable, write={k} res={res:?}: sub gone, kept live, unlogged"
                ));
            }
            kassert!(!(gone && sub_kept) || undecided);
            // And an undecided `sub` is kept live.
            kassert!(!undecided || sub_kept);
            gone_unread += usize::from(gone);
            undecided_runs += usize::from(undecided);
            drop((a, sub, ro, m));
        }
        crate::ktest::diag(format_args!(
            "rmdir, the bitmap unreadable too: sub gone {gone_unread}, kept live undecided {undecided_runs}"
        ));
        kassert!(undecided_runs >= 1);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_unlink_whose_directory_cant_be_read_back_never_writes_into_freed_blocks() {
        // `unlink a/f` of an open file, each write failing in turn and every
        // read of `a`'s inode failing after it, so an unlink that took the
        // entry out finds `a` unreadable and decides from `f`'s inode. Four
        // legs:
        // - `f` 8 KiB, one extent (4 KiB blocks); each write failing alone
        //   and with the next one (a failed free of a block range is retried
        //   block by block, so it takes two to stop `delete_file` before it
        //   frees anything);
        // - `f` five one-block pieces with a hole after each, so five
        //   extents: a depth-1 tree;
        // - `f` 2 KiB at 12 KiB on 1 KiB blocks with block maps
        //   (`s_first_data_block` 1), its data all under its single indirect
        //   block;
        // - the first leg's `f`, the block bitmap unreadable after the fault
        //   too (reads from it through `a`'s inode failing).
        // In the first three, wherever `f`'s entry went, an `f` whose blocks
        // `delete_file` had begun freeing, not yet zeroed, is forgotten and
        // detached (its writes, in memory, read back through it, #330), and
        // one kept live still owns its blocks (the free count on disk didn't
        // rise: a weaker check, since a pair can clear a block's bit and
        // fail the counts' writes). Every fault makes the volume read-only
        // (#349): no file made afterwards can get `f`'s blocks, and a kept
        // `f`'s writes are refused. Each forgets `f` for its freed blocks at
        // least once, and the first keeps it live at least once.
        // In the fourth, an `f` whose entry went is never forgotten for its
        // freed blocks, and is kept live only when whether they were freed
        // can't be told, logged, at least once.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;

        /// `f`'s pieces (offset, length) in a leg.
        type Pieces = &'static [(u64, usize)];
        const ONE: Pieces = &[(0, 2 * PAGE_SIZE)];
        const P: u64 = PAGE_SIZE as u64;
        const SPREAD: Pieces =
            &[(0, PAGE_SIZE), (2 * P, PAGE_SIZE), (4 * P, PAGE_SIZE), (6 * P, PAGE_SIZE), (8 * P, PAGE_SIZE)];
        const MAPPED: Pieces = &[(12 * 1024, 2048)];

        /// Which faults a leg injects after each write fault.
        #[derive(Clone, Copy, PartialEq)]
        enum Faults {
            /// Each write alone, and with the next one.
            WithPairs,
            /// Each write alone.
            Singles,
            /// Each write alone, the block bitmap unreadable too.
            BitmapUnreadable,
        }

        struct Leg {
            name: &'static str,
            image: Vec<u8>,
            pieces: Pieces,
            faults: Faults,
        }

        /// The image with `a/f` written as `pieces`, synced; `f`'s raw
        /// `i_block` and whether it has the `EXTENTS` flag.
        fn setup(img: Vec<u8>, pieces: Pieces) -> Result<(Vec<u8>, [u8; 60], bool), &'static str> {
            let m = mount(img, 265)?;
            let a = m.root.mkdir(b"a", NewInode::root(0o755)).map_err(|_| "mkdir a")?;
            let f = a.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
            for (i, &(off, len)) in pieces.iter().enumerate() {
                kassert_eq!(f.write_at(off, &pattern(len, 7 + i as u8)).map_err(|_| "write f")?, len);
            }
            m.fs.sync().map_err(|_| "sync")?;
            let ino = u32::try_from(f.ino()).map_err(|_| "ino")?;
            let mut i_block = [0u8; 60];
            let extents = {
                let inner = m.fs.shared.state.lock();
                inner.layout.read_i_block(&inner.bcache, ino, &mut i_block).map_err(|_| "i_block")?;
                let disk = Inode::read(&inner.ext4, NonZeroU32::new(ino).ok_or("ino")?).map_err(|_| "inode")?;
                disk.flags().contains(InodeFlags::EXTENTS)
            };
            drop((f, a));
            Ok((image(&m)?, i_block, extents))
        }

        /// An extent root's depth.
        fn depth(i_block: &[u8; 60]) -> u16 {
            u16::from_le_bytes([i_block[6], i_block[7]])
        }

        /// What one leg saw: runs whose entry went, of them `f` kept live,
        /// forgotten for its freed blocks, and kept live undecided.
        #[derive(Default)]
        struct Seen {
            gone: usize,
            kept: usize,
            freed: usize,
            undecided: usize,
        }

        fn sweep(leg: &Leg) -> Result<Seen, &'static str> {
            let bitmap_unreadable = leg.faults == Faults::BitmapUnreadable;
            let total = {
                let m = mount(leg.image.clone(), 265)?;
                let a = m.root.lookup(b"a").map_err(|_| "a")?;
                m.cache.arm_write(0);
                a.unlink(b"f").map_err(|_| "unlink without a fault")?;
                m.cache.writes.load(O::Acquire)
            };
            let quota_before = page_cache::DETACHED_QUOTA.used_pages();
            let mut seen = Seen::default();
            let runs = (1..=total).flat_map(|k| [(k, false), (k, true)]);
            for (k, pair) in runs.filter(|&(_, pair)| !pair || leg.faults == Faults::WithPairs) {
                let m = mount(leg.image.clone(), 265)?;
                let a = m.root.lookup(b"a").map_err(|_| "a")?;
                let f = a.lookup(b"f").map_err(|_| "f")?;
                f.inc_open_count();
                let a_off = inode_offset(&m.fs, u32::try_from(a.ino()).map_err(|_| "ino")?)?;
                let lo = if bitmap_unreadable {
                    let bitmap = block_bitmap_offset(&m.fs)?;
                    let f_off = inode_offset(&m.fs, u32::try_from(f.ino()).map_err(|_| "ino")?)?;
                    // The bitmap, then `a`'s inode, then `f`'s, which stays
                    // readable.
                    kassert!(bitmap < a_off && a_off < f_off);
                    bitmap
                } else {
                    a_off
                };
                m.cache.fail_reads_in_after(lo, a_off + 1, 0, 0);
                m.cache.range_reads_fail_after_write_fault.store(true, O::Release);
                if pair {
                    m.cache.arm_write_pair(k, k + 1);
                } else {
                    m.cache.arm_write(k);
                }
                let free_before = free_blocks(&m.fs);
                let freed_before = FREED_BLOCKS_ARM.load(O::Relaxed);
                let undecided_before = UNDECIDED_ARM.load(O::Relaxed);
                let res = a.unlink(b"f");
                let forgot_for_blocks = FREED_BLOCKS_ARM.load(O::Relaxed) != freed_before;
                let undecided = UNDECIDED_ARM.load(O::Relaxed) != undecided_before;
                m.cache.clear();
                // Undecided only where the bitmap can't be read.
                kassert!(bitmap_unreadable || !undecided);
                let ro = remount_ro(&m, 266)?;
                let gone = ro.root_inode().lookup(b"a").map_err(|_| "ro a")?.lookup(b"f").is_err();
                let f_kept = f.stat().map_err(|_| "stat f")?.nlink != 0;
                if gone {
                    seen.gone += 1;
                    seen.kept += usize::from(f_kept);
                    seen.freed += usize::from(forgot_for_blocks);
                    seen.undecided += usize::from(undecided);
                    // Forgotten for its freed blocks: dead in memory, detached.
                    kassert!(!(forgot_for_blocks && (f_kept || !f.is_detached())));
                }
                if gone && bitmap_unreadable {
                    // Never judged freed; kept live only undecided (else
                    // zeroed and forgotten).
                    kassert!(!forgot_for_blocks);
                    kassert!(!f_kept || undecided);
                    kassert!(!undecided || f_kept);
                } else if gone {
                    let free_after = free_blocks(&ro);
                    if f_kept && free_after > free_before {
                        crate::ktest::diag(format_args!(
                            "{} write={k} (and the next {pair}) res={res:?}: f gone, kept live, free blocks \
                             {free_before} -> {free_after}",
                            leg.name
                        ));
                    }
                    // Kept live only while nothing was freed.
                    kassert!(!f_kept || free_after <= free_before);
                    // A file made now could get blocks `f` had (#330), but
                    // nothing is made now: the volume is read-only (#349).
                    kassert_eq!(m.root.create(b"g", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
                    let mut wrote = true;
                    for &(off, len) in leg.pieces {
                        wrote &= f.write_at(off, &pattern(len, 99)) == Ok(len);
                    }
                    if forgot_for_blocks {
                        // A detached file's writes, in memory, read back
                        // through it.
                        kassert!(wrote);
                        for &(off, len) in leg.pieces {
                            let mut back = vec![0u8; len];
                            kassert_eq!(f.read_at(off, &mut back).map_err(|_| "read f")?, len);
                            kassert!(back == pattern(len, 99));
                        }
                    } else if f_kept {
                        // A linked one's are refused.
                        kassert!(!wrote);
                    }
                }
                kassert!(went_read_only(&m));
                f.dec_open_count();
                drop((f, a, ro, m));
                kassert_eq!(page_cache::DETACHED_QUOTA.used_pages(), quota_before);
            }
            Ok(seen)
        }

        let (one, i_block, extents) = setup(crate::vfs::build_minimal_ext4_image_blocks(256), ONE)?;
        kassert!(extents && depth(&i_block) == 0);
        let (five, i_block, extents) = setup(crate::vfs::build_minimal_ext4_image_blocks(256), SPREAD)?;
        kassert!(extents && depth(&i_block) == 1);
        let (map, i_block, extents) = setup(build_1k_blockmap_image(512), MAPPED)?;
        // No direct block, a single indirect one.
        kassert!(!extents && i_block[..48].iter().all(|&b| b == 0) && i_block[48..52] != [0; 4]);
        let legs = [
            Leg { name: "one extent", image: one.clone(), pieces: ONE, faults: Faults::WithPairs },
            Leg { name: "a depth-1 tree", image: five, pieces: SPREAD, faults: Faults::Singles },
            Leg { name: "a block map", image: map, pieces: MAPPED, faults: Faults::Singles },
            Leg { name: "the bitmap unreadable", image: one, pieces: ONE, faults: Faults::BitmapUnreadable },
        ];
        for leg in &legs {
            let seen = sweep(leg)?;
            crate::ktest::diag(format_args!(
                "unlink, a unread from the fault on, {}: f gone {}, kept live {}, forgotten for its freed blocks {}, \
                 kept live undecided {}",
                leg.name, seen.gone, seen.kept, seen.freed, seen.undecided
            ));
            match leg.faults {
                Faults::WithPairs => kassert!(seen.freed >= 1 && seen.kept >= 1),
                Faults::Singles => kassert!(seen.freed >= 1),
                Faults::BitmapUnreadable => kassert!(seen.undecided >= 1),
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_unlink_of_a_linked_file_whose_inode_reads_corrupt_keeps_it() {
        // `unlink a/f` of a file with a second name (`a/f2`), each write
        // failing in turn, `a`'s inode unreadable and `f`'s reading back as
        // zeros (corrupt) after it. `delete_file` never runs for a link
        // that isn't the last, so a corrupt read says nothing about the
        // entry: `f` is kept live (its count in memory at least 1, not
        // detached), logged as undecided, at least once, and `f2` still
        // names it with its data.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let data = pattern(PAGE_SIZE, 3);
        let img = {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 267)?;
            let a = m.root.mkdir(b"a", NewInode::root(0o755)).map_err(|_| "mkdir a")?;
            let f = a.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
            kassert_eq!(f.write_at(0, &data).map_err(|_| "write f")?, data.len());
            a.link(b"f2", &f).map_err(|_| "link f2")?;
            m.fs.sync().map_err(|_| "sync")?;
            drop((f, a));
            image(&m)?
        };
        let total = {
            let m = mount(img.clone(), 267)?;
            let a = m.root.lookup(b"a").map_err(|_| "a")?;
            m.cache.arm_write(0);
            a.unlink(b"f").map_err(|_| "unlink without a fault")?;
            m.cache.writes.load(O::Acquire)
        };
        let mut undecided_runs = 0;
        for k in 1..=total {
            let m = mount(img.clone(), 267)?;
            let a = m.root.lookup(b"a").map_err(|_| "a")?;
            let f = a.lookup(b"f").map_err(|_| "f")?;
            let a_off = inode_offset(&m.fs, u32::try_from(a.ino()).map_err(|_| "ino")?)?;
            let f_off = inode_offset(&m.fs, u32::try_from(f.ino()).map_err(|_| "ino")?)?;
            let isz = u64::from(m.fs.shared.state.lock().layout.inode_size);
            m.cache.fail_reads_in_after(a_off, a_off + 1, 0, 0);
            m.cache.range_reads_fail_after_write_fault.store(true, O::Release);
            m.cache.zero_reads_in_after_write_fault(f_off, f_off + isz);
            m.cache.arm_write(k);
            let undecided_before = UNDECIDED_ARM.load(O::Relaxed);
            let res = a.unlink(b"f");
            let undecided = UNDECIDED_ARM.load(O::Relaxed) != undecided_before;
            m.cache.clear();
            let nlink = f.stat().map_err(|_| "stat f")?.nlink;
            if nlink == 0 || f.is_detached() {
                crate::ktest::diag(format_args!("write={k} res={res:?}: f forgotten, {nlink} links in memory"));
            }
            kassert!(nlink >= 1 && !f.is_detached());
            undecided_runs += usize::from(undecided);
            let ro = remount_ro(&m, 268)?;
            let f2 = ro.root_inode().lookup(b"a").map_err(|_| "ro a")?.lookup(b"f2").map_err(|_| "ro f2")?;
            kassert!(read_all(&f2)? == data);
            drop((f, a, f2, ro, m));
        }
        crate::ktest::diag(format_args!(
            "unlink of a linked file, its inode corrupt: {total} writes, {undecided_runs} undecided"
        ));
        kassert!(undecided_runs >= 1);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_bad_group_geometry_refuses_the_mount_and_bigalloc_still_mounts_read_only() {
        // A superblock whose groups have more blocks than a bitmap block has
        // bits refuses the mount, saying which field (one warning, pinned by
        // test_ktest.py). A bigalloc one, whose groups count clusters (more
        // blocks than that, as many clusters as fit), still mounts, read-only.
        use crate::{kassert, kassert_eq};
        let put =
            |img: &mut Vec<u8>, at: usize, v: u32| img[1024 + at..1024 + at + 4].copy_from_slice(&v.to_le_bytes());
        let mut bad = crate::vfs::build_minimal_ext4_image_blocks(64);
        put(&mut bad, 0x20, 8 * 4096 + 1);
        kassert!(self::ktest_util::mount_ro_image(bad, 269).is_err());
        let mut big = crate::vfs::build_minimal_ext4_image_blocks(64);
        let ro_compat = u32::from_le_bytes(big[1024 + 0x64..1024 + 0x68].try_into().unwrap());
        put(&mut big, 0x64, ro_compat | 0x200);
        put(&mut big, 0x20, 16 * 8 * 4096); // blocks per group: 16 per cluster
        put(&mut big, 0x24, 8 * 4096); // clusters per group: one bitmap block's bits
        let m = self::ktest_util::mount(big, 270)?;
        kassert!(m.fs.read_only());
        kassert_eq!(m.root.create(b"x", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_unlink_restores_an_inline_symlink_when_the_directory_cant_be_read_back() {
        // Fail each write of the unlink once, with every read failing after
        // it: wherever the unlink stops, a symlink whose entry survives must
        // still have its target.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::kassert_eq;
        use core::sync::atomic::Ordering as O;
        let mut k = 1;
        let mut survived = 0;
        loop {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 228)?;
            m.root.symlink(b"s", b"inline/target", NewInode::root(0o777)).map_err(|_| "symlink")?;
            m.cache.arm_write(k);
            m.cache.reads_fail_after_write_fault.store(true, O::Release);
            let res = m.root.unlink(b"s");
            let reached = m.cache.writes.load(O::Acquire) >= k;
            m.cache.clear();
            if !reached {
                res.map_err(|_| "unlink without a fault")?;
                break;
            }
            if res.is_err() {
                let ro = remount_ro(&m, 229)?;
                if let Ok(s) = ro.root_inode().lookup(b"s") {
                    survived += 1;
                    kassert_eq!(s.readlink().map_err(|_| "readlink")?, b"inline/target".to_vec());
                }
            }
            k += 1;
        }
        crate::ktest::diag(format_args!("entries that survived a failed unlink: {survived}"));
        crate::kassert!(survived >= 1); // the case this test is about was reached
        Ok(())
    }
);

crate::ktest!(
    fn ext4_unlink_never_restores_onto_a_freed_inode() {
        // Fail each write of the unlink once, with only the directory's
        // reads failing after it, so the adapter decides from the inode
        // itself: an entry that survived keeps its target, and an inode the
        // unlink already zeroed (and maybe freed) gets nothing written back.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let dir_block = ktest_util::ROOT_DIR_BLOCK_4K * 4096;
        let (mut k, mut survived, mut gone) = (1, 0, 0);
        loop {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 236)?;
            m.root.symlink(b"s", b"inline/target", NewInode::root(0o777)).map_err(|_| "symlink")?;
            let ino = u32::try_from(m.root.lookup(b"s").map_err(|_| "lookup")?.ino()).map_err(|_| "ino")?;
            m.cache.fail_reads_in(dir_block, dir_block + 4096, 0);
            m.cache.arm_write(k);
            m.cache.range_reads_fail_after_write_fault.store(true, O::Release);
            let res = m.root.unlink(b"s");
            let reached = m.cache.writes.load(O::Acquire) >= k;
            m.cache.clear();
            if !reached {
                res.map_err(|_| "unlink without a fault")?;
                break;
            }
            if res.is_err() {
                let ro = remount_ro(&m, 237)?;
                if let Ok(s) = ro.root_inode().lookup(b"s") {
                    survived += 1;
                    kassert_eq!(s.readlink().map_err(|_| "readlink")?, b"inline/target".to_vec());
                } else {
                    gone += 1;
                    let (mode, links) = raw_mode_and_links(&ro, ino)?;
                    kassert!(!(mode == 0 && links > 0)); // nothing restored onto a zeroed inode
                }
            }
            k += 1;
        }
        crate::ktest::diag(format_args!("failed unlinks: {survived} kept the entry, {gone} removed it"));
        kassert!(survived >= 1 && gone >= 1);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mmap_page_hands_out_the_cached_page_filled_from_disk() {
        // `vfs::mmap_page` on ext4: the page holding the file's bytes, read
        // from disk when not cached; the same `Arc` again, and the one
        // `read_at`/`write_at` use; pinned while held; refused at the hard
        // limit; `Range` past EOF and `NoDev` for a directory. (The pages'
        // bytes are read here without Lock 5: nothing else uses this mount.)
        use self::ktest_util::*;
        use crate::vfs::mmap_page;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 245)?;
        let data = pattern(PAGE_SIZE + 1000, 3);
        let f = m.root.create(b"map.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.write_at(0, &data).map_err(|_| "write")?, data.len());
        f.sync(false).map_err(|_| "sync")?;
        // A fresh mount of the disk: nothing cached, so the pages are filled
        // from the disk.
        let m2 = mount(image(&m)?, 246)?;
        let g = m2.root.lookup(b"map.bin").map_err(|_| "lookup")?;
        let e = ext4_inode(&g)?;
        kassert_eq!(e.pages.lock().len(), 0);
        let first = mmap_page(&g, 0).map_err(|_| "map page 0")?;
        kassert_eq!(first.file_size(), data.len() as u64);
        kassert!(crate::mm::frame::is_allocated(first.page().phys_frame()));
        let mut got = [0u8; PAGE_SIZE];
        first.page().read_bytes(0, &mut got);
        kassert!(got[..] == data[..PAGE_SIZE]);
        let last = mmap_page(&g, 1).map_err(|_| "map page 1")?;
        last.page().read_bytes(0, &mut got);
        kassert!(got[..1000] == data[PAGE_SIZE..]);
        kassert!(got[1000..].iter().all(|&b| b == 0)); // past EOF: zero
        kassert_eq!(e.pages.lock().len(), 2); // both cached
        // The same page again, and the one the file's writes go to.
        let again = mmap_page(&g, 0).map_err(|_| "map page 0 again")?;
        kassert!(Arc::ptr_eq(again.page(), first.page()));
        drop(again);
        kassert_eq!(g.write_at(10, b"coherent").map_err(|_| "write_at")?, 8);
        first.page().read_bytes(10, &mut got[..8]);
        kassert!(&got[..8] == b"coherent");
        // Held, a page is pinned: reclaim evicts the other (clean, unheld)
        // one but not it.
        g.sync(false).map_err(|_| "sync again")?;
        drop(last);
        e.reclaim_clean_pages(usize::MAX);
        kassert_eq!(e.pages.lock().len(), 1);
        kassert!(Arc::ptr_eq(mmap_page(&g, 0).map_err(|_| "map pinned")?.page(), first.page()));
        // At the cache's hard limit no page is added (mapped pages are
        // pinned, so reclaim couldn't get back under it); a cached one is
        // still handed out. (One warning, the limit crossed.)
        page_cache::set_ext4_limits_for_test(Some((usize::MAX, page_cache::ext4_cached_pages())));
        let missing = mmap_page(&g, 1).err();
        let cached = mmap_page(&g, 0).map(|p| Arc::ptr_eq(p.page(), first.page()));
        page_cache::set_ext4_limits_for_test(None);
        kassert_eq!(missing, Some(VfsError::NoSpc));
        kassert!(matches!(cached, Ok(true)));
        kassert_eq!(e.pages.lock().len(), 1);
        // Past EOF there is no page: `1 << 52` pages is 2^64 bytes, which a
        // plain multiplication wraps to offset 0. Nor in a directory or a
        // symlink.
        kassert_eq!(mmap_page(&g, 2).err(), Some(VfsError::Range));
        kassert_eq!(mmap_page(&g, 1 << 52).err(), Some(VfsError::Range));
        kassert_eq!(mmap_page(&g, u64::MAX).err(), Some(VfsError::Range));
        kassert_eq!(mmap_page(&m2.root, 0).err(), Some(VfsError::NoDev));
        let link = m2.root.symlink(b"link", b"map.bin", NewInode::root(0o777)).map_err(|_| "symlink")?;
        kassert_eq!(mmap_page(&link, 0).err(), Some(VfsError::NoDev));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mmap_page_refuses_an_unlinked_file_nobody_has_open() {
        // An ext4 file unlinked while not open has no blocks left to read
        // (they were freed): `NoEnt`, as `read_at` says, not a page read
        // from freed blocks.
        use self::ktest_util::*;
        use crate::vfs::mmap_page;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 249)?;
        let f = m.root.create(b"gone.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.write_at(0, &pattern(PAGE_SIZE, 5)).map_err(|_| "write")?, PAGE_SIZE);
        f.sync(false).map_err(|_| "sync")?;
        ext4_inode(&f)?.pages.lock().remove_from(0); // nothing cached to hand out
        kassert_eq!(f.open_count(), 0);
        m.root.unlink(b"gone.bin").map_err(|_| "unlink")?;
        kassert!(!f.is_detached());
        kassert_eq!(mmap_page(&f, 0).err(), Some(VfsError::NoEnt));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mmap_page_reports_a_failed_disk_read() {
        // A page fill whose disk read fails: `Io`, nothing cached, and one
        // warning naming the device, inode and page for the failing streak
        // (a mapping's fault turns the error into SIGBUS, which names
        // nothing); the next fill reads the page and ends the streak, so the
        // next failure warns again. Page 1, so a wrong offset shows. (Two
        // warnings in all, pinned by test_ktest.py.)
        use self::ktest_util::*;
        use crate::vfs::mmap_page;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 250)?;
        let data = pattern(2 * PAGE_SIZE, 9);
        let f = m.root.create(b"bad.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.write_at(0, &data).map_err(|_| "write")?, data.len());
        f.sync(false).map_err(|_| "sync")?;
        let e = ext4_inode(&f)?;
        e.pages.lock().remove_from(0); // filled from the disk next
        m.cache.fail_reads.store(true, O::Release);
        let first = mmap_page(&f, 1).err(); // warns
        let second = mmap_page(&f, 1).err(); // same streak: not logged again
        m.cache.clear();
        kassert_eq!(first, Some(VfsError::Io));
        kassert_eq!(second, Some(VfsError::Io));
        kassert_eq!(e.pages.lock().len(), 0);
        let mapped = mmap_page(&f, 1).map_err(|_| "map after the fault")?;
        let mut got = [0u8; PAGE_SIZE];
        mapped.page().read_bytes(0, &mut got);
        kassert!(got[..] == data[PAGE_SIZE..]);
        drop(mapped);
        e.pages.lock().remove_from(0);
        m.cache.fail_reads.store(true, O::Release);
        let third = mmap_page(&f, 1).err(); // a new streak: warns again
        m.cache.clear();
        kassert_eq!(third, Some(VfsError::Io));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_write_whose_fill_read_fails_logs_it_as_a_read_does() {
        // A write over part of a page below the old size fills that page
        // from the disk first, through the read path's fill (`load_page`),
        // and so is logged as a read's is (#321): `note_read_error` sets the
        // streak's errno and warns once per streak, and a fill that reads
        // ends the streak. On a page after the write's first, the write
        // returns short (the pages before it), the error reaching no caller;
        // on its first page, the error is returned and logged too. Two
        // warnings naming page 1 (two streaks), pinned by test_ktest.py.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::Ordering as O;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 199)?;
        let data = pattern(PAGE_SIZE + 5, 17);
        let f = m.root.create(b"fill.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.write_at(0, &data).map_err(|_| "write")?, data.len());
        f.sync(false).map_err(|_| "sync")?;
        let e = ext4_inode(&f)?;
        let eio = VfsError::Io.to_errno();
        e.pages.lock().remove_from(0); // none cached: page 1 is filled from the disk next
        kassert_eq!(e.read_errno.load(O::Acquire), 0);
        m.cache.fail_reads.store(true, O::Release);
        // Page 0 whole (no fill), then page 1's first 10 bytes (a fill).
        let wrote = f.write_at(0, &pattern(PAGE_SIZE + 10, 3));
        m.cache.clear();
        kassert_eq!(wrote, Ok(PAGE_SIZE));
        kassert_eq!(e.read_errno.load(O::Acquire), eio);
        kassert!(e.pages.lock().get(1).is_none());
        kassert_eq!(f.stat().map_err(|_| "stat")?.size, data.len() as u64); // not grown
        // A fill that reads ends the streak (page 0 cached, page 1 filled).
        kassert_eq!(f.write_at(PAGE_SIZE as u64 - 1, b"xy"), Ok(2));
        kassert_eq!(e.read_errno.load(O::Acquire), 0);
        // Its first page's fill failing: the error returned, and logged.
        // (Page 1 written back first, then dropped: filled from the disk.)
        f.sync(false).map_err(|_| "sync page 1")?;
        e.pages.lock().remove_from(1);
        m.cache.fail_reads.store(true, O::Release);
        let first = f.write_at(PAGE_SIZE as u64 + 2, b"y");
        m.cache.clear();
        kassert_eq!(first, Err(VfsError::Io));
        kassert_eq!(e.read_errno.load(O::Acquire), eio);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mmap_page_maps_holes_in_linked_and_detached_files() {
        // A hole in a linked, sparse ext4 file is read from the disk, as
        // zeros. A hole in a detached file (unlinked while open: its blocks
        // are freed, its data held in its pages) gets a zero page from the
        // detached quota, never a read of the freed blocks; the ext4 hard
        // limit doesn't apply to it, and the used-up quota refuses it.
        use self::ktest_util::*;
        use crate::vfs::mmap_page;
        use crate::{kassert, kassert_eq};
        use page_cache::{DETACHED_QUOTA, DETACHED_QUOTA_PAGES, DetachedQuotaGuard, detached_cached_pages};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 251)?;
        let data = pattern(PAGE_SIZE, 13);
        let f = m.root.create(b"sparse.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.write_at(0, &data).map_err(|_| "write")?, PAGE_SIZE);
        f.truncate(4 * PAGE_SIZE as u64).map_err(|_| "truncate")?; // pages 1-3: holes
        f.sync(false).map_err(|_| "sync")?;
        let e = ext4_inode(&f)?;
        let mut got = [0xa5u8; PAGE_SIZE];
        // Linked: page 3 is filled from the disk, as zeros.
        kassert_eq!(e.pages.lock().len(), 1);
        let hole = mmap_page(&f, 3).map_err(|_| "map a linked hole")?;
        hole.page().read_bytes(0, &mut got);
        kassert!(got.iter().all(|&b| b == 0));
        drop(hole);
        e.pages.lock().remove_from(1); // the holes uncached again
        // Open (the checked open reference an open file holds), then unlink:
        // detached, page 0 kept in memory.
        let open = lumen_vfs::OpenGuard::try_new(Arc::clone(&f)).map_err(|_| "open")?;
        m.root.unlink(b"sparse.bin").map_err(|_| "unlink")?;
        kassert!(f.is_detached());
        kassert_eq!(e.pages.lock().len(), 1);
        let before = detached_cached_pages();
        // With the ext4 cache "at its hard limit" (any count is), a detached
        // hole is still mapped: a zero page, counted as detached.
        page_cache::set_ext4_limits_for_test(Some((usize::MAX, 0)));
        let mapped = mmap_page(&f, 1);
        page_cache::set_ext4_limits_for_test(None);
        let mapped = mapped.map_err(|_| "map a detached hole")?;
        got.fill(0xa5);
        mapped.page().read_bytes(0, &mut got);
        kassert!(got.iter().all(|&b| b == 0));
        kassert_eq!(detached_cached_pages(), before + 1);
        kassert_eq!(e.pages.lock().len(), 2);
        // The detached quota used up: the next hole is refused.
        let mut rest = DetachedQuotaGuard::new();
        let reserved = rest.try_reserve(DETACHED_QUOTA_PAGES - DETACHED_QUOTA.used_pages());
        let refused = mmap_page(&f, 2).err();
        drop(rest);
        reserved.map_err(|_| "reserve the rest of the detached quota")?;
        kassert_eq!(refused, Some(VfsError::NoSpc));
        kassert_eq!(detached_cached_pages(), before + 1);
        drop(mapped);
        drop(open);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_shared_mapping_stores_reach_the_disk_after_the_last_unmap() {
        // #266: a `MAP_SHARED` store sets nothing in the page; only the
        // writable-mapping count keeps it dirty. Once the last writable
        // mapping goes the page must still be dirty, so reclaim writes it
        // back instead of dropping it as clean.
        use self::ktest_util::*;
        use crate::vfs::mmap_page;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 247)?;
        let old = pattern(PAGE_SIZE, 11);
        let f = m.root.create(b"shared.bin", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.write_at(0, &old).map_err(|_| "write")?, PAGE_SIZE);
        f.sync(false).map_err(|_| "sync")?; // on disk, and the page clean
        let mapped = mmap_page(&f, 0).map_err(|_| "map")?;
        let page = mapped.page();
        kassert!(!page.is_dirty());
        // A write fault maps it writable (`set_dirty` and the count). A
        // writeback while it is mapped clears `dirty` (checked: the test
        // means nothing if it didn't); then a store through the mapping,
        // which only the CPU sees (and which takes no lock).
        page.set_dirty();
        page.inc_writable_maps();
        f.sync(false).map_err(|_| "sync while mapped")?;
        kassert!(!page.swap_dirty(false)); // the raw bit, not `is_dirty`
        kassert_eq!(page.writable_maps(), 1);
        let new = pattern(PAGE_SIZE, 97);
        page.write_bytes(0, &new);
        // `munmap`: the last writable mapping goes.
        page.dec_writable_maps();
        kassert_eq!(page.writable_maps(), 0);
        let dirty_after_unmap = page.is_dirty();
        drop(mapped);
        // Reclaim: dirty pages written back, then clean unheld ones evicted,
        // so what is read next comes from the disk. (Checked before the
        // dirty bit, so losing the store shows as lost data.)
        let e = ext4_inode(&f)?;
        e.reclaim_dirty_pages(usize::MAX);
        kassert_eq!(e.pages.lock().len(), 0);
        let ro = remount_ro(&m, 248)?;
        kassert!(read_all(&ro.root_inode().lookup(b"shared.bin").map_err(|_| "ro lookup")?)? == new);
        kassert!(read_all(&f)? == new); // read back from the disk
        kassert!(dirty_after_unmap);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_open_racing_unlink_keeps_the_data_or_fails_cleanly() {
        // #262: an unlink landing between the path lookup of an open and the
        // open file description it builds. Gate 6 frees an inode nobody has
        // open, so the reference must already be up by then.
        use self::ktest_util::*;
        use crate::vfs::KernelVfsLock;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFile, OpenFlags, open_inode, open_inode_guarded, unlink_at};
        // Each failure's `VfsError` goes to the TAP diagnostics.
        fn why(what: &'static str) -> impl FnOnce(VfsError) -> &'static str {
            move |e| {
                crate::ktest::diag(format_args!("{what}: {e:?}"));
                what
            }
        }
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 242)?;
        let tables = &m.tables;
        let data = pattern(2 * PAGE_SIZE + 100, 9);
        for name in ["kept", "freed"] {
            let f = m.root.create(name.as_bytes(), NewInode::root(0o644)).map_err(why("create"))?;
            kassert_eq!(f.write_at(0, &data).map_err(why("write"))?, data.len());
            f.sync(false).map_err(why("sync"))?;
        }
        let rd = OpenFlags::from_bits_truncate(OpenFlags::O_RDONLY);

        // The guarded open's reference carries into the open file
        // description: the unlink sees it and detaches, and the file reads
        // its data.
        let opened = open_inode_guarded(tables, None, b"/kept", rd, 0, 0).map_err(why("open kept"))?;
        unlink_at(tables, None, b"/kept", false).map_err(why("unlink kept"))?;
        let of = OpenFile::<KernelVfsLock<u64>>::from_opened(opened).map_err(why("OpenFile::from_opened"))?;
        kassert!(of.inode().is_detached());
        kassert_eq!(of.inode().open_count(), 1);
        kassert_eq!(read_all(of.inode())?, data);
        let kept = Arc::clone(of.inode());
        drop(of);
        kassert_eq!(kept.open_count(), 0);

        // `open_inode` holds no reference once it returns: the unlink frees
        // the inode, and an open file description for it is refused.
        let (inode, path) = open_inode(tables, None, b"/freed", rd, 0, 0).map_err(why("open freed"))?;
        kassert_eq!(inode.open_count(), 0);
        unlink_at(tables, None, b"/freed", false).map_err(why("unlink freed"))?;
        kassert!(!inode.is_detached());
        let res =
            OpenFile::<KernelVfsLock<u64>>::new_unchecked_flags(Arc::clone(&inode), Arc::from(path.as_slice()), rd);
        kassert_eq!(res.err(), Some(VfsError::NoEnt));
        kassert_eq!(inode.open_count(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_the_latch_settles_when_the_last_write_type_operation_ends() {
        // #349: a failed write trips the latch inside one write-type
        // operation; another that begins and ends meanwhile doesn't settle
        // it (the first may still be running its undo, into the cache); the
        // first one's end does, and the line names it, not the other.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 382)?;
        let off = inode_offset(&m.fs, 2)?;
        let outer = m.fs.shared.op("rename");
        m.cache.arm_write(1);
        let failed = m.fs.shared.state.lock().bcache.write_at(off, &[0u8; 4]);
        m.cache.clear();
        kassert!(failed.is_err() && m.fs.errored());
        drop(m.fs.shared.op("fsync"));
        kassert!(!m.cache.frozen() && !m.fs.shared.cache.frozen());
        // An operation through the public API is refused meanwhile, and
        // doesn't settle it either.
        kassert_eq!(m.root.create(b"late", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        kassert!(!m.cache.frozen() && !m.fs.shared.cache.frozen());
        // The cache still takes the running operation's writes.
        kassert!(m.fs.shared.state.lock().bcache.write_at(off, &[0u8; 4]).is_ok());
        drop(outer);
        kassert!(m.fs.shared.cache.frozen() && m.cache.frozen());
        kassert_eq!(crate::desktop::logged(&remount_ro_line("rename", 382))?, 1);
        kassert_eq!(crate::desktop::logged(&remount_ro_line("fsync", 382))?, 0);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_kept_link_count_is_written_before_the_next_unlink() {
        // A count kept in memory while the disk holds another (an undo's
        // write that didn't land, on a volume a read fault left writable)
        // goes on disk before the next unlink of the inode changes it:
        // `store_bounded_links`. Here the disk is made to hold 3 for a file
        // with 2 names, 2 pinned; unlinking one name leaves 1 on disk.
        // Its kept-count line held back with the sweeps' (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 383)?;
        let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?;
        m.root.link(b"g", &f).map_err(|_| "link")?;
        let ino = u32::try_from(f.ino()).map_err(|_| "ino")?;
        let off = inode_offset(&m.fs, ino)?;
        {
            let mut inner = m.fs.shared.state.lock();
            inner.bcache.write_at(off + 0x1a, &3u16.to_le_bytes()).map_err(|_| "raw links_count")?;
            inner.set_nlink_exact(ino, 2);
        }
        kassert_eq!(raw_mode_and_links(&m.fs, ino)?.1, 3);
        m.root.unlink(b"g").map_err(|_| "unlink g")?;
        kassert_eq!(raw_mode_and_links(&m.fs, ino)?.1, 1);
        kassert_eq!(f.stat().map_err(|_| "stat")?.nlink, 1);
        kassert!(!m.fs.errored());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_write_refused_by_the_cache_alone_leaves_the_volume_writable() {
        // #349: a write into the block cache that fails with no device
        // write failing (a failed pre-read, a full cache) errors the
        // operation, not the volume.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 360)?;
        let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?;
        m.cache.fail_writes_uncounted.store(true, Ordering::Release);
        let res = f.set_mode(0o600);
        m.cache.clear();
        kassert_eq!(res, Err(VfsError::Io));
        kassert!(!m.fs.errored() && !m.fs.read_only());
        f.set_mode(0o600).map_err(|_| "chmod after")?;
        m.root.create(b"g", NewInode::root(0o644)).map_err(|_| "create after")?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_write_whose_reclaim_meets_a_failed_write_is_refused() {
        // #349: a `write` runs the global reclaim before it writes; when
        // that reclaim's writeback fails, the volume errors, and the write
        // itself is refused (`EROFS`), not taken into a cache that will
        // never be written back.
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 361)?;
        let res = page_cache::with_reclaim_visible(&m.fs, || -> Result<Result<usize, VfsError>, &'static str> {
            let a = m.root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
            kassert_eq!(a.write_at(0, &pattern(4 * PAGE_SIZE, 3)).map_err(|_| "write a")?, 4 * PAGE_SIZE);
            let b = m.root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
            // Reclaim to nothing: `a`'s dirty pages are written back first.
            page_cache::set_ext4_limits_for_test(Some((0, usize::MAX)));
            m.cache.arm_write(1);
            let pages = page_cache::ext4_cached_pages();
            let res = b.write_at(0, b"x");
            // Refused before it took a page into the cache.
            let taken = page_cache::ext4_cached_pages() - pages;
            page_cache::set_ext4_limits_for_test(None);
            m.cache.clear();
            kassert_eq!(taken, 0);
            Ok(res)
        });
        kassert_eq!(res?, Err(VfsError::RoFs));
        kassert!(went_read_only(&m));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_a_write_error_makes_the_volume_read_only() {
        // #349, `errors=remount-ro`: a write fault in an unlink, a rename
        // and an rmdir, each on a volume of its own. The operation returns
        // `EIO` and leaves its name; from its end on, every write-type
        // operation is `EROFS` (through the VFS, on the adapter's own
        // checks, and through an inode open before); reads keep working;
        // nothing more reaches the device: its bytes, the writes and syncs
        // at the seam stay as they were through the refused writes, `fsync`,
        // `sync`, reclaim and reads cycling every slot of the block cache,
        // which holds dirty blocks (a create's, after the last sync) the
        // device never gets; one line says so; `mount` and `/proc/mounts`
        // show the volume `ro` with the errors noted.
        // Its repeated vfs errors held back from serial (`klog::hold_repeats`).
        let _held = crate::klog::hold_repeats("vfs");
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_shell::pipe::Value;
        use lumen_vfs::{
            OpenFlags, ResolveFlags, link_at, mkdir_at, open_inode, rename_at2, resolve_inode_path, symlink_at,
            unlink_at,
        };
        fn why(what: &'static str) -> impl FnOnce(VfsError) -> &'static str {
            move |e| {
                crate::ktest::diag(format_args!("{what}: {e:?}"));
                what
            }
        }
        fn ext4(inode: &Arc<dyn VfsInode>) -> Result<&Ext4Inode, &'static str> {
            inode.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("not an ext4 inode")
        }
        fn mode_cell(m: &Mnt) -> Value {
            crate::vfs::mount_table_of(&m.tables).rows()[0][3].clone()
        }
        let rf = ResolveFlags { follow_final: false, empty_path: false, require_dir: false };
        let flags = OpenFlags::from_bits_truncate;
        // More pages than the block cache's 64 slots.
        let big = pattern(80 * PAGE_SIZE, 3);
        for (op, minor) in [("unlink", 349u32), ("rename", 350), ("rmdir", 351)] {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), minor)?;
            let t = &m.tables;
            let victim = m.root.create(b"victim", NewInode::root(0o644)).map_err(why("create victim"))?;
            let keep = m.root.create(b"keep", NewInode::root(0o644)).map_err(why("create keep"))?;
            kassert_eq!(keep.write_at(0, b"kept").map_err(why("write keep"))?, 4);
            let b = m.root.create(b"big", NewInode::root(0o644)).map_err(why("create big"))?;
            kassert_eq!(b.write_at(0, &big).map_err(why("write big"))?, big.len());
            let other = m.root.mkdir(b"other", NewInode::root(0o755)).map_err(why("mkdir other"))?;
            drop(m.root.mkdir(b"empty", NewInode::root(0o755)).map_err(why("mkdir empty"))?);
            drop(m.root.mkdir(b"dir", NewInode::root(0o755)).map_err(why("mkdir dir"))?);
            m.fs.sync().map_err(why("sync"))?;
            // Dirty state the device hasn't got: a page and the times of
            // `keep`, and a create's blocks (its directory block, bitmap,
            // descriptor and superblock: blocks reading `big` doesn't
            // touch, so they go cold in the cache).
            kassert_eq!(keep.write_at(0, b"KEPT").map_err(why("rewrite keep"))?, 4);
            drop(other.create(b"x", NewInode::root(0o644)).map_err(why("create other/x"))?);
            kassert_eq!(ext4(&b)?.reclaim_clean_pages(usize::MAX), 80);
            kassert!(!m.fs.read_only() && !m.fs.errored());
            kassert_eq!(mode_cell(&m), Value::Text(String::from("rw")));

            m.cache.arm_write(1);
            let res = match op {
                "unlink" => unlink_at(t, None, b"/victim", false),
                "rename" => rename_at2(t, None, b"/victim", None, b"/moved", RenameFlags::default()),
                _ => unlink_at(t, None, b"/dir", true),
            };
            m.cache.arm_write(0);
            kassert_eq!(res, Err(VfsError::Io));
            let dev = m.dev_bytes();
            let writes = m.cache.writes.load(Ordering::Acquire);
            let syncs = m.cache.syncs.load(Ordering::Acquire);
            kassert!(m.fs.read_only() && m.fs.errored() && m.cache.frozen());
            kassert_eq!(crate::desktop::logged(&remount_ro_line(op, minor))?, 1);

            // Every write-type operation through the VFS.
            let creat = flags(OpenFlags::O_RDWR | OpenFlags::O_CREAT);
            let trunc = flags(OpenFlags::O_WRONLY | OpenFlags::O_TRUNC);
            let refused: [(&str, Result<(), VfsError>); 10] = [
                ("create", open_inode(t, None, b"/new", creat, 0o644, 0).map(drop)),
                ("open O_RDWR", open_inode(t, None, b"/keep", flags(OpenFlags::O_RDWR), 0, 0).map(drop)),
                ("open O_TRUNC", open_inode(t, None, b"/keep", trunc, 0, 0).map(drop)),
                ("mkdir", mkdir_at(t, None, b"/d2", 0o755, 0).map(drop)),
                ("symlink", symlink_at(t, b"/keep", None, b"/sym").map(drop)),
                ("link", link_at(t, None, b"/keep", None, b"/hard", false, false)),
                ("unlink", unlink_at(t, None, b"/keep", false)),
                ("rmdir", unlink_at(t, None, b"/empty", true)),
                ("rename", rename_at2(t, None, b"/keep", None, b"/k2", RenameFlags::default())),
                ("rename dir", rename_at2(t, None, b"/empty", None, b"/e2", RenameFlags::default())),
            ];
            for (what, res) in refused {
                if res != Err(VfsError::RoFs) {
                    crate::ktest::diag(format_args!("after the {op} fault, {what}: {res:?}"));
                    return Err("a write-type operation through the VFS wasn't EROFS");
                }
            }
            // The adapter's own checks, and an inode open before.
            let r = &m.root;
            let refused: [(&str, Result<(), VfsError>); 13] = [
                ("create", r.create(b"n", NewInode::root(0o644)).map(drop)),
                ("mkdir", r.mkdir(b"n", NewInode::root(0o755)).map(drop)),
                ("symlink", r.symlink(b"n", b"/keep", NewInode::root(0o777)).map(drop)),
                ("link", r.link(b"n", &keep)),
                ("unlink", r.unlink(b"keep")),
                ("rmdir", r.rmdir(b"empty")),
                ("rename", r.rename(b"keep", r, b"n", RenameFlags::default())),
                ("write", keep.write_at(0, b"x").map(drop)),
                ("append", keep.append(b"x").map(drop)),
                ("truncate", keep.truncate(0)),
                ("chmod", keep.set_mode(0o600)),
                ("chown", keep.set_owner(Some(1), None)),
                ("utimensat", keep.set_times(SetTime::Now, SetTime::Now)),
            ];
            for (what, res) in refused {
                if res != Err(VfsError::RoFs) {
                    crate::ktest::diag(format_args!("after the {op} fault, the inode's {what}: {res:?}"));
                    return Err("a write-type operation on an inode wasn't EROFS");
                }
            }
            kassert!(crate::vfs::page_cache::mapped_read_only(&*keep));
            // What would be written never lands: `fsync` and `sync` say so.
            kassert_eq!(keep.sync(false).err(), Some(VfsError::Io));
            kassert_eq!(keep.sync(true).err(), Some(VfsError::Io));
            kassert_eq!(m.fs.sync().err(), Some(VfsError::Io));
            // Reclaim writes nothing back: the dirty page stays.
            kassert_eq!(ext4(&keep)?.reclaim_dirty_pages(usize::MAX), 0);

            // Reads: the failed operation left its name; `keep` reads its
            // unwritten page; `big`, read from the disk, cycles the cache.
            let left: &[u8] = if op == "rmdir" { b"/dir" } else { b"/victim" };
            kassert!(resolve_inode_path(t, None, left, rf).is_ok());
            kassert_eq!(victim.stat().map_err(why("stat victim"))?.nlink, 1);
            kassert_eq!(read_all(&keep)?, b"KEPT");
            kassert!(read_all(&b)? == big);
            // Clean pages still go.
            kassert_eq!(ext4(&b)?.reclaim_dirty_pages(usize::MAX), 80);
            kassert!(other.lookup(b"x").is_ok());
            let mut listed = Vec::new();
            m.root.readdir(0, &mut listed, 64).map_err(why("readdir"))?;
            kassert!(listed.iter().any(|e| e.name == b"big"));

            // Nothing more reached the device.
            kassert_eq!(m.cache.writes.load(Ordering::Acquire), writes);
            kassert_eq!(m.cache.syncs.load(Ordering::Acquire), syncs);
            kassert!(m.dev_bytes() == dev);
            kassert_eq!(crate::desktop::logged(&remount_ro_line(op, minor))?, 1);

            // `mount` and `/proc/mounts`.
            let rows = m.tables.list_mounts();
            kassert!(rows.len() == 1 && rows[0].read_only && rows[0].errored);
            kassert_eq!(mode_cell(&m), Value::Text(String::from("ro,errors")));
            let namespace =
                lumen_vfs::MntNamespace::<super::KernelLocks>::new(m.fs.clone(), 0).map_err(|_| "mount namespace")?;
            let root = namespace.root().map_err(|_| "namespace root")?;
            let lookup = lumen_vfs::namespace::resolve::CachedLookup { caches: &m.tables, real_access: false };
            kassert_eq!(
                lumen_vfs::procfs::format_namespace_mounts(&lookup, &namespace, &root, false)
                    .map_err(|_| "format mounts")?,
                b"/dev/vda / ext4 ro,errors=remount-ro 0 0\n"
            );
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_fifo_mknod_descriptor_fault_never_frees_foreign_blocks() {
        use crate::{kassert, kassert_eq};
        use ktest_util::*;
        // Sweep descriptor reads: this includes the adapter's inode offset
        // lookup between inode creation and clearing i_block. Inspect that
        // failure boundary too: orphan pre-zeroing is a second defense and
        // must not hide an unsafe intermediate state from this regression.
        let mut reached_fifo = false;
        let mut reached_success = false;
        for skip in 0..32 {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 386)?;
            let bitmap = block_bitmap_offset(&m.fs)? as usize;
            let before = image(&m)?;
            let free_i = free_inodes(&m.fs);
            let off = inode_offset(&m.fs, 11)?;
            *m.cache.read_failure_snapshot.lock() = Some((off, [0; 128]));
            m.cache.fail_reads_in_after(4096, 4160, skip, 1);
            let result = m.root.mknod(b"fifo", InodeType::Fifo, NewInode::root(0o600), DevId::default());
            let hit = m.cache.range_reads_left() == 0;
            kassert!(!hit || result.is_err());
            m.cache.clear();
            if hit {
                let (_, raw) = m.cache.read_failure_snapshot.lock().take().ok_or("snapshot")?;
                let mode = u16::from_le_bytes(raw[0..2].try_into().unwrap());
                if mode & 0xf000 == 0x1000 {
                    reached_fifo = true;
                    let flags = u32::from_le_bytes(raw[32..36].try_into().unwrap());
                    kassert!(flags & InodeFlags::EXTENTS.bits() != 0 || raw[40..100].iter().all(|&b| b == 0));
                }
            }
            if result.is_ok() {
                m.root.unlink(b"fifo").map_err(|_| "unlink fifo")?;
                reached_success |= !hit;
            } else {
                kassert_eq!(result.err(), Some(VfsError::Io));
                kassert_eq!(m.root.lookup(b"fifo").err(), Some(VfsError::NoEnt));
            }
            let after = image(&m)?;
            kassert_eq!(&after[bitmap..bitmap + 4096], &before[bitmap..bitmap + 4096]);
            kassert_eq!(counts_4k(&after, bitmap as u64), counts_4k(&before, bitmap as u64));
            kassert_eq!(free_inodes(&m.fs), free_i);
            kassert!(!m.fs.errored() && !m.fs.read_only());
            let ro = mount_ro_image(after, 387)?;
            kassert_eq!(ro.root_inode().lookup(b"fifo").err(), Some(VfsError::NoEnt));
            if reached_success {
                break;
            }
        }
        kassert!(reached_fifo && reached_success);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_statfs_matches_superblock_counts() {
        use crate::kassert_eq;
        // This image has 128 one-KiB blocks, 14 used blocks, 32 inodes,
        // and ten reserved inodes. Statistics use four-KiB units.
        for (reserved, available) in [(3u32, 27u64), (200, 0)] {
            let mut image = ktest_util::build_1k_blockmap_image(128);
            image[1024 + 8..1024 + 12].copy_from_slice(&reserved.to_le_bytes());
            // No 64-bit feature: the high reserved-count word must be ignored.
            image[1024 + 0x154..1024 + 0x158].copy_from_slice(&1u32.to_le_bytes());
            let fs = ktest_util::mount_ro_image(image, 391)?;
            let stats = fs.statfs().map_err(|_| "statfs")?;
            kassert_eq!(
                stats,
                lumen_vfs::fs::StatFs {
                    magic: 0xef53,
                    blocks: 32,
                    free_blocks: 28,
                    available_blocks: available,
                    files: 32,
                    free_files: 22,
                }
            );
        }
        Ok(())
    }
);

/// A deterministic hang guard: repeated bitmap reads fail persistently.
/// Callers assert both counters to prove the exact budget was consumed,
/// without replacing corruption with the guard's I/O error (#350).
#[cfg(feature = "ktest")]
fn guard_bitmap_scans(m: &ktest_util::Mnt, bitmap: u64, bytes: usize, reads: usize) {
    m.cache.fail_reads_in_after(bitmap, bitmap + bytes as u64, reads, usize::MAX);
}

/// Set a group-relative block bit in a test image's bitmap (#350).
#[cfg(feature = "ktest")]
fn set_block_bit(bitmap: &mut [u8], bit: usize, used: bool) {
    let mask = 1 << (bit % 8);
    if used {
        bitmap[bit / 8] |= mask;
    } else {
        bitmap[bit / 8] &= !mask;
    }
}

/// One fragmented group, or two groups with a contiguous run in group 0
/// and only isolated blocks in group 1. New inodes start in the last group.
/// The root remains block-mapped; new files follow `extents` (#350).
#[cfg(feature = "ktest")]
fn allocation_test_image(two_groups: bool, extents: bool) -> Vec<u8> {
    use crate::vfs::{write_u16le as w16, write_u32le as w32};
    let mut img = ktest_util::build_1k_blockmap_image(if two_groups { 129 } else { 128 });
    w32(&mut img, 1024 + 0x60, if extents { 0x42 } else { 0x02 }); // s_feature_incompat
    img[3 * 1024..4 * 1024].fill(0xff); // group 0 block bitmap
    for n in 0..16 {
        let block = 14 + n * if two_groups { 1 } else { 2 };
        set_block_bit(&mut img[3 * 1024..4 * 1024], block - 1, false);
    }
    w16(&mut img, 2 * 1024 + 0x0c, 16); // bg_free_blocks_count_lo
    w32(&mut img, 1024 + 0x0c, if two_groups { 32 } else { 16 }); // s_free_blocks_count_lo
    if two_groups {
        w32(&mut img, 1024, 64); // s_inodes_count
        w32(&mut img, 1024 + 0x10, 32); // s_free_inodes_count: all in group 1
        w32(&mut img, 1024 + 0x20, 64); // s_blocks_per_group
        w32(&mut img, 1024 + 0x24, 64); // s_clusters_per_group
        img[4 * 1024..5 * 1024].fill(0xff); // group 0 inode bitmap
        w16(&mut img, 2 * 1024 + 0x0e, 0); // group 0 bg_free_inodes_count_lo
        let gd = 2 * 1024 + 32; // group 1 descriptor
        w32(&mut img, gd, 67); // bg_block_bitmap_lo
        w32(&mut img, gd + 4, 68); // bg_inode_bitmap_lo
        w32(&mut img, gd + 8, 69); // bg_inode_table_lo
        w16(&mut img, gd + 0x0c, 16); // bg_free_blocks_count_lo
        w16(&mut img, gd + 0x0e, 32); // bg_free_inodes_count_lo
        img[67 * 1024..69 * 1024].fill(0xff); // group 1 bitmaps
        img[68 * 1024..68 * 1024 + 4].fill(0); // 32 free inodes
        for block in (78..110).step_by(2) {
            set_block_bit(&mut img[67 * 1024..68 * 1024], block - 65, false);
        }
    }
    img
}

/// A full bitmap fails allocation without changing the image. Optional
/// clear padding must not be mistaken for an allocatable block (#350).
#[cfg(feature = "ktest")]
fn check_block_bitmap_mismatch(img: Vec<u8>, padding: Option<usize>) -> Result<(), &'static str> {
    use self::ktest_util::*;
    use crate::{kassert, kassert_eq};
    let m = mount(img, 350)?;
    let bs = m.fs.shared.state.lock().layout.block_size() as usize;
    let bitmap = block_bitmap_offset(&m.fs)?;
    m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create before corruption")?;
    m.fs.sync().map_err(|_| "sync before corruption")?;
    let mut img = image(&m)?;
    let bits = &mut img[bitmap as usize..bitmap as usize + bs];
    bits.fill(0xff); // counts still promise room
    if let Some(end) = padding {
        for bit in end..bs * 8 {
            set_block_bit(bits, bit, false);
        }
    }
    inject_bitmap_after_mount(&m, bitmap, &img[bitmap as usize..bitmap as usize + bs])?;
    let f = m.root.lookup(b"f").map_err(|_| "lookup")?;
    kassert!(!m.fs.read_only());
    kassert!(free_blocks(&m.fs) > 0);
    let extents = u32::from_le_bytes(img[1024 + 0x60..1024 + 0x64].try_into().unwrap()) & 0x40 != 0;
    // n > 1 first searches for a run, then confirms no free bit exists.
    let scans = if extents && bs < PAGE_SIZE { 2 } else { 1 };
    guard_bitmap_scans(&m, bitmap, bs, scans * bs);
    kassert_eq!(f.write_at(0, &pattern(PAGE_SIZE, 35)), Ok(PAGE_SIZE));
    kassert_eq!(f.sync(false), Err(VfsError::Io));
    kassert_eq!(m.cache.range_reads_left(), usize::MAX);
    kassert_eq!(m.cache.range_skip_left(), 0);
    kassert!(went_read_only(&m));
    kassert!(!m.cache.faulted());
    kassert_eq!(m.cache.writes.load(Ordering::Acquire), 0);
    kassert_eq!(image(&m)?, img);
    kassert_eq!(f.write_at(0, b"again"), Err(VfsError::RoFs));
    Ok(())
}

crate::ktest!(
    fn ext4_block_bitmap_mismatch_fails_read_only_without_reallocation() {
        check_block_bitmap_mismatch(crate::vfs::build_minimal_ext4_image_blocks(256), None)?;
        check_block_bitmap_mismatch(allocation_test_image(false, false), None)?;
        // A 1 KiB extent page requests n == 4: a wholly full bitmap is
        // corruption, not fragmentation (#350).
        check_block_bitmap_mismatch(allocation_test_image(false, true), None)?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_block_bitmap_padding_is_never_allocated() {
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        for extents in [false, true] {
            // The last group has only 127 real blocks, though its capacity
            // is 8192. Clear padding past the volume must not be allocated.
            check_block_bitmap_mismatch(allocation_test_image(false, extents), Some(127))?;
            let mut img = allocation_test_image(true, extents);
            // Allow a new inode in group 0, whose padding would alias group 1.
            img[4 * 1024..4 * 1024 + 4].copy_from_slice(&[0xff, 3, 0, 0]);
            w16(&mut img, 2 * 1024 + 0x0e, 22); // group 0 free inodes
            w32(&mut img, 1024 + 0x10, 54); // total free inodes
            check_block_bitmap_mismatch(img, Some(64))?;
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_inode_bitmap_mismatch_fails_read_only_without_reallocation() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        // Every valid inode is allocated, but both counts promise room (#350).
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let m = mount(img.clone(), 351)?;
        img[3 * 4096..4 * 4096].fill(0xff);
        inject_bitmap_after_mount(&m, 3 * 4096, &img[3 * 4096..4 * 4096])?;
        kassert!(!m.fs.read_only());
        kassert!(free_inodes(&m.fs) > 0);
        guard_bitmap_scans(&m, 3 * 4096, 4096, 4096);
        kassert_eq!(m.root.create(b"cannot-create", NewInode::root(0o644)).err(), Some(VfsError::Io));
        kassert_eq!(m.cache.range_reads_left(), usize::MAX);
        kassert_eq!(m.cache.range_skip_left(), 0);
        kassert!(went_read_only(&m));
        kassert!(!m.cache.faulted());
        kassert_eq!(m.cache.writes.load(Ordering::Acquire), 0);
        kassert_eq!(image(&m)?, img);
        kassert_eq!(m.root.lookup(b"cannot-create").err(), Some(VfsError::NoEnt));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_fragmented_extent_group_falls_back_without_corruption() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        // A page needs four blocks. With no adjacent free bits, requests
        // are 4,3,2,1, then 3,2,1, then 2,1, then 1 (#350).
        let m = mount(allocation_test_image(false, true), 352)?;
        let f = m.root.create(b"fragmented", NewInode::root(0o644)).map_err(|_| "create")?;
        let before = image(&m)?;
        let bitmap = block_bitmap_offset(&m.fs)?;
        // Six full run scans; free-bit probes read 13 bytes, successful run
        // scans 10, setting bits 4, and four checksum reads of the whole
        // bitmap, one read each.
        guard_bitmap_scans(&m, bitmap, 1024, 6 * 1024 + 31);
        let data = pattern(PAGE_SIZE, 36);
        kassert_eq!(f.write_at(0, &data), Ok(data.len()));
        kassert_eq!(f.sync(false), Ok(()));
        kassert_eq!(m.cache.range_reads_left(), usize::MAX);
        kassert_eq!(m.cache.range_skip_left(), 0);
        kassert!(!m.fs.read_only());
        kassert!(!m.fs.errored());
        kassert_eq!(free_blocks(&m.fs), 12);
        let after = image(&m)?;
        let at = bitmap as usize;
        let mut expected = before[at..at + 1024].to_vec();
        for block in [14, 16, 18, 20] {
            set_block_bit(&mut expected, block - 1, true);
        }
        kassert_eq!(&after[at..at + 1024], expected.as_slice());
        let ro = mount_ro_image(after, 353)?;
        kassert_eq!(read_all(&ro.root_inode().lookup(b"fragmented").map_err(|_| "remount lookup")?)?, data);
        Ok(())
    }
);

/// The bitmap of the inode's group, using the same descriptor lookup as
/// the group-zero helper rather than a test image's fixed offsets (#350).
#[cfg(feature = "ktest")]
fn inode_group_bitmap(m: &ktest_util::Mnt, f: &Arc<dyn VfsInode>) -> Result<u64, &'static str> {
    let inner = m.fs.shared.state.lock();
    let group = (f.ino() as u32 - 1) / inner.layout.inodes_per_group;
    let block = inner.layout.group_block(&inner.bcache, group, BG_BLOCK_BITMAP).map_err(|_| "group bitmap")?;
    inner.layout.block_byte(block).map_err(|_| "bitmap byte")
}

crate::ktest!(
    fn ext4_fragmented_extent_group_wraps_to_another_group_once() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(allocation_test_image(true, true), 354)?;
        let f = m.root.create(b"wrap", NewInode::root(0o644)).map_err(|_| "create in group 1")?;
        kassert_eq!(f.ino(), 33);
        let before = image(&m)?;
        let bitmap = inode_group_bitmap(&m, &f)?;
        // One full run scan in group 1, then two byte reads finding its
        // first free bit. Starting in group 0 would leave this budget unused.
        guard_bitmap_scans(&m, bitmap, 1024, 1024 + 2);
        let data = pattern(PAGE_SIZE, 37);
        kassert_eq!(f.write_at(0, &data), Ok(data.len()));
        kassert_eq!(f.sync(false), Ok(()));
        kassert_eq!(m.cache.range_reads_left(), usize::MAX);
        kassert_eq!(m.cache.range_skip_left(), 0);
        kassert!(!m.fs.read_only());
        kassert_eq!(free_blocks(&m.fs), 28);
        let after = image(&m)?;
        let at = bitmap as usize;
        kassert_eq!(&after[at..at + 1024], &before[at..at + 1024]);
        kassert_eq!(&after[14 * 1024..18 * 1024], data.as_slice());
        let ro = mount_ro_image(after, 355)?;
        kassert_eq!(read_all(&ro.root_inode().lookup(b"wrap").map_err(|_| "remount lookup")?)?, data);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_block_map_allocation_starts_in_its_group_then_wraps() {
        use self::ktest_util::*;
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        use crate::{kassert, kassert_eq};
        let mut img = allocation_test_image(true, false);
        // One free block in group 1 proves where the search starts. After
        // taking it, that group's count is zero: the next allocation wraps.
        img[67 * 1024..68 * 1024].fill(0xff);
        set_block_bit(&mut img[67 * 1024..68 * 1024], 78 - 65, false);
        w16(&mut img, 2 * 1024 + 32 + 0x0c, 1); // group 1 free blocks
        w32(&mut img, 1024 + 0x0c, 17); // total free blocks
        let m = mount(img, 356)?;
        let f = m.root.create(b"wrap-map", NewInode::root(0o644)).map_err(|_| "create")?;
        kassert_eq!(f.ino(), 33);
        let bitmap = inode_group_bitmap(&m, &f)?;
        // Two scan reads, the set's pre-read, and one checksum read.
        guard_bitmap_scans(&m, bitmap, 1024, 4);
        let data = pattern(2048, 38);
        kassert_eq!(f.write_at(0, &data), Ok(data.len()));
        kassert_eq!(f.sync(false), Ok(()));
        kassert_eq!(m.cache.range_skip_left(), 0);
        kassert_eq!(m.cache.range_reads_left(), usize::MAX);
        kassert!(!m.fs.read_only());
        kassert_eq!(free_blocks(&m.fs), 15);
        let after = image(&m)?;
        kassert!(after[bitmap as usize..bitmap as usize + 1024].iter().all(|b| *b == 0xff));
        kassert_eq!(&after[78 * 1024..79 * 1024], &data[..1024]);
        kassert_eq!(&after[14 * 1024..15 * 1024], &data[1024..]);
        let ro = mount_ro_image(after, 357)?;
        kassert_eq!(read_all(&ro.root_inode().lookup(b"wrap-map").map_err(|_| "remount lookup")?)?, data);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_allocation_corruption_allows_mkdir_undo_before_freezing() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 358)?;
        let bitmap = block_bitmap_offset(&m.fs)?;
        let mut img = image(&m)?;
        img[bitmap as usize..bitmap as usize + 4096].fill(0xff);
        inject_bitmap_after_mount(&m, bitmap, &img[bitmap as usize..bitmap as usize + 4096])?;
        let before = free_inodes(&m.fs);
        let nlink = m.root.stat().map_err(|_| "stat before")?.nlink;
        // Inode allocation writes first. Dir::init then finds the lying
        // block count; its undo must still write into the stopped cache.
        // Dir::init scans once; undo frees the inode without allocating a block.
        guard_bitmap_scans(&m, bitmap, 4096, 4096);
        kassert_eq!(m.root.mkdir(b"failed-dir", NewInode::root(0o755)).err(), Some(VfsError::Io));
        kassert!(m.cache.writes.load(Ordering::Acquire) > 4);
        kassert!(went_read_only(&m));
        kassert_eq!(m.cache.range_skip_left(), 0);
        kassert_eq!(m.cache.range_reads_left(), usize::MAX);
        kassert_eq!(free_inodes(&m.fs), before);
        kassert_eq!(m.root.lookup(b"failed-dir").err(), Some(VfsError::NoEnt));
        kassert_eq!(m.root.stat().map_err(|_| "stat after")?.nlink, nlink);
        kassert_eq!(raw_mode_and_links(&m.fs, 2)?.1, nlink as u16);
        kassert_eq!(raw_mode_and_links(&m.fs, 11)?, (0, 0));
        // Undo reached only the cache; the inode bit was returned there.
        kassert_eq!(m.dev_bytes(), img);
        let cached = image(&m)?;
        kassert_eq!(&cached[3 * 4096..4 * 4096], &img[3 * 4096..4 * 4096]);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_allocation_corruption_keeps_the_first_failure_cause() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        for device_first in [true, false] {
            let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 359)?;
            let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?;
            let ino = NonZeroU32::new(f.ino() as u32).ok_or("ino")?;
            let bitmap = block_bitmap_offset(&m.fs)?;
            let mut img = image(&m)?;
            img[bitmap as usize..bitmap as usize + 4096].fill(0xff);
            inject_bitmap_after_mount(&m, bitmap, &img[bitmap as usize..bitmap as usize + 4096])?;
            let op = m.fs.shared.op("writeback");
            let dev_before = m.dev_bytes();
            if device_first {
                m.cache.fail_syncs.store(true, Ordering::Release);
                kassert_eq!(m.fs.shared.cache.sync(), Err(BlockError::Io));
            }
            // Continue inside an already running operation, directly through
            // ext4plus so the second trigger is reached after the first.
            guard_bitmap_scans(&m, bitmap, 4096, 4096);
            let err = {
                let inner = m.fs.shared.state.lock();
                let mut disk = Inode::read(&inner.ext4, ino).map_err(|_| "read inode")?;
                ext4_write_all(&inner.ext4, &mut disk, &pattern(PAGE_SIZE, 39), 0).unwrap_err()
            };
            kassert!(matches!(err, Ext4Error::Corrupt(_)));
            if !device_first {
                // With no injected failure and op still held, only the
                // corruption hook's stop prevents sync from succeeding.
                kassert_eq!(m.fs.shared.cache.sync(), Err(BlockError::ReadOnly));
                kassert_eq!(m.dev_bytes(), dev_before);
                m.cache.fail_syncs.store(true, Ordering::Release);
                kassert_eq!(m.fs.shared.cache.sync(), Err(BlockError::Io));
            }
            kassert_eq!(matches!(m.fs.shared.cache.cause(), Some(TripCause::Device)), device_first);
            kassert_eq!(matches!(m.fs.shared.cache.cause(), Some(TripCause::Corrupt(_))), !device_first);
            kassert!(m.fs.errored());
            kassert!(!m.cache.frozen()); // running operations may still undo
            kassert_eq!(m.cache.range_skip_left(), 0);
            kassert_eq!(m.cache.range_reads_left(), usize::MAX);
            drop(op);
            kassert!(went_read_only(&m));
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_extent_allocation_does_not_retry_nonspace_errors() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let _held = crate::klog::hold_repeats("vfs");
        // A page requests four contiguous blocks. Failing the second bitmap
        // write must return its EIO, not retry three blocks and succeed.
        for kind in 0..3 {
            let m = mount(allocation_test_image(true, true), 350)?;
            let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?;
            let ino = NonZeroU32::new(f.ino() as u32).ok_or("ino")?;
            // Group 0 has the contiguous run after group 1 is searched.
            let bitmap = block_bitmap_offset(&m.fs)?;
            let before = image(&m)?;
            let op = m.fs.shared.op("writeback");
            m.cache.arm_write(if kind == 0 { 2 } else { 0 });
            if kind == 1 {
                m.cache.fail_writes_uncounted.store(true, Ordering::Release);
            } else if kind == 2 {
                m.cache.freeze(); // a cache already frozen by another operation
            }
            let res = {
                let inner = m.fs.shared.state.lock();
                let mut disk = Inode::read(&inner.ext4, ino).map_err(|_| "read inode")?;
                ext4_write_all(&inner.ext4, &mut disk, &pattern(PAGE_SIZE, 40), 0).map_err(map_ext4_err)
            };
            kassert_eq!(res, Err(if kind == 2 { VfsError::RoFs } else { VfsError::Io }));
            kassert_eq!(
                m.cache.writes.load(Ordering::Acquire),
                if kind == 0 {
                    2
                } else if kind == 1 {
                    0
                } else {
                    1
                }
            );
            kassert_eq!(m.fs.errored(), kind == 0);
            m.cache.clear();
            drop(op);
            let after = image(&m)?;
            let at = bitmap as usize;
            let mut expected = before[at..at + 1024].to_vec();
            if kind == 0 {
                set_block_bit(&mut expected, 14 - 1, true); // just the first write landed
            }
            kassert_eq!(&after[at..at + 1024], expected.as_slice());
            kassert_eq!(&after[1024 + 0x0c..1024 + 0x10], &before[1024 + 0x0c..1024 + 0x10]);
            kassert!(m.root.lookup(b"f").is_ok());
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_stopped_cache_syncs_return_eio_before_the_latch_trips() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 360)?;
        let f = m.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create")?;
        m.fs.sync().map_err(|_| "sync setup")?;
        let dev_before = m.dev_bytes();
        // Model the interval between trip_corrupt's stop_writeback and
        // trip: the mount is still writable, but its cache cannot sync.
        m.cache.stop_writeback();
        kassert!(!m.fs.errored());
        kassert!(!m.cache.frozen());
        kassert_eq!(m.fs.sync(), Err(VfsError::Io));
        kassert_eq!(f.sync(false), Err(VfsError::Io));
        kassert!(!m.fs.errored());
        kassert_eq!(m.dev_bytes(), dev_before);
        // The scenario's exact counts also reject a stray sync/fsync WARN.
        Ok(())
    }
);

/// Runtime allocator regressions inject corruption after a healthy mount,
/// so mount-time validation cannot mask the allocator's own defenses.
#[cfg(feature = "ktest")]
fn inject_bitmap_after_mount(m: &ktest_util::Mnt, offset: u64, bytes: &[u8]) -> Result<(), &'static str> {
    m.cache.write_at(offset, bytes).map_err(|_| "inject bitmap")?;
    m.cache.sync().map_err(|_| "persist injected bitmap")?;
    m.cache.writes.store(0, Ordering::Release);
    Ok(())
}

#[cfg(feature = "ktest")]
fn mount_check_report(img: &[u8]) -> Result<lumen_vfs::ext4::AllocationReport, lumen_vfs::ext4::AllocationError<()>> {
    lumen_vfs::ext4::check_allocation(img[1024..2048].try_into().unwrap(), img.len() as u64, |off, dst| {
        let bytes = img.get(off as usize..off as usize + dst.len()).ok_or(())?;
        dst.copy_from_slice(bytes);
        Ok(())
    })
}

#[cfg(feature = "ktest")]
fn assert_mount_forced_ro(img: Vec<u8>, minor: u32, why: &str) -> Result<(), &'static str> {
    use crate::{kassert, kassert_eq};
    let m = ktest_util::mount(img.clone(), minor)?;
    kassert!(m.fs.read_only());
    kassert!(!m.fs.errored()); // a forced mount, not a runtime write failure
    kassert_eq!(m.root.create(b"refused", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
    kassert_eq!(m.fs.sync(), Ok(()));
    kassert_eq!(m.cache.writes.load(Ordering::Acquire), 0);
    kassert_eq!(m.dev_bytes(), img);
    let mut log = vec![0; crate::klog::RING_BYTES];
    let (n, _) = crate::klog::copy_recent(&mut log);
    let log = core::str::from_utf8(&log[..n]).map_err(|_| "log utf8")?;
    let prefix = alloc::format!("WARN  vfs: ext4 on {:?}: mounting read-only:", DevId::makedev(0, minor));
    let lines: Vec<_> = log.lines().filter(|line| line.contains(&prefix)).collect();
    kassert_eq!(lines.len(), 1);
    kassert!(lines[0].contains(why));
    kassert!(lines[0].ends_with("; run e2fsck -f"));
    Ok(())
}

crate::ktest!(
    fn ext4_mount_consistent_image_is_writable() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        for (img, minor) in [
            (crate::vfs::build_minimal_ext4_image_blocks(256), 400),
            (build_1k_blockmap_image(128), 401),
            (UNSIGNED_HASH_IMAGE.to_vec(), 402),
        ] {
            let m = mount(img, minor)?;
            kassert!(!m.fs.read_only());
            let f = m.root.create(b"mount-check", NewInode::root(0o644)).map_err(|_| "create")?;
            kassert_eq!(f.write_at(0, b"persist"), Ok(7));
            m.fs.sync().map_err(|_| "sync")?;
            let again = mount(image(&m)?, minor)?;
            kassert!(!again.fs.read_only());
            kassert_eq!(read_all(&again.root.lookup(b"mount-check").map_err(|_| "lookup")?)?, b"persist");
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_group_count_above_bitmap_is_read_only() {
        use crate::vfs::write_u16le as w16;
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(256);
        w16(&mut img, 4096 + 0x0c, 250); // bitmap has only 249 free
        assert_mount_forced_ro(img, 403, "group 0 block free count 250 != bitmap 249")?;
        Ok(())
    }
);

/// Two persisted files and their inode offsets, for raw crash-state edits.
#[cfg(feature = "ktest")]
fn mount_check_files(extents: bool) -> Result<(Vec<u8>, usize, usize), &'static str> {
    use self::ktest_util::*;
    let img = if extents { crate::vfs::build_minimal_ext4_image_blocks(256) } else { build_1k_blockmap_image(128) };
    let m = mount(img, 404)?;
    let a = m.root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
    let b = m.root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
    a.write_at(0, b"a").map_err(|_| "write a")?;
    b.write_at(0, b"b").map_err(|_| "write b")?;
    m.fs.sync().map_err(|_| "sync files")?;
    Ok((image(&m)?, inode_offset(&m.fs, a.ino() as u32)? as usize, inode_offset(&m.fs, b.ino() as u32)? as usize))
}

crate::ktest!(
    fn ext4_mount_mapped_free_block_is_read_only() {
        use crate::kassert;
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        for extents in [false, true] {
            let (mut img, a, _) = mount_check_files(extents)?;
            let bs = if extents { 4096 } else { 1024 };
            let at = a + if extents { 0x3c } else { 0x28 };
            let block = u32::from_le_bytes(img[at..at + 4].try_into().unwrap());
            let bitmap = if extents { 2 * bs } else { 3 * bs };
            let bit = block as usize - usize::from(!extents);
            set_block_bit(&mut img[bitmap..bitmap + bs], bit, false);
            let gd = if extents { bs } else { 2 * bs };
            let free = u16::from_le_bytes(img[gd + 0xc..gd + 0xe].try_into().unwrap()) + 1;
            w16(&mut img, gd + 0xc, free);
            w32(&mut img, 1024 + 0xc, u32::from(free));
            // Counts agree: it must be the stale mapping that refuses writes.
            use lumen_vfs::ext4::{AllocationError, AllocationInconsistency, BlockProblem};
            let report = mount_check_report(&img);
            kassert!(matches!(
                report,
                Err(AllocationError::Inconsistent(AllocationInconsistency::Block { problem: BlockProblem::Free, .. }))
            ));
            assert_mount_forced_ro(
                img,
                if extents { 406 } else { 405 },
                &alloc::format!("block {block} is mapped but free"),
            )?;
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_two_inodes_mapping_one_block_is_read_only() {
        for extents in [false, true] {
            let (mut img, a, b) = mount_check_files(extents)?;
            let map = img[a + 0x28..a + 0x64].to_vec();
            img[b + 0x28..b + 0x64].copy_from_slice(&map);
            assert_mount_forced_ro(img, if extents { 408 } else { 407 }, "is mapped twice")?;
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_leaked_blocks_remains_writable() {
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        use crate::{kassert, kassert_eq};
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(256);
        set_block_bit(&mut img[2 * 4096..3 * 4096], 255, true);
        w16(&mut img, 4096 + 0xc, 248);
        w32(&mut img, 1024 + 0xc, 248);
        kassert_eq!(mount_check_report(&img).map_err(|_| "check leak")?.leaked_blocks, 1);
        let m = ktest_util::mount(img, 409)?;
        kassert!(!m.fs.read_only());
        kassert!(m.root.create(b"allowed", NewInode::root(0o644)).is_ok());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_read_only_skips_allocation_check() {
        use crate::{kassert, kassert_eq};
        let m = ktest_util::mount(crate::vfs::build_minimal_ext4_image_blocks(256), 410)?;
        // The first read overlapping either bitmap would fail. A hardware-RO
        // mount must leave that fault armed: it skips the allocation check.
        m.cache.fail_reads_in(2 * 4096, 4 * 4096, 1);
        let backend: Arc<dyn LatchableCache> = m.cache.clone();
        let fs = Ext4FileSystem::mount(backend, DevId::makedev(0, 411), true).map_err(|_| "ro mount")?;
        kassert!(fs.read_only());
        kassert_eq!(m.cache.range_reads_left(), 1);
        kassert_eq!(m.cache.writes.load(Ordering::Acquire), 0);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_unlink_inode_table_device_failure_is_read_only() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::ext4::{AllocationError, AllocationInconsistency};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 412)?;
        let f = m.root.create(b"victim", NewInode::root(0o644)).map_err(|_| "create")?;
        f.write_at(0, b"allocated data").map_err(|_| "write")?;
        m.fs.sync().map_err(|_| "sync setup")?;
        let ino = f.ino() as u32;
        let off = inode_offset(&m.fs, ino)? as usize;
        let before = m.dev_bytes();
        drop(f);
        m.root.unlink(b"victim").map_err(|_| "unlink into cache")?;
        let writes = m.cache.dev.writes();
        // The actual device accepts SB, GDT, block bitmap and inode bitmap
        // in ascending block order, then refuses the inode-table block.
        m.cache.dev.fail_nth_device_write(5);
        kassert_eq!(m.fs.sync(), Err(VfsError::Io));
        let (landed, disk) = m.cache.dev.at_failure().ok_or("no device failure")?;
        kassert_eq!(landed, writes + 4);
        kassert_eq!(&disk[off..off + 256], &before[off..off + 256]);
        kassert_eq!(disk[3 * 4096 + (ino as usize - 1) / 8] & (1 << ((ino - 1) % 8)), 0);
        kassert!(disk[2 * 4096..3 * 4096] != before[2 * 4096..3 * 4096]);
        // Root (inode 2) is walked before slot 11: its stale dirent is
        // the first inconsistency, read from the device, not the stopped cache.
        kassert_eq!(ino, 11);
        kassert_eq!(
            mount_check_report(&disk),
            Err(AllocationError::Inconsistent(AllocationInconsistency::DirectoryEntry { directory: 2, inode: 11 }))
        );
        assert_mount_forced_ro(disk, 413, "inode")?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_directory_entry_to_free_inode_is_read_only() {
        use crate::kassert_eq;
        use crate::vfs::write_u32le;
        use lumen_vfs::ext4::{AllocationError, AllocationInconsistency};
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(256);
        // Only the dirent is stale: inode 11's slot and bitmap bit are clear.
        write_u32le(&mut img, 6 * 4096, 11);
        kassert_eq!(
            mount_check_report(&img),
            Err(AllocationError::Inconsistent(AllocationInconsistency::DirectoryEntry { directory: 2, inode: 11 }))
        );
        assert_mount_forced_ro(img, 414, "directory inode 2 references free or out-of-range inode 11")?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_cannot_check_warns_without_fsck_advice() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 415)?;
        m.cache.fail_reads_in(2 * 4096, 3 * 4096, 1);
        let backend: Arc<dyn LatchableCache> = m.cache.clone();
        let dev = DevId::makedev(0, 416);
        let fs = Ext4FileSystem::mount(backend, dev, false).map_err(|_| "read failure mount")?;
        kassert!(fs.read_only());
        kassert!(!fs.errored());
        kassert_eq!(m.cache.range_reads_left(), 0);
        let mut log = vec![0; crate::klog::RING_BYTES];
        let (n, _) = crate::klog::copy_recent(&mut log);
        let log = core::str::from_utf8(&log[..n]).map_err(|_| "log utf8")?;
        let prefix = alloc::format!("WARN  vfs: ext4 on {dev:?}:");
        let lines: Vec<_> = log.lines().filter(|line| line.contains(&prefix)).collect();
        kassert_eq!(lines.len(), 1);
        kassert!(lines[0].contains("cannot check allocation:"));
        kassert!(lines[0].ends_with("; mounting read-only"));
        kassert!(!lines[0].contains("e2fsck"));
        Ok(())
    }
);

#[cfg(feature = "ktest")]
fn remount_ro_checked(m: &ktest_util::Mnt) -> Result<Arc<Ext4FileSystem>, &'static str> {
    use crate::kassert_eq;
    use lumen_vfs::ext4::AllocationReport;
    let img = ktest_util::image(m)?;
    kassert_eq!(mount_check_report(&img), Ok(AllocationReport { leaked_blocks: 0 }));
    ktest_util::mount_ro_image(img, 418)
}

crate::ktest!(
    fn ext4_mount_check_accepts_fault_free_workloads_without_leaks() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        for img in [crate::vfs::build_minimal_ext4_image_blocks(256), build_1k_blockmap_image(256)] {
            let m = mount(img, 417)?;
            let f = m.root.create(b"file", NewInode::root(0o644)).map_err(|_| "create")?;
            f.write_at(0, &vec![42; 20 * 1024]).map_err(|_| "write")?;
            m.fs.sync().map_err(|_| "sync")?;
            remount_ro_checked(&m)?;
            f.truncate(4096).map_err(|_| "truncate")?;
            remount_ro_checked(&m)?;
            drop(f);
            m.root.unlink(b"file").map_err(|_| "unlink")?;
            remount_ro_checked(&m)?;
            m.root.mkdir(b"dir", NewInode::root(0o755)).map_err(|_| "mkdir")?;
            remount_ro_checked(&m)?;
            m.root.rmdir(b"dir").map_err(|_| "rmdir")?;
            remount_ro_checked(&m)?;
            for (name, target) in [(&b"short"[..], &b"target"[..]), (&b"long"[..], &vec![b'x'; 100][..])] {
                let sym = m.root.symlink(name, target, NewInode::root(0o777)).map_err(|_| "symlink")?;
                kassert_eq!(sym.readlink().map_err(|_| "readlink")?, target);
                remount_ro_checked(&m)?;
                m.root.unlink(name).map_err(|_| "unlink symlink")?;
                remount_ro_checked(&m)?;
            }
            m.root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
            m.root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
            m.root.rename(b"a", &m.root, b"c", RenameFlags::default()).map_err(|_| "rename")?;
            remount_ro_checked(&m)?;
            m.root.rename(b"b", &m.root, b"c", RenameFlags(RenameFlags::EXCHANGE)).map_err(|_| "exchange")?;
            remount_ro_checked(&m)?;
            m.root.rename(b"b", &m.root, b"c", RenameFlags::default()).map_err(|_| "rename over existing")?;
            remount_ro_checked(&m)?;
            for (name, kind) in [(b"regular".as_slice(), InodeType::File), (b"fifo", InodeType::Fifo)] {
                m.root.mknod(name, kind, NewInode::root(0o600), DevId::makedev(1, 3)).map_err(|_| "mknod")?;
                remount_ro_checked(&m)?;
                m.root.unlink(name).map_err(|_| "unlink node")?;
                remount_ro_checked(&m)?;
            }
            let held = m.root.create(b"held", NewInode::root(0o644)).map_err(|_| "create held")?;
            held.write_at(0, b"still readable").map_err(|_| "write held")?;
            m.fs.sync().map_err(|_| "sync held")?;
            let open = lumen_vfs::OpenGuard::try_new(Arc::clone(&held)).map_err(|_| "open")?;
            m.root.unlink(b"held").map_err(|_| "detach")?;
            kassert!(held.is_detached());
            kassert_eq!(read_all(&held)?, b"still readable");
            remount_ro_checked(&m)?;
            drop(open);
            drop(held);
            remount_ro_checked(&m)?;
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_fast_symlink_with_xattr_reads_inline_and_unlinks_safely() {
        use self::ktest_util::*;
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::ext4::AllocationReport;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 419)?;
        let sym = m.root.symlink(b"sym", b"target", NewInode::root(0o777)).map_err(|_| "symlink")?;
        let off = inode_offset(&m.fs, sym.ino() as u32)? as usize;
        let mut img = image(&m)?;
        // No data block: i_blocks accounts for the external xattr alone.
        w32(&mut img, off + 0x1c, 8);
        w32(&mut img, off + 0x68, 255);
        w32(&mut img, 255 * 4096, 0xea020000);
        w32(&mut img, 255 * 4096 + 4, 1);
        w32(&mut img, 255 * 4096 + 8, 1);
        set_block_bit(&mut img[2 * 4096..3 * 4096], 255, true);
        w16(&mut img, 4096 + 0xc, 248);
        w32(&mut img, 1024 + 0xc, 248);
        kassert_eq!(mount_check_report(&img), Ok(AllocationReport { leaked_blocks: 0 }));
        let m = mount(img, 420)?;
        kassert!(!m.fs.read_only());
        let sym = m.root.lookup(b"sym").map_err(|_| "lookup")?;
        kassert_eq!(sym.readlink().map_err(|_| "readlink")?, b"target");
        m.root.unlink(b"sym").map_err(|_| "unlink")?;
        kassert!(!m.fs.read_only());
        // ext4plus does not reclaim external xattrs. Its harmless leak must
        // not turn the inline target into a bitmap free or a mount refusal.
        kassert_eq!(mount_check_report(&image(&m)?), Ok(AllocationReport { leaked_blocks: 1 }));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_shared_xattr_after_unlink_remains_writable() {
        use self::ktest_util::*;
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::ext4::AllocationReport;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 421)?;
        let a = m.root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
        let b = m.root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
        let a_off = inode_offset(&m.fs, a.ino() as u32)? as usize;
        let b_off = inode_offset(&m.fs, b.ino() as u32)? as usize;
        let mut img = image(&m)?;
        for off in [a_off, b_off] {
            w32(&mut img, off + 0x1c, 8);
            w32(&mut img, off + 0x68, 255);
        }
        w32(&mut img, 255 * 4096, 0xea020000);
        w32(&mut img, 255 * 4096 + 4, 2);
        w32(&mut img, 255 * 4096 + 8, 1);
        set_block_bit(&mut img[2 * 4096..3 * 4096], 255, true);
        w16(&mut img, 4096 + 0xc, 248);
        w32(&mut img, 1024 + 0xc, 248);
        kassert_eq!(mount_check_report(&img), Ok(AllocationReport { leaked_blocks: 0 }));
        let m = mount(img, 422)?;
        kassert!(!m.fs.read_only());
        m.root.unlink(b"a").map_err(|_| "unlink shared xattr owner")?;
        let img = image(&m)?;
        kassert_eq!(u32::from_le_bytes(img[255 * 4096 + 4..255 * 4096 + 8].try_into().unwrap()), 2);
        kassert_eq!(mount_check_report(&img), Ok(AllocationReport { leaked_blocks: 1 }));
        let again = mount(img, 423)?;
        kassert!(!again.fs.read_only());
        let b = again.root.lookup(b"b").map_err(|_| "remaining owner")?;
        kassert_eq!(b.write_at(0, b"still writable"), Ok(14));
        again.fs.sync().map_err(|_| "sync remaining owner")?;
        kassert_eq!(mount_check_report(&image(&again)?), Ok(AllocationReport { leaked_blocks: 1 }));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_mount_volume_beyond_device_is_read_only() {
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(256);
        crate::vfs::write_u32le(&mut img, 1024 + 4, 257);
        assert_mount_forced_ro(img, 424, "volume exceeds device capacity")?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_socket_mknod_writes_a_special_inode() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::ext4::AllocationReport;

        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 478)?;
        let free_i = free_inodes(&m.fs);
        let sock = m
            .root
            .mknod(b"sock", InodeType::Socket, NewInode::root(0o755), DevId::default())
            .map_err(|_| "mknod sock")?;
        let st = sock.stat().map_err(|_| "stat sock")?;
        kassert_eq!(st.inode_type, InodeType::Socket);
        kassert_eq!(st.mode, 0o755);
        kassert_eq!(st.size, 0);
        kassert_eq!(st.blocks, 0);
        kassert_eq!(st.nlink, 1);

        // Duplicate name fails with EEXIST.
        kassert_eq!(
            m.root.mknod(b"sock", InodeType::Socket, NewInode::root(0o755), DevId::default()).err(),
            Some(VfsError::Exist)
        );

        // Inspect on-disk inode: S_IFSOCK mode, no EXTENTS flag, 0 blocks, and all 60 i_block bytes zeroed.
        let off = inode_offset(&m.fs, sock.ino() as u32)? as usize;
        let img = image(&m)?;
        let raw_mode = u16::from_le_bytes(img[off..off + 2].try_into().unwrap());
        let raw_blocks = u32::from_le_bytes(img[off + 0x1c..off + 0x20].try_into().unwrap());
        let raw_flags = u32::from_le_bytes(img[off + 0x20..off + 0x24].try_into().unwrap());
        kassert_eq!(raw_mode & 0xf000, 0xc000);
        kassert_eq!(raw_mode & 0o7777, 0o755);
        kassert_eq!(raw_blocks, 0);
        kassert_eq!(raw_flags & InodeFlags::EXTENTS.bits(), 0);
        kassert!(img[off + I_BLOCK_OFFSET as usize..off + I_BLOCK_OFFSET as usize + 60].iter().all(|&b| b == 0));

        // Allocation checker accepts the on-disk socket inode and read-only remount reads it back as Socket.
        kassert_eq!(mount_check_report(&img), Ok(AllocationReport { leaked_blocks: 0 }));
        let ro = mount_ro_image(img, 479)?;
        let ro_sock = ro.root_inode().lookup(b"sock").map_err(|_| "ro lookup sock")?;
        kassert_eq!(ro_sock.inode_type(), InodeType::Socket);

        // Unlink restores free inode count and leaves clean allocation.
        drop(sock);
        m.root.unlink(b"sock").map_err(|_| "unlink sock")?;
        kassert_eq!(free_inodes(&m.fs), free_i);
        kassert_eq!(mount_check_report(&image(&m)?), Ok(AllocationReport { leaked_blocks: 0 }));
        Ok(())
    }
);

crate::ktest!(
    fn ext4_reclaim_dirty_skips_writable_mapped_prefix() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        const MAX_EVICT: usize = 2;
        const PREFIX: usize = MAX_EVICT + 1;
        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 222)?;
        let f = m.root.create(b"mapped-prefix", NewInode::root(0o644)).map_err(|_| "create")?;
        let data = pattern((PREFIX + MAX_EVICT) * PAGE_SIZE, 9);
        f.write_at(0, &data).map_err(|_| "write")?;
        let f4 = m.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live")?;
        let mut maps = Vec::new();
        let mut writable = Vec::new();
        for idx in 0..PREFIX {
            let mapped = super::page_cache::mmap_page(&f, idx as u64).map_err(|_| "map")?;
            writable.push(mapped.map_writable());
            maps.push(mapped);
        }
        kassert_eq!(f4.reclaim_dirty_pages(MAX_EVICT), MAX_EVICT);
        kassert_eq!(f4.pages.lock().len(), PREFIX);
        for mapped in &maps {
            kassert!(mapped.page().is_dirty());
        }
        kassert_eq!(read_all(&f)?, data);
        drop(writable);
        drop(maps);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_reclaim_skips_dirty_pages_while_snap_gate_closed() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};

        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 223)?;
        let f = m.root.create(b"gate-reclaim", NewInode::root(0o644)).map_err(|_| "create")?;
        let p0 = pattern(PAGE_SIZE, 11);
        let p1 = pattern(PAGE_SIZE, 22);
        // Write page 0 and flush it to disk so it is cached & clean; then dirty page 1.
        f.write_at(0, &p0).map_err(|_| "write p0")?;
        f.sync(false).map_err(|_| "sync p0")?;
        f.write_at(PAGE_SIZE as u64, &p1).map_err(|_| "write p1")?;

        let f4 = m.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live")?;
        kassert_eq!(f4.pages.lock().len(), 2);

        // Close the gate on a background thread so this thread is at depth 0 (like kreclaimd).
        let (closer, release) = crate::vfs::snap_gate::close_until_flag(m.fs.gate(), "reclaim-closer")?;

        // While gate is closed: reclaim evicts only the clean page (page 0), skipping dirty page 1.
        kassert_eq!(f4.reclaim_dirty_pages(16), 1);
        kassert_eq!(f4.pages.lock().len(), 1);
        kassert!(f4.pages.lock().get(1).ok_or("dirty page 1 kept")?.is_dirty());

        // Reopen the gate: reclaim now flushes and evicts dirty page 1.
        release.store(true, Ordering::Release);
        closer.finish()?;
        kassert_eq!(f4.reclaim_dirty_pages(16), 1);
        kassert_eq!(f4.pages.lock().len(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_write_blocks_at_closed_snap_gate_and_resumes() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicBool;

        let m = mount(crate::vfs::build_minimal_ext4_image_blocks(256), 225)?;
        let f = m.root.create(b"gate-write", NewInode::root(0o644)).map_err(|_| "create")?;
        let payload = b"after-gate-reopen";

        let (closer, release) = crate::vfs::snap_gate::close_until_flag(m.fs.gate(), "write-closer")?;

        let done = Arc::new(AtomicBool::new(false));
        let f_bg = Arc::clone(&f);
        let done_bg = Arc::clone(&done);
        let writer = crate::sched::spawn("ext4-writer", move || {
            if f_bg.write_at(0, payload) == Ok(payload.len()) {
                done_bg.store(true, Ordering::Release);
            }
        })
        .map_err(|_| "spawn writer")?;

        // Wait until the ext4 entry point is actually blocked at the closed snap gate.
        kassert!(crate::smp::spin_until(crate::time::now_ns() + crate::vfs::snap_gate::KTEST_SAFETY_CAP_NS, || m
            .fs
            .gate()
            .open_waiters()
            == 1));
        kassert!(!done.load(Ordering::Acquire));

        release.store(true, Ordering::Release);
        closer.finish()?;
        writer.join();
        kassert!(done.load(Ordering::Acquire));

        let mut got = [0u8; 17];
        kassert_eq!(f.read_at(0, &mut got), Ok(payload.len()));
        kassert_eq!(&got, payload);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_inode_generation_is_unique_across_free_and_reallocation() {
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, MemBlockDevice};

        // Pure seed helper unit assertions (item 11).
        kassert_eq!(generation_seed_from(Ok(0), 0), 1);
        kassert_eq!(generation_seed_from(Ok(0), 0x1234), 1);
        kassert_eq!(generation_seed_from(Ok(7), 99), 7);
        kassert_eq!(generation_seed_from(Err(()), 0x1234), 0x1234);
        kassert_eq!(generation_seed_from(Err(()), 0), 1);

        let img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
        base.seed(0, &img);
        let bcache =
            Arc::new(SleepMutex::new(BlockCache::new(base as Arc<dyn BlockDevice>, 64).map_err(|_| "bcache")?));
        let fs = Ext4FileSystem::mount_with_snap(bcache, DevId::makedev(0, 226), false, None)
            .map_err(|_| "mount_with_snap")?;
        let root = fs.root_inode();

        let a = root.create(b"first", NewInode::root(0o644)).map_err(|_| "create first")?;
        let a_ino = a.ino();
        let a_gen = fs.lookup_live_by_lock_id(a.lock_id()).ok_or("live a")?.generation;
        kassert!(a_gen != 0);
        // Writable mount seeds the generation counter from RNG/clock rather than leaving ext4plus's default 1.
        kassert!(a_gen != 1);

        root.unlink(b"first").map_err(|_| "unlink first")?;
        drop(a);

        let b = root.create(b"second", NewInode::root(0o644)).map_err(|_| "create second")?;
        let b_ino = b.ino();
        let b_gen = fs.lookup_live_by_lock_id(b.lock_id()).ok_or("live b")?.generation;
        kassert_eq!(b_ino, a_ino);
        kassert!(b_gen != 0);
        kassert!(b_gen != a_gen);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_revalidates_unchanged_freed_and_reused_inodes() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::namespace::resolve::{compute_cwd_path, resolve_path};
        use lumen_vfs::{ResolveFlags, SetTime, Timespec};

        let s = snap_ext4(0x71, 64, 64, 227, true)?;
        let ns = crate::vfs::namespace::MntNamespace::new(s.fs.clone(), 0).map_err(|_| "namespace")?;
        crate::vfs::namespace::register(&ns);
        let ns_root = ns.root().map_err(|_| "ns root")?;

        // Pre-snapshot files:
        // - `stay`: modified in place after snapshot (data, mode, owner, times), must refresh.
        // - `reuse_old`: unlinked and its disk_ino reused by `reuse_new` (same Regular type,
        //   different i_generation) after snapshot; `reuse_new` must become stale.
        // - `unlinked_after`: kept open and unlinked after snapshot (detached), must stay valid.
        let stay = s.root.create(b"stay", NewInode::root(0o644)).map_err(|_| "create stay")?;
        stay.write_at(0, b"before-stay").map_err(|_| "write stay")?;
        stay.set_owner(Some(1000), Some(1000)).map_err(|_| "chown stay pre")?;
        let pre_mtime = Timespec { sec: 1_700_000_123, nsec: 0 };
        stay.set_times(SetTime::Set(pre_mtime), SetTime::Set(pre_mtime)).map_err(|_| "utimes stay pre")?;

        let reuse_old = s.root.create(b"reuse_old", NewInode::root(0o644)).map_err(|_| "create reuse_old")?;
        reuse_old.write_at(0, b"before-reuse").map_err(|_| "write reuse_old")?;
        let reuse_ino = reuse_old.ino();
        let reuse_old_gen = s.fs.lookup_live_by_lock_id(reuse_old.lock_id()).ok_or("live reuse_old")?.generation;
        let unlinked_after =
            s.root.create(b"unlinked_after", NewInode::root(0o644)).map_err(|_| "create unlinked_after")?;
        unlinked_after.write_at(0, b"detached-bytes").map_err(|_| "write detached")?;
        s.fs.sync().map_err(|_| "sync pre-snap")?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        // Post-snapshot mutations:
        // 1. Modify `stay` in place (size, content, mode, owner, times).
        stay.write_at(0, b"after-stay-longer").map_err(|_| "modify stay")?;
        stay.set_mode(0o600).map_err(|_| "chmod stay")?;
        stay.set_owner(Some(2000), Some(2000)).map_err(|_| "chown stay post")?;
        let post_mtime = Timespec { sec: 1_700_999_999, nsec: 0 };
        stay.set_times(SetTime::Set(post_mtime), SetTime::Set(post_mtime)).map_err(|_| "utimes stay post")?;

        // 2. Create `freed` (will be unallocated after undo).
        let freed = s.root.create(b"freed", NewInode::root(0o644)).map_err(|_| "create freed")?;
        freed.write_at(0, b"ephemeral").map_err(|_| "write freed")?;

        // 3. Create `after_dir`, mount a child tmpfs onto it in `ns`, and clone `ns` into `ns2`
        //    so both registered namespaces hold the stale mount (item 8).
        let after_dir = s.root.mkdir(b"after_dir", NewInode::root(0o755)).map_err(|_| "mkdir after_dir")?;
        let lookup = crate::vfs::lookup();
        let after_dir_path =
            resolve_path(&lookup, &ns_root, &ns_root, b"after_dir", ResolveFlags::default()).map_err(|_| "resolve")?;
        let child_tmpfs = crate::vfs::tmpfs::Tmpfs::new(DevId::makedev(0, 65520), 64 * 4096);
        ns.mount(&after_dir_path, child_tmpfs, 0).map_err(|_| "mount over after_dir")?;
        let copied = ns.copy_mnt_ns(&ns_root, &ns_root).map_err(|_| "copy_mnt_ns")?;
        crate::vfs::namespace::register(&copied.namespace);
        kassert_eq!(ns.mount_count(), 2);
        kassert_eq!(copied.namespace.mount_count(), 2);

        // 4. Unlink `reuse_old` (dropping its handle so disk_ino is freed), then create `reuse_new`
        //    with the exact same FileType::Regular and disk_ino, keeping `reuse_new` open across undo.
        s.root.unlink(b"reuse_old").map_err(|_| "unlink reuse_old")?;
        drop(reuse_old);
        let reuse_new = s.root.create(b"reuse_new", NewInode::root(0o644)).map_err(|_| "create reuse_new")?;
        reuse_new.write_at(0, b"after-reuse").map_err(|_| "write reuse_new")?;
        let reuse_new_gen = s.fs.lookup_live_by_lock_id(reuse_new.lock_id()).ok_or("live reuse_new")?.generation;
        kassert_eq!(reuse_new.ino(), reuse_ino);
        kassert!(reuse_new_gen != reuse_old_gen);

        // 5. Hold an OpenGuard on `unlinked_after` and unlink it so it detaches
        //    from live_inodes (`open_count > 0` triggers Gate 6 detach-while-open).
        let _open_unlinked = lumen_vfs::OpenGuard::try_new(Arc::clone(&unlinked_after)).map_err(|_| "open unlinked")?;
        s.root.unlink(b"unlinked_after").map_err(|_| "unlink unlinked_after")?;
        kassert!(unlinked_after.is_detached());

        let report = s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "live_undo")?;
        kassert_eq!(report.snap.target_id, 1);
        kassert_eq!(report.snap.dropped_layers, 0);
        kassert_eq!(report.stale_inodes, 3);
        kassert_eq!(report.detached_mounts, 2);

        // (a) Same generation (`stay`): refreshed to pre-snapshot metadata (uid/gid/times/mode/size) and bytes.
        kassert!(!stay.is_stale());
        let stay_st = stay.stat().map_err(|_| "stat stay")?;
        kassert_eq!(stay_st.size, b"before-stay".len() as u64);
        kassert_eq!(stay_st.mode & 0o777, 0o644);
        kassert_eq!(stay_st.uid, 1000);
        kassert_eq!(stay_st.gid, 1000);
        kassert_eq!(stay_st.mtime, pre_mtime);
        let mut buf = [0u8; 32];
        let n = stay.read_at(0, &mut buf).map_err(|_| "read stay")?;
        kassert_eq!(&buf[..n], b"before-stay");

        // (b) Freed (`freed`): stale, removed from live_inodes, every op (including advisory locks) returns ESTALE.
        kassert!(freed.is_stale());
        kassert!(s.fs.lookup_live_by_lock_id(freed.lock_id()).is_none());
        kassert_eq!(freed.stat().err(), Some(VfsError::Stale));
        kassert_eq!(freed.read_at(0, &mut buf), Err(VfsError::Stale));
        kassert_eq!(freed.write_at(0, b"x"), Err(VfsError::Stale));
        kassert_eq!(freed.truncate(0), Err(VfsError::Stale));
        kassert_eq!(freed.sync(false), Err(VfsError::Stale));
        kassert_eq!(freed.set_mode(0o600), Err(VfsError::Stale));
        kassert_eq!(freed.set_owner(Some(0), Some(0)), Err(VfsError::Stale));
        kassert_eq!(freed.set_times(SetTime::Omit, SetTime::Omit), Err(VfsError::Stale));
        kassert_eq!(freed.with_locks_mut(&mut |_| {}), Err(VfsError::Stale));

        // (c) Reused with the same type (`reuse_new` vs restored `reuse_old`):
        //     `reuse_new` has the same disk_ino and FileType::Regular as `reuse_old`,
        //     but a different i_generation -> MUST become stale!
        kassert!(reuse_new.is_stale());
        kassert_eq!(reuse_new.stat().err(), Some(VfsError::Stale));
        kassert_eq!(reuse_new.read_at(0, &mut buf), Err(VfsError::Stale));
        kassert_eq!(s.root.lookup(b"reuse_new").err(), Some(VfsError::NoEnt));
        let restored = s.root.lookup(b"reuse_old").map_err(|_| "lookup reuse_old")?;
        kassert_eq!(restored.ino(), reuse_ino);
        kassert!(!restored.is_stale());
        let n = restored.read_at(0, &mut buf).map_err(|_| "read restored")?;
        kassert_eq!(&buf[..n], b"before-reuse");

        // (d) Detached inode (`unlinked_after`): untouched by undo, still readable.
        kassert!(!unlinked_after.is_stale());
        kassert!(unlinked_after.is_detached());
        let n = unlinked_after.read_at(0, &mut buf).map_err(|_| "read detached")?;
        kassert_eq!(&buf[..n], b"detached-bytes");

        // (e) Stale directory mountpoint detached across BOTH registered namespaces and stale cwd -> NoEnt.
        kassert!(after_dir.is_stale());
        kassert_eq!(after_dir.lookup(b"x").err(), Some(VfsError::Stale));
        kassert_eq!(ns.mount_count(), 1);
        kassert_eq!(copied.namespace.mount_count(), 1);
        kassert_eq!(compute_cwd_path(&lookup, &ns_root, &after_dir_path), Err(VfsError::NoEnt));

        // (f) Volume stays writable after undo.
        let post = s.root.create(b"post_undo", NewInode::root(0o644)).map_err(|_| "create post_undo")?;
        post.write_at(0, b"ok").map_err(|_| "write post_undo")?;
        s.fs.sync().map_err(|_| "sync post_undo")?;

        drop(copied);
        drop(after_dir_path);
        drop(ns_root);
        drop(ns);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_invalidation_unmaps_mapped_page() {
        use self::ktest_util::*;
        use crate::mm::user_vm::{AddressSpace, FaultResult, MapLock, Sharing, file_vm_open};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use lumen_vm::{MapPlace, Prot};

        let s = snap_ext4(0x72, 64, 64, 228, true)?;

        // Pre-snapshot file `a` (2 pages: page 0 starts with "BEFORE", page 1 filled with 'P').
        let a = s.root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
        let mut a_data = alloc::vec![b'A'; 2 * PAGE_SIZE];
        a_data[..6].copy_from_slice(b"BEFORE");
        a_data[PAGE_SIZE..].fill(b'P');
        a.write_at(0, &a_data).map_err(|_| "write a")?;
        s.fs.sync().map_err(|_| "sync pre-snap")?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        // Post-snapshot: modify `a` in place and create new file `b`.
        a.write_at(0, b"AFTER!").map_err(|_| "modify a")?;
        let b = s.root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
        b.write_at(0, &alloc::vec![b'B'; PAGE_SIZE]).map_err(|_| "write b")?;

        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let rw = Prot::READ | Prot::WRITE;
        let a_shared = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE as u64,
                rw,
                file_vm_open(&a)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap a shared")?;
        let a_priv = space
            .mmap_file(
                MapPlace::Hint(None),
                (2 * PAGE_SIZE) as u64,
                rw,
                file_vm_open(&a)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap a priv")?;
        let b_shared = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE as u64,
                rw,
                file_vm_open(&b)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap b shared")?;

        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut buf = [0u8; 6];
            kassert_eq!(copy_from_user(&mut buf, a_shared), Ok(()));
            kassert_eq!(&buf, b"AFTER!");
            // Dirty `a` through its shared mapping too.
            kassert_eq!(copy_to_user(a_shared, b"DIRTY!"), Ok(()));
            // Fault page 0 of `a_priv` read-only (stays page-cache-backed).
            kassert_eq!(copy_from_user(&mut buf, a_priv), Ok(()));
            kassert_eq!(&buf, b"DIRTY!");
            // Fault page 1 of `a_priv` and CoW it (private anonymous page).
            kassert_eq!(copy_to_user(a_priv + PAGE_SIZE as u64, b"COW!!!"), Ok(()));
            // Fault `b_shared`.
            kassert_eq!(copy_from_user(&mut buf, b_shared), Ok(()));
            kassert_eq!(&buf, b"BBBBBB");
        }

        // Live undo must unmap page-cache leaves of `a` and `b` while sparing `a_priv`'s CoW'd page 1.
        s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "live_undo")?;
        kassert!(!a.is_stale());
        kassert!(b.is_stale());

        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut buf = [0u8; 6];
            // `a_shared` and `a_priv` page 0 refault from the restored pre-snapshot disk image.
            kassert_eq!(copy_from_user(&mut buf, a_shared), Ok(()));
            kassert_eq!(&buf, b"BEFORE");
            kassert_eq!(copy_from_user(&mut buf, a_priv), Ok(()));
            kassert_eq!(&buf, b"BEFORE");
            // `a_priv` page 1 stayed mapped with its CoW'd private contents.
            kassert_eq!(copy_from_user(&mut buf, a_priv + PAGE_SIZE as u64), Ok(()));
            kassert_eq!(&buf, b"COW!!!");
        }
        // Faulting `b_shared` after undo delivers SIGBUS (FaultResult::BusError).
        kassert_eq!(space.handle_page_fault(b_shared, 0x4), FaultResult::BusError);

        space.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_resets_store_full_and_restores_writability() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};

        let s = snap_ext4(0x73, 12, 4, 229, true)?;
        let pre = s.root.create(b"pre", NewInode::root(0o644)).map_err(|_| "create pre")?;
        pre.write_at(0, b"kept").map_err(|_| "write pre")?;
        let fixtures = prepare_store_full_fixtures(&s.fs, 12)?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        trip_store_full(&s.fs, &s.snap, &fixtures, 12)?;

        // Live undo must succeed from StoreFull, empty layer 1 (0 layers above
        // snapshot 1 dropped, all 12 store blocks freed), reset the latch, and
        // restore writability.
        let report = s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "live_undo")?;
        kassert_eq!(report.snap.dropped_layers, 0);
        kassert_eq!(report.snap.freed_blocks, 12);
        kassert_eq!(s.fs.trip_cause(), None);
        kassert!(!s.fs.errored());
        kassert!(!s.fs.read_only());
        kassert!(!s.snap.is_store_full());

        let mut buf = [0u8; 8];
        let n = pre.read_at(0, &mut buf).map_err(|_| "read pre")?;
        kassert_eq!(&buf[..n], b"kept");

        let post = s.root.create(b"after-reset", NewInode::root(0o644)).map_err(|_| "create after reset")?;
        post.write_at(0, b"writable").map_err(|_| "write after reset")?;
        s.fs.sync().map_err(|_| "sync after reset")?;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_enomem_before_commit_leaves_volume_intact() {
        use self::ktest_util::*;
        use crate::mm::user_vm::{AddressSpace, MapLock, Sharing, file_vm_open};
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockDevice;
        use lumen_vm::{MapPlace, Prot};

        // Use allocation-free block devices so countdown `refuse_after(n)` can
        // step through EVERY pre-step-4 allocation (`prepare_live_undo`,
        // `snapshot_live`, `prepare_reload`, `prepare_fs_invalidation`,
        // `prepare_stale_detach`, and step-2 `invalidate_file_cache_mappings`)
        // until the undo succeeds cleanly without panicking in test devices.
        let base = Arc::new(NoAllocMemDevice::new(crate::vfs::build_minimal_ext4_image_blocks(256)));
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 64;
        let store = Arc::new(NoAllocMemDevice::new(vec![0u8; (store_blocks as usize) * lumen_snap::BLOCK_SIZE]));
        lumen_snap::format_store(&*store, [0x74; 16], 0).map_err(|_| "format store")?;
        let (snap, fs, root) = snap_ext4_on(
            base as Arc<dyn BlockDevice>,
            store as Arc<dyn BlockDevice>,
            64,
            |c| Arc::new(SleepMutex::new(c)),
            238,
            true,
        )?;

        let a = root.create(b"a", NewInode::root(0o644)).map_err(|_| "create a")?;
        a.write_at(0, b"v1").map_err(|_| "write v1")?;
        fs.sync().map_err(|_| "sync pre")?;
        snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        a.write_at(0, b"v2").map_err(|_| "write v2")?;
        let b = root.create(b"b", NewInode::root(0o644)).map_err(|_| "create b")?;
        b.write_at(0, b"new").map_err(|_| "write b")?;

        // Map `a` into a user AddressSpace and fault a page so step 2 also
        // allocates snapshot/VA buffers and is covered by the countdown.
        let space = Arc::new(AddressSpace::new().map_err(|_| "space")?);
        let a_va = space
            .mmap_file(
                MapPlace::Hint(None),
                PAGE_SIZE as u64,
                Prot::READ,
                file_vm_open(&a)?,
                0,
                Sharing::Shared,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap a")?;
        {
            let _active = crate::sched::UserSpaceGuard::enter(space.clone());
            let mut probe = [0u8; 2];
            kassert_eq!(crate::user::copy_from_user(&mut probe, a_va), Ok(()));
            kassert_eq!(&probe, b"v2");
        }

        // Countdown: refuse after `n = 0, 1, 2, ...` allocations until undo
        // succeeds. Every refused attempt must return `Refused(NoMem)` with
        // volume intact and writable.
        let mut refusals = 0usize;
        let mut succeeded = false;
        let mut buf = [0u8; 8];
        for n in 0..256usize {
            let res = {
                let _guard = RestoreHeapGuard(true);
                crate::mm::heap::refuse_after(n);
                fs.live_undo(&snap, lumen_snap::UndoTarget::Latest)
            };
            match res {
                Err(LiveUndoError::Refused(RefuseReason::NoMem)) => {
                    refusals += 1;
                    kassert!(!fs.errored());
                    kassert!(!fs.read_only());
                    kassert_eq!(snap.status().layer_count, 1);
                    let got = a.read_at(0, &mut buf).map_err(|_| "read a after enomem")?;
                    kassert_eq!(&buf[..got], b"v2");
                    let got = b.read_at(0, &mut buf).map_err(|_| "read b after enomem")?;
                    kassert_eq!(&buf[..got], b"new");
                    // Re-fault `a_va` if a prior step-2 attempt partially unmapped it.
                    let _active = crate::sched::UserSpaceGuard::enter(space.clone());
                    let mut probe = [0u8; 2];
                    kassert_eq!(crate::user::copy_from_user(&mut probe, a_va), Ok(()));
                    kassert_eq!(&probe, b"v2");
                }
                Ok(_) => {
                    succeeded = true;
                    break;
                }
                Err(_) => {
                    space.teardown();
                    return Err("unexpected non-NoMem error during ENOMEM countdown");
                }
            }
        }
        kassert!(succeeded);
        kassert!(refusals >= 5);

        let got = a.read_at(0, &mut buf).map_err(|_| "read a after undo")?;
        kassert_eq!(&buf[..got], b"v1");
        kassert!(b.is_stale());
        space.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn ext4_store_full_trips_latch_with_store_full_cause() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};

        // Tiny store: 33 header/table blocks + only 2 data pool blocks + 0 audit blocks.
        let s = snap_ext4(0x42, 2, 4, 224, true)?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;
        s.base.clear_logs();

        // Creating enough files to dirty >2 blocks forces an eviction/write that fills the 2-block pool.
        let mut hit_err = false;
        for i in 0..32u32 {
            let name = alloc::format!("f{i}");
            match s.root.create(name.as_bytes(), NewInode::root(0o644)) {
                Ok(_) => {}
                Err(_) => {
                    hit_err = true;
                    break;
                }
            }
        }
        if !hit_err {
            let _ = s.fs.shared.sync_bcache();
        }
        kassert!(s.fs.errored());
        kassert_eq!(s.fs.trip_cause(), Some(TripCause::StoreFull));
        kassert!(s.fs.read_only());
        kassert_eq!(s.root.create(b"after-full", NewInode::root(0o644)).err(), Some(VfsError::RoFs));
        // Base stayed frozen throughout: zero writes reached base after snapshot 1.
        kassert!(s.base.write_log().is_empty());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_allocates_nothing_after_commit_point() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockDevice;
        use lumen_vfs::ResolveFlags;
        use lumen_vfs::namespace::resolve::resolve_path;

        struct DisarmNoAlloc;
        impl Drop for DisarmNoAlloc {
            fn drop(&mut self) {
                KTEST_NO_ALLOC_AFTER_COMMIT.store(false, Ordering::SeqCst);
            }
        }

        // Use allocation-free block devices so `heap::refuse_from(1)` armed
        // between step 4 and step 8 catches any heap allocation in the real
        // undo path (item 1).
        let base = Arc::new(NoAllocMemDevice::new(crate::vfs::build_minimal_ext4_image_blocks(256)));
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 64;
        let store = Arc::new(NoAllocMemDevice::new(vec![0u8; (store_blocks as usize) * lumen_snap::BLOCK_SIZE]));
        lumen_snap::format_store(&*store, [0x75; 16], 0).map_err(|_| "format store")?;
        let (snap, fs, root) = snap_ext4_on(
            base as Arc<dyn BlockDevice>,
            store as Arc<dyn BlockDevice>,
            64,
            |c| Arc::new(SleepMutex::new(c)),
            480,
            true,
        )?;

        let ns = crate::vfs::namespace::MntNamespace::new(fs.clone(), 0).map_err(|_| "ns")?;
        crate::vfs::namespace::register(&ns);
        let ns_root = ns.root().map_err(|_| "ns root")?;

        let stay = root.create(b"stay", NewInode::root(0o644)).map_err(|_| "create stay")?;
        stay.write_at(0, b"before-no-alloc").map_err(|_| "write stay")?;
        let reuse_old = root.create(b"reuse_old", NewInode::root(0o644)).map_err(|_| "create reuse_old")?;
        reuse_old.write_at(0, b"orig").map_err(|_| "write reuse_old")?;
        let reuse_ino = reuse_old.ino();
        fs.sync().map_err(|_| "sync pre")?;
        snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        stay.write_at(0, b"mutated").map_err(|_| "mutate stay")?;
        let freed = root.create(b"freed", NewInode::root(0o644)).map_err(|_| "create freed")?;
        freed.write_at(0, b"temp").map_err(|_| "write freed")?;
        let mp = root.mkdir(b"mp", NewInode::root(0o755)).map_err(|_| "mkdir mp")?;
        let lookup = crate::vfs::lookup();
        let mp_path = resolve_path(&lookup, &ns_root, &ns_root, b"mp", ResolveFlags::default()).map_err(|_| "res")?;
        let child_tmpfs = crate::vfs::tmpfs::Tmpfs::new(DevId::makedev(0, 65521), 64 * 4096);
        ns.mount(&mp_path, child_tmpfs, 0).map_err(|_| "mount tmpfs")?;
        // Populate InodeCache on `child_tmpfs` (round 2 item 2) and drop every
        // external handle to its mount so `ns` holds the last `Mount`: if step 7
        // dropped the detached mount before step 8 reopened the gate,
        // `mount_dropped -> evict_fs` would allocate `Vec::with_capacity` inside
        // the `refuse_from(1)` window and panic.
        {
            let mounted_mp =
                resolve_path(&lookup, &ns_root, &ns_root, b"mp", ResolveFlags::default()).map_err(|_| "res mounted")?;
            let child_file =
                mounted_mp.inode().create(b"cached", NewInode::root(0o644)).map_err(|_| "create tmpfs file")?;
            drop(child_file);
            let _cached = resolve_path(&lookup, &ns_root, &ns_root, b"mp/cached", ResolveFlags::default())
                .map_err(|_| "res tmpfs file")?;
        }

        root.unlink(b"reuse_old").map_err(|_| "unlink reuse_old")?;
        drop(reuse_old);
        let reuse_new = root.create(b"reuse_new", NewInode::root(0o644)).map_err(|_| "create reuse_new")?;
        kassert_eq!(reuse_new.ino(), reuse_ino);

        let report = {
            let _disarm = DisarmNoAlloc;
            KTEST_NO_ALLOC_AFTER_COMMIT.store(true, Ordering::SeqCst);
            fs.live_undo(&snap, lumen_snap::UndoTarget::Latest).map_err(|_| "no-alloc live_undo")?
        };
        kassert_eq!(report.stale_inodes, 3);
        kassert_eq!(report.detached_mounts, 1);
        kassert!(!stay.is_stale());
        kassert!(freed.is_stale());
        kassert!(mp.is_stale());
        kassert!(reuse_new.is_stale());
        kassert_eq!(ns.mount_count(), 1);
        let mut buf = [0u8; 32];
        let n = stay.read_at(0, &mut buf).map_err(|_| "read stay")?;
        kassert_eq!(&buf[..n], b"before-no-alloc");

        drop(mp_path);
        drop(ns_root);
        drop(ns);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_step7_read_error_fails_closed_on_unrevalidated_inodes() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockDevice;

        struct DisarmNoAlloc;
        impl Drop for DisarmNoAlloc {
            fn drop(&mut self) {
                KTEST_NO_ALLOC_AFTER_COMMIT.store(false, Ordering::SeqCst);
            }
        }

        // Wrap allocation-free devices so `KTEST_NO_ALLOC_AFTER_COMMIT`
        // (`refuse_from(1)`) also exercises `fail_post_commit`'s log,
        // `fail_closed_inodes`, and cache/mount cleanup with zero allocations
        // (round 2 item 8).
        let raw_base = Arc::new(NoAllocMemDevice::new(crate::vfs::build_minimal_ext4_image_blocks(256)));
        let fault_base = Arc::new(FaultBlockDevice::new(raw_base as Arc<dyn BlockDevice>));
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 64;
        let store = Arc::new(NoAllocMemDevice::new(vec![0u8; (store_blocks as usize) * lumen_snap::BLOCK_SIZE]));
        lumen_snap::format_store(&*store, [0x76; 16], 0).map_err(|_| "format store")?;

        let (snap, fs, root) = snap_ext4_on(
            fault_base.clone() as Arc<dyn BlockDevice>,
            store as Arc<dyn BlockDevice>,
            64,
            |c| Arc::new(SleepMutex::new(c)),
            481,
            true,
        )?;

        // `stay` sits in inode-table block 0 (ino <= 16); create filler files until
        // `reuse_old` lands in inode-table block 1 (ino >= 17) so step 7 revalidates
        // root + `stay` first and hits our injected read error on `reuse_new`.
        let stay = root.create(b"stay", NewInode::root(0o644)).map_err(|_| "create stay")?;
        stay.write_at(0, b"before-stay").map_err(|_| "write stay")?;
        let mut fillers = Vec::new();
        let mut reuse_old = None;
        for i in 0..24u32 {
            let name = alloc::format!("fill_{i}");
            let f = root.create(name.as_bytes(), NewInode::root(0o644)).map_err(|_| "create filler")?;
            if f.ino() >= 17 {
                f.write_at(0, b"before-reuse").map_err(|_| "write reuse_old")?;
                reuse_old = Some((name, f));
                break;
            }
            fillers.push(f);
        }
        let (reuse_name, reuse_old) = reuse_old.ok_or("no inode in table block 1")?;
        let reuse_ino = reuse_old.ino() as u32;
        let reuse_blk = inode_offset(&fs, reuse_ino)? / (PAGE_SIZE as u64);
        kassert!(reuse_blk != inode_offset(&fs, stay.ino() as u32)? / (PAGE_SIZE as u64));
        drop(fillers);
        fs.sync().map_err(|_| "sync pre")?;
        snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        // Post-snapshot: modify `stay`, and reuse `reuse_ino` with a new file.
        stay.write_at(0, b"after-stay").map_err(|_| "mutate stay")?;
        root.unlink(reuse_name.as_bytes()).map_err(|_| "unlink reuse_old")?;
        drop(reuse_old);
        let reuse_new = root.create(b"reuse_new", NewInode::root(0o644)).map_err(|_| "create reuse_new")?;
        reuse_new.write_at(0, b"after-reuse").map_err(|_| "write reuse_new")?;
        kassert_eq!(reuse_new.ino() as u32, reuse_ino);

        // Inject a read error on inode-table block 1 during step 7 under
        // `refuse_from(1)` (item 2 + round 2 item 8).
        fault_base.fail_read_block(reuse_blk);
        let res = {
            let _disarm = DisarmNoAlloc;
            KTEST_NO_ALLOC_AFTER_COMMIT.store(true, Ordering::SeqCst);
            fs.live_undo(&snap, lumen_snap::UndoTarget::Latest)
        };
        fault_base.clear();

        kassert_eq!(
            res,
            Err(LiveUndoError::Frozen { step: UndoStep::Step7Revalidate, target: 1, cause: VfsError::Io })
        );
        kassert_eq!(UndoStep::Step3Precheck.durable(), Some(false));
        kassert_eq!(UndoStep::Step4Commit.durable(), None);
        kassert_eq!(UndoStep::Step5Finalize.durable(), None);
        kassert_eq!(UndoStep::Step7Revalidate.durable(), Some(true));
        kassert!(fs.errored());
        kassert!(fs.read_only());
        kassert_eq!(fs.trip_cause(), Some(TripCause::Device));

        // Unrevalidated reused-number inode failed closed: ESTALE.
        kassert!(reuse_new.is_stale());
        let mut buf = [0u8; 32];
        kassert_eq!(reuse_new.stat().err(), Some(VfsError::Stale));
        kassert_eq!(reuse_new.read_at(0, &mut buf), Err(VfsError::Stale));

        // Already-revalidated `stay` still reads its pre-snapshot contents.
        kassert!(!stay.is_stale());
        let n = stay.read_at(0, &mut buf).map_err(|_| "read stay")?;
        kassert_eq!(&buf[..n], b"before-stay");

        // Root still resolves both `stay` and the restored `reuse_old`.
        kassert!(!root.is_stale());
        kassert!(root.lookup(b"stay").is_ok());
        let restored = root.lookup(reuse_name.as_bytes()).map_err(|_| "lookup restored")?;
        let n = restored.read_at(0, &mut buf).map_err(|_| "read restored")?;
        kassert_eq!(&buf[..n], b"before-reuse");
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_reclaim_race_cannot_resurrect_skipped_inode() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::ResolveFlags;
        use lumen_vfs::namespace::resolve::resolve_path;

        let s = snap_ext4(0x77, 64, 64, 482, true)?;
        let ns = crate::vfs::namespace::MntNamespace::new(s.fs.clone(), 0).map_err(|_| "ns")?;
        let ns_root = ns.root().map_err(|_| "ns root")?;

        let orig = s.root.create(b"orig", NewInode::root(0o644)).map_err(|_| "create orig")?;
        orig.write_at(0, b"original-bytes").map_err(|_| "write orig")?;
        let orig_ino = orig.ino();
        let orig_gen = s.fs.lookup_live_by_lock_id(orig.lock_id()).ok_or("orig live")?.generation;
        s.fs.sync().map_err(|_| "sync pre")?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        // Case 1: unreferenced post-snapshot inode held only by dcache before step 6a
        // hits the `strong_count == 1` skip branch in step 7 (item 3).
        s.root.unlink(b"orig").map_err(|_| "unlink orig")?;
        drop(orig);
        let reused_id = {
            let reused = s.root.create(b"reused", NewInode::root(0o644)).map_err(|_| "create reused")?;
            reused.write_at(0, b"reused-bytes").map_err(|_| "write reused")?;
            kassert_eq!(reused.ino(), orig_ino);
            // Populate dcache/icache so `reused` stays alive into `snapshot_live()` and drops to
            // `strong_count == 1` after step 6d invalidates the VFS caches.
            let lookup = crate::vfs::lookup();
            let _ = resolve_path(&lookup, &ns_root, &ns_root, b"reused", ResolveFlags::default())
                .map_err(|_| "resolve reused")?;
            reused.lock_id()
        };
        kassert!(s.fs.lookup_live_by_lock_id(reused_id).is_some());
        let report = s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo 1")?;
        kassert_eq!(report.stale_inodes, 0);
        kassert!(s.fs.lookup_live_by_lock_id(reused_id).is_none());
        let fresh = s.root.lookup(b"orig").map_err(|_| "lookup orig 1")?;
        kassert_eq!(fresh.ino(), orig_ino);
        kassert!(fresh.lock_id() != reused_id);
        let fresh_gen = s.fs.lookup_live_by_lock_id(fresh.lock_id()).ok_or("fresh live")?.generation;
        kassert_eq!(fresh_gen, orig_gen);
        let mut buf = [0u8; 32];
        let n = fresh.read_at(0, &mut buf).map_err(|_| "read fresh 1")?;
        kassert_eq!(&buf[..n], b"original-bytes");

        // Case 2: extra Arc held by a reclaim-like `snapshot_live()` across the undo
        // cannot resurrect the stale object on subsequent lookup.
        drop(fresh);
        s.root.unlink(b"orig").map_err(|_| "unlink orig 2")?;
        let reused2 = s.root.create(b"reused2", NewInode::root(0o644)).map_err(|_| "create reused2")?;
        reused2.write_at(0, b"reused2-bytes").map_err(|_| "write reused2")?;
        kassert_eq!(reused2.ino(), orig_ino);
        let reused2_id = reused2.lock_id();
        let reclaim_hold = s.fs.snapshot_live().map_err(|_| "reclaim snapshot")?;
        drop(reused2);
        let held = reclaim_hold.iter().find(|n| n.lock_id == reused2_id).cloned().ok_or("held reused2")?;
        s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo 2")?;
        kassert!(held.is_stale());
        kassert!(s.fs.lookup_live_by_lock_id(reused2_id).is_none());
        let fresh2 = s.root.lookup(b"orig").map_err(|_| "lookup orig 2")?;
        kassert!(fresh2.lock_id() != reused2_id);
        kassert!(!fresh2.is_stale());
        let fresh2_gen = s.fs.lookup_live_by_lock_id(fresh2.lock_id()).ok_or("fresh2 live")?.generation;
        kassert_eq!(fresh2_gen, orig_gen);
        let n = fresh2.read_at(0, &mut buf).map_err(|_| "read fresh 2")?;
        kassert_eq!(&buf[..n], b"original-bytes");

        drop(held);
        drop(reclaim_hold);
        drop(ns_root);
        drop(ns);
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_pinned_block_refuses_ebusy_before_discard() {
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, BlockError, MemBlockDevice};

        struct PinSimCache {
            inner: SleepMutex<BlockCache<Arc<dyn BlockDevice>>>,
            pinned: AtomicBool,
        }
        impl BlockCacheBackend for PinSimCache {
            fn total_bytes(&self) -> u64 {
                self.inner.lock().total_bytes()
            }
            fn read_at(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), BlockError> {
                self.inner.lock().read_at(byte_off, dst)
            }
            fn write_at(&self, byte_off: u64, src: &[u8]) -> Result<(), BlockError> {
                self.inner.lock().write_at(byte_off, src)
            }
            fn sync(&self) -> Result<(), BlockError> {
                self.inner.lock().sync()
            }
        }
        impl LatchableCache for PinSimCache {
            fn freeze(&self) {
                self.inner.lock().freeze();
            }
            fn stop_writeback(&self) {
                self.inner.lock().stop_writeback();
            }
            fn first_failure(&self) -> Option<BlockError> {
                self.inner.lock().first_failure()
            }
            fn stop_writeback_on_failure(&self) {
                self.inner.lock().stop_writeback_on_failure();
            }
            fn has_pinned_slots(&self) -> bool {
                self.pinned.load(Ordering::Acquire) || self.inner.lock().has_pinned_slots()
            }
            fn invalidate_all(&self) -> Result<(), BlockError> {
                if self.pinned.load(Ordering::Acquire) {
                    return Err(BlockError::CacheFull);
                }
                self.inner.lock().invalidate_all()
            }
            fn resume_writeback(&self) -> Result<(), BlockError> {
                self.inner.lock().resume_writeback()
            }
        }

        let img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
        base.seed(0, &img);
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 64;
        let store = Arc::new(MemBlockDevice::new(512, store_blocks * lumen_snap::SECTORS_PER_BLOCK));
        lumen_snap::format_store(&*store, [0x78; 16], 0).map_err(|_| "format store")?;
        let sim_ref: Arc<crate::sync::SpinLock<Option<Arc<PinSimCache>>>> = Arc::new(crate::sync::SpinLock::new(None));
        let sim_slot = Arc::clone(&sim_ref);
        let (snap, fs, root) = self::ktest_util::snap_ext4_on(
            base as Arc<dyn BlockDevice>,
            store as Arc<dyn BlockDevice>,
            64,
            move |c| {
                let s = Arc::new(PinSimCache { inner: SleepMutex::new(c), pinned: AtomicBool::new(false) });
                *sim_slot.lock() = Some(Arc::clone(&s));
                s
            },
            483,
            true,
        )?;
        let sim = sim_ref.lock().take().ok_or("missing PinSimCache")?;

        let f = root.create(b"pinned", NewInode::root(0o644)).map_err(|_| "create")?;
        f.write_at(0, b"v1").map_err(|_| "write v1")?;
        fs.sync().map_err(|_| "sync")?;
        snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        f.write_at(0, b"v2-dirty").map_err(|_| "write v2")?;
        let f4 = fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live f")?;
        kassert_eq!(f4.pages.lock().dirty_count(), 1);

        // Pin held: live_undo must refuse EBUSY BEFORE discarding dirty pages or freezing (item 4).
        sim.pinned.store(true, Ordering::Release);
        let res = fs.live_undo(&snap, lumen_snap::UndoTarget::Latest);
        kassert!(matches!(res, Err(LiveUndoError::Refused(RefuseReason::Busy))));
        kassert!(!fs.errored());
        kassert!(!fs.read_only());
        kassert_eq!(f4.pages.lock().dirty_count(), 1);
        let mut buf = [0u8; 16];
        let n = f.read_at(0, &mut buf).map_err(|_| "read dirty")?;
        kassert_eq!(&buf[..n], b"v2-dirty");

        // Release pin: undo now succeeds and restores v1.
        sim.pinned.store(false, Ordering::Release);
        fs.live_undo(&snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo after unpin")?;
        let n = f.read_at(0, &mut buf).map_err(|_| "read restored")?;
        kassert_eq!(&buf[..n], b"v1");
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_preserves_generation_counter_across_repeated_undos() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};

        // Item 10 (K1): undo -> create F -> snap -> undo -> unlink F, create G on
        // same inode number, hold G -> undo -> G.is_stale().
        let s = snap_ext4(0x79, 64, 64, 484, true)?;
        s.fs.sync().map_err(|_| "sync 0")?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        // First undo runs `remount_fresh` / `reload_in_place`.
        s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo 1")?;

        let f = s.root.create(b"f", NewInode::root(0o644)).map_err(|_| "create f")?;
        f.write_at(0, b"f-bytes").map_err(|_| "write f")?;
        let f_ino = f.ino();
        let f_gen = s.fs.lookup_live_by_lock_id(f.lock_id()).ok_or("live f")?.generation;
        s.fs.sync().map_err(|_| "sync f")?;
        s.snap.take_snapshot("s2", 200).map_err(|_| "snap 2")?;

        // Second undo to s2 keeps F live.
        s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo 2")?;
        kassert!(!f.is_stale());

        // Unlink F, drop it, create G on the same inode number, hold G across undo.
        s.root.unlink(b"f").map_err(|_| "unlink f")?;
        drop(f);
        let g = s.root.create(b"g", NewInode::root(0o644)).map_err(|_| "create g")?;
        g.write_at(0, b"g-bytes").map_err(|_| "write g")?;
        kassert_eq!(g.ino(), f_ino);
        let g_gen = s.fs.lookup_live_by_lock_id(g.lock_id()).ok_or("live g")?.generation;
        kassert!(g_gen != f_gen);

        s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo 3")?;
        kassert!(g.is_stale());
        let f_back = s.root.lookup(b"f").map_err(|_| "lookup f back")?;
        let mut buf = [0u8; 16];
        let n = f_back.read_at(0, &mut buf).map_err(|_| "read f back")?;
        kassert_eq!(&buf[..n], b"f-bytes");
        Ok(())
    }
);

crate::ktest!(
    fn ext4_corrupt_trip_after_store_full_escalates_and_refuses_undo() {
        use self::ktest_util::*;
        use crate::{kassert, kassert_eq};

        // Round 2 item 3: go through the production `Ext4Write::on_allocation_corruption`
        // -> `trip_corrupt` path after `StoreFull` (which leaves `first_failure` set).
        // `trip_corrupt` must escalate `StoreFull` to `Corrupt` and log an escalation
        // ERROR so live_undo refuses with `ReadOnly` instead of resetting the volume.
        let s = snap_ext4(0x7a, 12, 4, 485, true)?;
        let fixtures = prepare_store_full_fixtures(&s.fs, 12)?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;
        trip_store_full(&s.fs, &s.snap, &fixtures, 12)?;

        let corrupt = match Ext4::load(Box::new(vec![0u8; 4096])) {
            Err(Ext4Error::Corrupt(c)) => c,
            _ => return Err("expected Corrupt from zeroed image"),
        };
        BcacheIo(Arc::clone(&s.fs.shared.cache)).on_allocation_corruption(&corrupt);
        kassert_eq!(s.fs.trip_cause(), Some(TripCause::Corrupt(corrupt)));
        let res = s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest);
        kassert!(matches!(res, Err(LiveUndoError::Refused(RefuseReason::ReadOnly))));
        kassert!(s.fs.read_only());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_clean_has_journal_volume_succeeds() {
        use self::ktest_util::*;
        use crate::vfs::{write_u16le as w16, write_u32le as w32};
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockDevice;
        use lumen_vfs::ext4::AllocationReport;

        // Round 2 item 6: a real clean `HAS_JOURNAL` volume (journal inode 8
        // with a valid clean JBD2 v2 superblock in allocated block 7, and no
        // `RECOVERY` flag) passes allocation checks, mounts read-write, and
        // live `undo` succeeds cleanly (never FROZEN).
        let mut img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let compat_off = 1024 + 0x5c;
        let compat = u32::from_le_bytes(img[compat_off..compat_off + 4].try_into().unwrap()) | 0x0004;
        w32(&mut img, compat_off, compat);
        w32(&mut img, 1024 + 0xe0, 8); // s_journal_inum = 8 (already marked in imap)
        // Allocate block 7 for journal inode 8 (blocks 0..=6 are already used).
        img[2 * 4096] |= 1 << 7;
        w32(&mut img, 1024 + 0x0c, 248); // s_free_blocks_count: 249 -> 248
        w16(&mut img, 4096 + 0x0c, 248); // bg_free_blocks_count_lo: 249 -> 248
        let j_ino_off = 4 * 4096 + 7 * 256; // inode 8 is 0-indexed slot 7
        w16(&mut img, j_ino_off, 0o100600);
        w32(&mut img, j_ino_off + 0x04, 4096);
        w16(&mut img, j_ino_off + 0x1a, 1);
        w32(&mut img, j_ino_off + 0x1c, 8); // 4096 / 512
        w32(&mut img, j_ino_off + 0x20, 0x0008_0000); // EXT4_EXTENTS_FL
        w16(&mut img, j_ino_off + 0x28, 0xf30a);
        w16(&mut img, j_ino_off + 0x2a, 1);
        w16(&mut img, j_ino_off + 0x2c, 4);
        w16(&mut img, j_ino_off + 0x2e, 0);
        w32(&mut img, j_ino_off + 0x34, 0);
        w16(&mut img, j_ino_off + 0x38, 1);
        w16(&mut img, j_ino_off + 0x3a, 0);
        w32(&mut img, j_ino_off + 0x3c, 7);
        w16(&mut img, j_ino_off + 0x80, 32);
        // Clean JBD2 v2 journal superblock (big-endian) in block 7 (`s_start = 0`).
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&img[1024 + 0x68..1024 + 0x78]);
        let jsb = &mut img[7 * 4096..7 * 4096 + 1024];
        jsb[0x00..0x04].copy_from_slice(&0xc03b_3998u32.to_be_bytes()); // JBD2_MAGIC_NUMBER
        jsb[0x04..0x08].copy_from_slice(&4u32.to_be_bytes()); // SUPERBLOCK_V2
        jsb[0x0c..0x10].copy_from_slice(&4096u32.to_be_bytes()); // s_blocksize
        jsb[0x10..0x14].copy_from_slice(&1u32.to_be_bytes()); // s_maxlen
        jsb[0x14..0x18].copy_from_slice(&1u32.to_be_bytes()); // s_first
        jsb[0x18..0x1c].copy_from_slice(&1u32.to_be_bytes()); // s_sequence
        jsb[0x1c..0x20].copy_from_slice(&0u32.to_be_bytes()); // s_start = 0 (clean)
        jsb[0x28..0x2c].copy_from_slice(&0x12u32.to_be_bytes()); // IS_64BIT | CHECKSUM_V3
        jsb[0x30..0x40].copy_from_slice(&uuid);
        jsb[0x50] = 4; // CHECKSUM_TYPE_CRC32C
        let csum = lumen_snap::crc32c::ext4_sb_crc32c(&jsb[..1024]);
        jsb[0xfc..0x100].copy_from_slice(&csum.to_be_bytes());
        kassert_eq!(mount_check_report(&img), Ok(AllocationReport { leaked_blocks: 0 }));

        let base = Arc::new(NoAllocMemDevice::new(img));
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 64;
        let store = Arc::new(NoAllocMemDevice::new(vec![0u8; (store_blocks as usize) * lumen_snap::BLOCK_SIZE]));
        lumen_snap::format_store(&*store, [0x7c; 16], 0).map_err(|_| "format store")?;
        let (snap, fs, root) = snap_ext4_on(
            base as Arc<dyn BlockDevice>,
            store as Arc<dyn BlockDevice>,
            64,
            |c| Arc::new(SleepMutex::new(c)),
            490,
            true,
        )?;
        kassert!(!fs.read_only());

        let f = root.create(b"j", NewInode::root(0o644)).map_err(|_| "create j")?;
        f.write_at(0, b"before-j").map_err(|_| "write before-j")?;
        fs.sync().map_err(|_| "sync pre")?;
        snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        f.write_at(0, b"after-j!").map_err(|_| "write after-j")?;
        fs.live_undo(&snap, lumen_snap::UndoTarget::Latest).map_err(|_| "clean has_journal live_undo")?;
        kassert!(!fs.errored());
        kassert!(!fs.read_only());
        let mut buf = [0u8; 16];
        let n = f.read_at(0, &mut buf).map_err(|_| "read j after undo")?;
        kassert_eq!(&buf[..n], b"before-j");
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_wakes_blocked_advisory_lock_waiters() {
        use self::ktest_util::*;
        use crate::arch::syscall::SyscallFrame;
        use crate::linux::process::{self, KernelFile, in_test_process, install_current_fd};
        use crate::linux::{errno, general, syscall};
        use crate::vfs::snap_gate::KTEST_SAFETY_CAP_NS;
        use crate::{kassert, kassert_eq};
        use core::mem::size_of;
        use lumen_vfs::OpenFlags;

        fn wait_until(pred: impl Fn() -> bool) -> bool {
            let deadline = crate::time::now_ns().saturating_add(KTEST_SAFETY_CAP_NS);
            while !pred() {
                if crate::time::now_ns() >= deadline {
                    return false;
                }
                crate::sched::yield_now();
            }
            true
        }

        fn do_flock(fd: i32, op: u32) -> u64 {
            let mut frame = SyscallFrame {
                rax: u64::from(general::__NR_flock),
                rdi: fd as u64,
                rsi: u64::from(op),
                ..SyscallFrame::default()
            };
            let _ = syscall::dispatch(&mut frame);
            frame.rax
        }

        fn do_fcntl_wrlck(fd: i32, cmd: u32) -> Result<u64, &'static str> {
            let mut raw = [0u8; size_of::<general::flock>()];
            raw[0..2].copy_from_slice(&(general::F_WRLCK as i16).to_le_bytes());
            raw[2..4].copy_from_slice(&(general::SEEK_SET as i16).to_le_bytes());
            let at = process::KTEST_USER_VA + 8192;
            crate::user::copy_to_user(at, &raw).map_err(|_| "copy flock struct")?;
            let mut frame = SyscallFrame {
                rax: u64::from(general::__NR_fcntl),
                rdi: fd as u64,
                rsi: u64::from(cmd),
                rdx: at,
                ..SyscallFrame::default()
            };
            let _ = syscall::dispatch(&mut frame);
            Ok(frame.rax)
        }

        let estale = (-(errno::ESTALE as i64)) as u64;
        in_test_process(move |_| -> crate::ktest::TestResult {
            let s = snap_ext4(0x7d, 64, 64, 491, true)?;
            s.fs.sync().map_err(|_| "sync pre")?;
            s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

            // Files created after the snapshot will be retired stale by `live_undo`.
            let flock_inode = s.root.create(b"lock-flock", NewInode::root(0o644)).map_err(|_| "create flock file")?;
            let posix_inode = s.root.create(b"lock-posix", NewInode::root(0o644)).map_err(|_| "create posix file")?;

            let rw = OpenFlags::from_bits(OpenFlags::O_RDWR);
            let f_a = KernelFile::new_unchecked_flags(Arc::clone(&flock_inode), Arc::from(&b"/lock-flock"[..]), rw)
                .map_err(|_| "open flock a")?;
            let p_a = KernelFile::new_unchecked_flags(Arc::clone(&posix_inode), Arc::from(&b"/lock-posix"[..]), rw)
                .map_err(|_| "open posix a")?;
            let fd_flock_a = install_current_fd(f_a, false).map_err(|_| "install flock a")?;
            let fd_posix_a = install_current_fd(p_a, false).map_err(|_| "install posix a")?;

            kassert_eq!(do_flock(fd_flock_a, general::LOCK_EX), 0);
            kassert_eq!(do_fcntl_wrlck(fd_posix_a, general::F_SETLK)?, 0);

            let baseline = process::lock_waiters();
            let flock_done = Arc::new(AtomicBool::new(false));
            let flock_res = Arc::new(AtomicU64::new(0));
            let posix_done = Arc::new(AtomicBool::new(false));
            let posix_res = Arc::new(AtomicU64::new(0));

            let t_flock = {
                let inode = Arc::clone(&flock_inode);
                let done = Arc::clone(&flock_done);
                let res = Arc::clone(&flock_res);
                crate::sched::spawn("undo-flock", move || {
                    let _ = in_test_process(move |_| {
                        if let Ok(file) = KernelFile::new_unchecked_flags(inode, Arc::from(&b"/lock-flock"[..]), rw)
                            && let Ok(fd) = install_current_fd(file, false)
                        {
                            res.store(do_flock(fd, general::LOCK_EX), Ordering::Release);
                        }
                        done.store(true, Ordering::Release);
                    });
                })
                .map_err(|_| "spawn undo-flock")?
            };
            let t_posix = {
                let inode = Arc::clone(&posix_inode);
                let done = Arc::clone(&posix_done);
                let res = Arc::clone(&posix_res);
                crate::sched::spawn("undo-setlkw", move || {
                    let _ = in_test_process(move |_| {
                        if let Ok(file) = KernelFile::new_unchecked_flags(inode, Arc::from(&b"/lock-posix"[..]), rw)
                            && let Ok(fd) = install_current_fd(file, false)
                            && let Ok(r) = do_fcntl_wrlck(fd, general::F_SETLKW)
                        {
                            res.store(r, Ordering::Release);
                        }
                        done.store(true, Ordering::Release);
                    });
                })
                .map_err(|_| "spawn undo-setlkw")?
            };

            // Wait until both threads are actually blocked in `wait_for_lock_release`.
            let both_waiting = wait_until(|| process::lock_waiters() >= baseline + 2);
            if !both_waiting {
                process::locks_released();
                t_flock.join();
                t_posix.join();
                return Err("lock waiters never blocked");
            }
            kassert!(!flock_done.load(Ordering::Acquire));
            kassert!(!posix_done.load(Ordering::Acquire));

            // Keep holder fds open across undo: only undo's `locks_released()`
            // can wake the blocked waiters.
            let report = s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "live_undo")?;
            kassert_eq!(report.stale_inodes, 2);

            let both_woke = wait_until(|| flock_done.load(Ordering::Acquire) && posix_done.load(Ordering::Acquire));
            if !both_woke {
                process::locks_released();
                t_flock.join();
                t_posix.join();
                return Err("blocked lock waiters did not wake after live_undo");
            }
            t_flock.join();
            t_posix.join();

            kassert_eq!(flock_res.load(Ordering::Acquire), estale);
            kassert_eq!(posix_res.load(Ordering::Acquire), estale);
            kassert!(flock_inode.is_stale());
            kassert!(posix_inode.is_stale());
            Ok(())
        })??;
        Ok(())
    }
);

crate::ktest!(
    fn ext4_live_undo_fork_preserves_stale_private_cow_page() {
        use self::ktest_util::*;
        use crate::mm::user_vm::{AddressSpace, FaultResult, MapLock, Sharing, file_vm_open};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};
        use lumen_vm::{MapPlace, Prot};

        let s = snap_ext4(0x7e, 64, 64, 492, true)?;
        s.fs.sync().map_err(|_| "sync pre")?;
        s.snap.take_snapshot("s1", 100).map_err(|_| "snap 1")?;

        // Create a 2-page file after the snapshot so `live_undo` retires it stale.
        let f = s.root.create(b"stale-fork", NewInode::root(0o644)).map_err(|_| "create stale-fork")?;
        let mut data = alloc::vec![b'A'; 2 * PAGE_SIZE];
        data[PAGE_SIZE..].fill(b'B');
        f.write_at(0, &data).map_err(|_| "write stale-fork")?;

        let parent = Arc::new(AddressSpace::new().map_err(|_| "parent space")?);
        let va = parent
            .mmap_file(
                MapPlace::Hint(None),
                (2 * PAGE_SIZE) as u64,
                Prot::READ | Prot::WRITE,
                file_vm_open(&f)?,
                0,
                Sharing::Private,
                MapLock::UNLIMITED,
            )
            .map_err(|_| "mmap private")?;

        // Write page 0 to create a private CoW copy; leave page 1 untouched.
        {
            let _active = crate::sched::UserSpaceGuard::enter(parent.clone());
            kassert_eq!(copy_to_user(va, b"COW-OK"), Ok(()));
        }

        let report = s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "live_undo")?;
        kassert_eq!(report.stale_inodes, 1);
        kassert!(f.is_stale());

        // Forking with a stale mapped file VMA must succeed, inherit the private
        // CoW copy into the child, and keep untouched pages faulting with SIGBUS.
        let child = parent.fork_copy().map_err(|_| "fork_copy with stale mapping")?;
        {
            let _active = crate::sched::UserSpaceGuard::enter(child.clone());
            let mut buf = [0u8; 6];
            kassert_eq!(copy_from_user(&mut buf, va), Ok(()));
            kassert_eq!(&buf, b"COW-OK");
            // Writing in the child CoW-splits the private page without touching the stale inode.
            kassert_eq!(copy_to_user(va, b"CHILD!"), Ok(()));
        }
        kassert_eq!(child.handle_page_fault(va + PAGE_SIZE as u64, 0x4), FaultResult::BusError);

        {
            let _active = crate::sched::UserSpaceGuard::enter(parent.clone());
            let mut buf = [0u8; 6];
            kassert_eq!(copy_from_user(&mut buf, va), Ok(()));
            kassert_eq!(&buf, b"COW-OK");
        }
        kassert_eq!(parent.handle_page_fault(va + PAGE_SIZE as u64, 0x4), FaultResult::BusError);

        child.teardown();
        parent.teardown();
        Ok(())
    }
);

crate::ktest!(
    fn ext4_audit_trip_during_store_full_reset_refreezes_writeback() {
        use crate::{kassert, kassert_eq};
        let m = ktest_util::mount(crate::vfs::build_minimal_ext4_image_blocks(64), 239)?;
        m.fs.sync().map_err(|_| "sync")?;
        let _closed = m.fs.shared.gate.close().map_err(|_| "close gate")?;
        let latch = &m.fs.shared.cache;
        latch.trip(TripCause::StoreFull);
        latch.settle();
        latch.invalidate_all().map_err(|_| "invalidate")?;
        // Deterministically inject the out-of-gate audit trip between the first
        // cause check and resume_writeback, without a clock or scheduling race.
        *m.cache.audit_trip_before_resume.lock() = Arc::downgrade(&m.fs);
        kassert_eq!(latch.reset_store_full(), Err(BlockError::Io));
        kassert_eq!(m.fs.trip_cause(), Some(TripCause::Device));
        kassert!(m.cache.frozen());
        kassert!(m.fs.read_only());
        Ok(())
    }
);

#[cfg(feature = "ktest")]
fn audit_undo_fixture(minor: u32) -> Result<ktest_util::SnapExt4, &'static str> {
    use lumen_bcache::{BlockDevice, MemBlockDevice};
    let img = crate::vfs::build_minimal_ext4_image_blocks(256);
    let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
    base.seed(0, &img);
    drop(img);
    let blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 12 + 1;
    let store = Arc::new(MemBlockDevice::new(512, blocks * lumen_snap::SECTORS_PER_BLOCK));
    lumen_snap::format_store(&*store, [69; 16], 1).map_err(|_| "format audit store")?;
    let (snap, fs, root) = ktest_util::snap_ext4_on(
        base.clone() as Arc<dyn BlockDevice>,
        store.clone() as Arc<dyn BlockDevice>,
        4,
        |cache| Arc::new(SleepMutex::new(cache)),
        minor,
        true,
    )?;
    Ok(ktest_util::SnapExt4 { base, store, snap, fs, root })
}

crate::ktest!(
    fn ext4_audit_failure_before_undo_commit_refuses_without_writes() {
        use crate::{kassert, kassert_eq};
        for point in [UndoAuditPoint::Precheck, UndoAuditPoint::Commit] {
            let s = audit_undo_fixture(240)?;
            let file = s.root.create(b"kept", NewInode::root(0o644)).map_err(|_| "create")?;
            file.write_at(0, b"before").map_err(|_| "before")?;
            s.fs.sync().map_err(|_| "sync before")?;
            s.snap.take_snapshot("audit-race", 0).map_err(|_| "snapshot")?;
            file.write_at(0, b"after!").map_err(|_| "after")?;
            s.fs.sync().map_err(|_| "sync after")?;
            let before = s.store.durable_snapshot();
            let layers = s.snap.list_layers();
            s.store.clear_logs();
            *s.fs.shared.undo_audit_fault.lock() = Some((point, s.store.clone()));
            kassert!(matches!(
                s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest),
                Err(LiveUndoError::Refused(RefuseReason::ReadOnly))
            ));
            kassert!(s.fs.shared.undo_audit_fault.lock().is_none());
            kassert_eq!(s.fs.trip_cause(), Some(TripCause::Device));
            kassert!(s.fs.read_only());
            kassert_eq!(s.snap.undo_pending(), None);
            kassert_eq!(s.snap.list_layers(), layers);
            kassert_eq!(s.store.durable_snapshot(), before);
            // MemBlockDevice logs failed attempts too: only the injected audit
            // sector was attempted, never an undo table or volume write.
            kassert_eq!(s.store.write_log(), [(s.snap.audit_region().0 * lumen_snap::SECTORS_PER_BLOCK, 512)]);
            kassert_eq!(s.store.flush_calls(), 0);
            let mut bytes = [0; 6];
            kassert_eq!(file.read_at(0, &mut bytes), Ok(6));
            kassert_eq!(&bytes, b"after!");
        }
        Ok(())
    }
);

crate::ktest!(
    fn ext4_audit_failure_after_undo_commit_reports_frozen() {
        use crate::{kassert, kassert_eq};
        for store_full in [false, true] {
            let s = audit_undo_fixture(241)?;
            let fixtures = ktest_util::prepare_store_full_fixtures(&s.fs, 12)?;
            s.snap.take_snapshot("audit-race", 0).map_err(|_| "snapshot")?;
            if store_full {
                ktest_util::trip_store_full(&s.fs, &s.snap, &fixtures, 12)?;
            }
            let before = s.store.durable_snapshot();
            s.store.clear_logs();
            *s.fs.shared.undo_audit_fault.lock() = Some((UndoAuditPoint::LatchReset, s.store.clone()));
            kassert!(matches!(
                s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest),
                Err(LiveUndoError::Frozen { step: UndoStep::Step8LatchReset, target: 1, cause: VfsError::Io })
            ));
            kassert!(s.fs.shared.undo_audit_fault.lock().is_none());
            kassert_eq!(s.fs.trip_cause(), Some(TripCause::Device));
            kassert!(s.fs.read_only());
            // Both commit/finalize tables were flushed before the injected failure.
            let writes = s.store.write_log();
            kassert_eq!(writes.len(), 3);
            kassert_eq!(writes[0].1, lumen_snap::format::TABLE_BYTES);
            kassert_eq!(writes[1].1, lumen_snap::format::TABLE_BYTES);
            kassert_eq!(writes[2], (s.snap.audit_region().0 * lumen_snap::SECTORS_PER_BLOCK, 512));
            kassert_eq!(s.store.flush_calls(), 2);
            kassert!(s.store.durable_snapshot() != before);
            let (reopened, _) = crate::blk::SnapDevice::open_and_recover(s.base.clone(), s.store.clone())
                .map_err(|_| "reopen committed undo")?;
            kassert_eq!(reopened.undo_pending(), None);
            kassert_eq!(reopened.list_layers().len(), 1);
            kassert_eq!(reopened.status().open_layer_blocks, 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn created_inodes_carry_their_final_owner_on_ext4_and_tmpfs() {
        use super::{KernelVfsTables, cred, tmpfs::Tmpfs};
        use crate::{kassert, kassert_eq, linux::process};
        use lumen_cred::Creds;
        use lumen_vfs::{OpenFlags, VfsCacheOps, ops};

        process::in_test_process(|_| {
            let ext = ktest_util::mount(super::build_minimal_ext4_image_blocks(256), 667)?;
            let tmp = Tmpfs::new(DevId::makedev(0, 668), 64 * 4096);
            let tables = KernelVfsTables::new(cred::permission, cred::new_inode);
            tables.mount_root(tmp.clone()).map_err(|_| "mount tmpfs")?;
            let parent_owner = NewInode { uid: 0, gid: 65578, mode: 0o2777 };
            ext.root.mkdir(b"parent", parent_owner).map_err(|_| "ext4 parent")?;
            tmp.root_inode().mkdir(b"parent", parent_owner).map_err(|_| "tmpfs parent")?;
            let p = process::current_process();
            p.update_creds(|_| Ok((Creds::sandbox(70000, 70000, 0).unwrap(), ()))).map_err(|_| "credentials")?;
            // One literal oracle for live metadata and a rebuilt inode (VFS cache dropped).
            let expected = [
                (b"file".as_slice(), InodeType::File, 0o755),
                (b"dir", InodeType::Dir, 0o2755),
                (b"fifo", InodeType::Fifo, 0o755),
                (b"socket", InodeType::Socket, 0o755),
                (b"link", InodeType::Symlink, 0o777),
                (b"slow-link", InodeType::Symlink, 0o777),
                (b"masked-file", InodeType::File, 0o765),
                (b"masked-node", InodeType::Fifo, 0o765),
                (b"masked-dir", InodeType::Dir, 0o2765),
                (b"mode-ignored", InodeType::Symlink, 0o777),
            ];
            *ext.cache.first_writes.lock() = Some(alloc::collections::BTreeMap::new());
            for (env, on_ext4) in [(&ext.tables, true), (&tables, false)] {
                let file = ops::open_inode(env, None, b"/parent/file", OpenFlags(OpenFlags::O_CREAT), 0o2755, 0)
                    .map_err(|_| "create file")?
                    .0;
                let dir = ops::mkdir_at(env, None, b"/parent/dir", 0o2755, 0).map_err(|_| "create dir")?;
                let fifo = ops::mknod_at(env, None, b"/parent/fifo", InodeType::Fifo, 0o2755, 0, DevId::default())
                    .map_err(|_| "create fifo")?;
                let socket =
                    ops::mknod_at(env, None, b"/parent/socket", InodeType::Socket, 0o2755, 0, DevId::default())
                        .map_err(|_| "create socket")?;
                let link = ops::symlink_at(env, b"file", None, b"/parent/link").map_err(|_| "create link")?;
                let slow =
                    ops::symlink_at(env, &[b'x'; 80], None, b"/parent/slow-link").map_err(|_| "create slow link")?;
                let masked_file =
                    ops::open_inode(env, None, b"/parent/masked-file", OpenFlags(OpenFlags::O_CREAT), 0o2775, 0o010)
                        .map_err(|_| "create masked file")?
                        .0;
                let masked_node =
                    ops::mknod_at(env, None, b"/parent/masked-node", InodeType::Fifo, 0o2775, 0o010, DevId::default())
                        .map_err(|_| "create masked node")?;
                let masked_dir =
                    ops::mkdir_at(env, None, b"/parent/masked-dir", 0o2775, 0o010).map_err(|_| "create masked dir")?;
                let parent = env.root_inode().map_err(|_| "root")?.lookup(b"parent").map_err(|_| "parent")?;
                let ignored = parent
                    .symlink(b"mode-ignored", b"file", NewInode { uid: 70000, gid: 65578, mode: 0o600 })
                    .map_err(|_| "direct symlink")?;
                for (inode, &(_, kind, mode)) in
                    [file, dir, fifo, socket, link, slow, masked_file, masked_node, masked_dir, ignored]
                        .into_iter()
                        .zip(&expected)
                {
                    let got = inode.stat().map_err(|_| "created stat")?;
                    kassert_eq!(got.inode_type, kind);
                    kassert_eq!((got.uid, got.gid, got.mode & 0o7777), (70000, 65578, mode));
                    if on_ext4 {
                        // FaultCache captures the actual create method's first
                        // inode write, before any subsequent write can fix it up.
                        let offset = ktest_util::inode_offset(&ext.fs, inode.ino() as u32)?;
                        let writes = ext.cache.first_writes.lock();
                        let bytes = writes.as_ref().and_then(|w| w.get(&offset)).ok_or("missing first write")?;
                        let word = |at| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
                        kassert!(bytes.len() >= 128);
                        let uid = u32::from(word(2)) | (u32::from(word(120)) << 16);
                        let gid = u32::from(word(24)) | (u32::from(word(122)) << 16);
                        kassert_eq!((uid, gid, word(0) & 0o7777), (70000, 65578, mode));
                    }
                }
            }
            // Drop the VFS cache: ext4's weak inode table must reload the stored
            // identity on lookup, without a metadata fixup.
            drop(ext.tables);
            let dir = ext.root.lookup(b"parent").map_err(|_| "fresh parent")?;
            for (name, kind, mode) in expected {
                let got = dir.lookup(name).map_err(|_| "fresh lookup")?.stat().map_err(|_| "fresh stat")?;
                kassert_eq!(got.inode_type, kind);
                kassert_eq!((got.uid, got.gid, got.mode & 0o7777), (70000, 65578, mode));
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_refuses_without_latch_and_undo_resets() {
        use crate::linux::process::{self, store_quota::StoreQuota};
        use crate::{kassert, kassert_eq};
        let s = ktest_util::snap_ext4(0x63, 32, 4, 663, true)?;
        let fixtures = ktest_util::prepare_store_full_fixtures(&s.fs, 4)?;
        s.snap.take_snapshot("quota", 0).map_err(|_| "snapshot")?;
        let fs = s.fs.clone();
        let snap = s.snap.clone();
        let file = fixtures.big.clone();
        process::in_test_process(move |_| {
            let quota = Arc::new(StoreQuota::new(69003, 2));
            process::current_process().install_store_quota(quota.clone());
            // The third page must remain untouched, even in this multi-page write.
            kassert_eq!(file.write_at(0, &[0x22; 3 * PAGE_SIZE]), Ok(2 * PAGE_SIZE));
            kassert_eq!(quota.charged(), 2);
            kassert_eq!(file.write_at(2 * PAGE_SIZE as u64, b"X"), Err(VfsError::NoSpc));
            let mut third = [0; PAGE_SIZE];
            kassert_eq!(file.read_at(2 * PAGE_SIZE as u64, &mut third), Ok(PAGE_SIZE));
            kassert_eq!(third, [0x11; PAGE_SIZE]);
            fs.sync().map_err(|_| "accepted writeback")?;
            for _ in 0..4 {
                kassert_eq!(file.write_at(0, &[0x33; 2 * PAGE_SIZE]), Ok(2 * PAGE_SIZE));
                file.sync(false).map_err(|_| "rewrite fsync")?;
                kassert_eq!(quota.charged(), 2);
            }
            kassert!(!snap.is_store_full());
            kassert_eq!(fs.trip_cause(), None);
            kassert!(!fs.read_only());
            let outside = file.clone();
            process::in_test_process(move |_| {
                kassert!(process::current_process().store_quota().is_none());
                kassert_eq!(outside.write_at(2 * PAGE_SIZE as u64, b"outside"), Ok(7));
                outside.sync(false).map_err(|_| "unquotaed sync")?;
                Ok(())
            })??;
            kassert_eq!(quota.charged(), 2);
            fs.live_undo(&snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo")?;
            kassert_eq!(file.write_at(2 * PAGE_SIZE as u64, b"X"), Ok(1));
            kassert_eq!(quota.charged(), 1);
            kassert_eq!(file.write_at(0, &[0x44; PAGE_SIZE]), Ok(PAGE_SIZE));
            kassert_eq!(quota.charged(), 2);
            fs.sync().map_err(|_| "post undo sync")?;
            // Sealing keeps the charge but makes even the same page a new request.
            crate::shell::snap::take_snapshot_on(&fs, &snap, "sealed").map_err(|_| "seal")?;
            kassert_eq!(file.write_at(0, b"X"), Err(VfsError::NoSpc));
            kassert_eq!(quota.charged(), 2);
            let warning_count = || -> Result<usize, &'static str> {
                let mut out = vec![0; crate::klog::RING_BYTES];
                let (n, _) = crate::klog::copy_recent(&mut out);
                let text = core::str::from_utf8(&out[..n]).map_err(|_| "log utf8")?;
                Ok(text.matches("WARN  snap: sandbox 69003: store quota of 2 blocks reached").count())
            };
            kassert_eq!(warning_count()?, 2);
            // Commit frees both layers and disables charging until the next snap.
            let closed = fs.close_gate_and_sync_writable().map_err(|_| "commit sync")?;
            snap.commit_layers().map_err(|_| "commit")?;
            fs.update_base_marker(None).map_err(|_| "clear marker")?;
            drop(closed);
            kassert_eq!(file.write_at(0, &[0x55; 3 * PAGE_SIZE]), Ok(3 * PAGE_SIZE));
            kassert_eq!(quota.charged(), 0);
            crate::shell::snap::take_snapshot_on(&fs, &snap, "after commit").map_err(|_| "snap after commit")?;
            kassert_eq!(file.write_at(0, &[0x77; 2 * PAGE_SIZE]), Ok(2 * PAGE_SIZE));
            kassert_eq!(file.write_at(2 * PAGE_SIZE as u64, b"X"), Err(VfsError::NoSpc));
            kassert_eq!(quota.charged(), 2);
            kassert_eq!(warning_count()?, 3);
            Ok(())
        })??;
        // A caller without the quota can continue writing and syncing.
        kassert_eq!(fixtures.big.write_at(3 * PAGE_SIZE as u64, &[0x66; PAGE_SIZE]), Ok(PAGE_SIZE));
        s.fs.sync().map_err(|_| "outside sync")?;
        kassert_eq!(s.fs.trip_cause(), None);
        kassert!(!s.snap.is_store_full());
        Ok(())
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_growth_append_and_reused_inode() {
        use crate::linux::process::{self, store_quota::StoreQuota};
        use crate::{kassert, kassert_eq};
        let s = ktest_util::snap_ext4(0x64, 64, 8, 664, true)?;
        let file = s.root.create(b"growth", NewInode::root(0o644)).map_err(|_| "create")?;
        s.fs.sync().map_err(|_| "sync")?;
        process::in_test_process(move |_| {
            let quota = Arc::new(StoreQuota::new(664, 2));
            process::current_process().install_store_quota(quota.clone());
            // No snapshot: even beyond the eventual quota, no refusal or charge.
            kassert_eq!(file.truncate(3 * PAGE_SIZE as u64), Ok(()));
            kassert_eq!(quota.charged(), 0);
            kassert_eq!(file.truncate(0), Ok(()));
            crate::shell::snap::take_snapshot_on(&s.fs, &s.snap, "growth").map_err(|_| "snap")?;
            kassert_eq!(file.truncate(3 * PAGE_SIZE as u64), Err(VfsError::NoSpc));
            kassert_eq!(file.stat().map_err(|_| "stat refused")?.size, 0);
            kassert_eq!(quota.charged(), 0);
            kassert_eq!(file.truncate(1), Ok(()));
            kassert_eq!(quota.charged(), 1);
            // Appending within a charged partial page is free.
            kassert_eq!(file.append(b"x"), Ok((1, 1)));
            kassert_eq!(quota.charged(), 1);
            let inode = file.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("ext4")?;
            // This is the same extension helper used by fallocate.
            kassert_eq!(inode.extend_zeroed_chunk(0, 2 * PAGE_SIZE as u64), Ok(PAGE_SIZE as u64 + 2));
            kassert_eq!(quota.charged(), 2);
            kassert_eq!(inode.extend_zeroed_chunk(0, 2 * PAGE_SIZE as u64), Ok(2 * PAGE_SIZE as u64));
            kassert_eq!(inode.extend_zeroed_chunk(0, 3 * PAGE_SIZE as u64), Err(VfsError::NoSpc));
            kassert_eq!(file.stat().map_err(|_| "stat")?.size, 2 * PAGE_SIZE as u64);
            s.fs.sync().map_err(|_| "growth sync")?;
            // A fresh incarnation must not get the old inode's free rewrites.
            let ino = file.ino();
            drop(file);
            s.root.unlink(b"growth").map_err(|_| "unlink")?;
            let fresh = s.root.create(b"reused", NewInode::root(0o644)).map_err(|_| "recreate")?;
            kassert_eq!(fresh.ino(), ino);
            kassert_eq!(fresh.write_at(0, b"x"), Err(VfsError::NoSpc));
            kassert_eq!(quota.charged(), 2);
            kassert!(!s.snap.is_store_full());
            kassert_eq!(s.fs.trip_cause(), None);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_shared_faults_are_transactional() {
        use crate::linux::process::{self, store_quota::StoreQuota};
        use crate::mm::user_vm::{
            FaultResult, MapLock, Sharing, file_vm_leaf, file_vm_open, inject_fault_failures, remaining_fault_failures,
        };
        use crate::{kassert, kassert_eq};
        use lumen_vm::{MapPlace, Prot};
        let s = ktest_util::snap_ext4(0x65, 32, 8, 665, true)?;
        let file = s.root.create(b"mapped", NewInode::root(0o644)).map_err(|_| "create")?;
        file.write_at(0, &vec![0x11; 3 * PAGE_SIZE]).map_err(|_| "seed")?;
        s.fs.sync().map_err(|_| "seed sync")?;
        s.snap.take_snapshot("mapped", 0).map_err(|_| "snap")?;
        process::in_test_process(move |_| {
            let p = process::current_process();
            let space = p.address_space().ok_or("mm")?;
            let quota = Arc::new(StoreQuota::new(665, 1));
            p.install_store_quota(quota.clone());
            let base = space
                .mmap_file(
                    MapPlace::Hint(None),
                    3 * PAGE_SIZE as u64,
                    Prot::READ | Prot::WRITE,
                    file_vm_open(&file)?,
                    0,
                    Sharing::Shared,
                    MapLock::UNLIMITED,
                )
                .map_err(|_| "mmap")?;
            let mapped = page_cache::mmap_page(&file, 0).map_err(|_| "pin page")?;
            // The fault handler reclaims and retries once on OOM. Fail both
            // installations; the spare injection proves there was no third attempt.
            let failure = inject_fault_failures(space.root().as_u64(), 3);
            kassert_eq!(space.handle_page_fault(base, 0x6), FaultResult::OutOfMemory);
            kassert_eq!(remaining_fault_failures(), 1);
            drop(failure);
            kassert_eq!(quota.charged(), 0);
            kassert!(!mapped.page().is_dirty());
            kassert_eq!(mapped.page().writable_maps(), 0);
            kassert!(file_vm_leaf(&space, base).is_none());
            drop(mapped);
            // A single failure is recovered by that retry, charging only the
            // successful installation, even with a one-block quota.
            let failure = inject_fault_failures(space.root().as_u64(), 1);
            kassert!(matches!(space.handle_page_fault(base, 0x6), FaultResult::Resolved(_)));
            kassert_eq!(remaining_fault_failures(), 0);
            drop(failure);
            kassert_eq!(quota.charged(), 1);
            crate::user::copy_to_user(base, b"X").map_err(|_| "mapped write")?;
            // A read remains free. Both present promotion and a missing write fault refuse.
            kassert!(matches!(space.handle_page_fault(base + PAGE_SIZE as u64, 0x4), FaultResult::Resolved(_)));
            kassert_eq!(space.handle_page_fault(base + PAGE_SIZE as u64, 0x7), FaultResult::BusError);
            kassert_eq!(space.handle_page_fault(base + 2 * PAGE_SIZE as u64, 0x6), FaultResult::BusError);
            kassert_eq!(quota.charged(), 1);
            s.fs.sync().map_err(|_| "mapped sync")?;
            crate::user::copy_to_user(base, b"Y").map_err(|_| "write after sync")?;
            crate::shell::snap::take_snapshot_on(&s.fs, &s.snap, "again").map_err(|_| "seal")?;
            kassert_eq!(space.handle_page_fault(base, 0x7), FaultResult::BusError);
            s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::First).map_err(|_| "undo")?;
            kassert!(matches!(space.handle_page_fault(base + PAGE_SIZE as u64, 0x6), FaultResult::Resolved(_)));
            kassert_eq!(quota.charged(), 1);
            kassert!(!s.snap.is_store_full());
            kassert_eq!(s.fs.trip_cause(), None);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_shrink_tail_is_admitted_before_changes() {
        use crate::linux::process::{self, store_quota::StoreQuota};
        use crate::{kassert, kassert_eq};
        for cached in [false, true] {
            let s = ktest_util::snap_ext4(0x66, 64, 8, 666, true)?;
            let file = s.root.create(b"shrink", NewInode::root(0o644)).map_err(|_| "create")?;
            file.write_at(0, &vec![if cached { 0 } else { 0x44 }; 3 * PAGE_SIZE]).map_err(|_| "seed")?;
            s.fs.sync().map_err(|_| "seed sync")?;
            let inode = file.as_any().and_then(|a| a.downcast_ref::<Ext4Inode>()).ok_or("ext4")?;
            inode.pages.lock().remove_from(0);
            if cached {
                // A cached zero tail is still dirtied by resize; the uncached
                // case instead exercises nonzero disk-tail zeroing.
                for index in [1, 2] {
                    page_cache::mmap_page(&file, index).map_err(|_| "cache tail")?;
                }
            }
            s.snap.take_snapshot("shrink", 0).map_err(|_| "snap")?;
            process::in_test_process(move |_| {
                let q = Arc::new(StoreQuota::new(666, 1));
                process::current_process().install_store_quota(q.clone());
                kassert_eq!(file.truncate(2 * PAGE_SIZE as u64 + 1), Ok(()));
                kassert_eq!(q.charged(), 1);
                kassert_eq!(file.truncate(PAGE_SIZE as u64 + 1), Err(VfsError::NoSpc));
                kassert_eq!(file.stat().map_err(|_| "stat")?.size, 2 * PAGE_SIZE as u64 + 1);
                if !cached {
                    let mut tail = [0; PAGE_SIZE - 1];
                    kassert_eq!(file.read_at(PAGE_SIZE as u64 + 1, &mut tail), Ok(tail.len()));
                    kassert_eq!(tail, [0x44; PAGE_SIZE - 1]);
                }
                kassert!(!s.snap.is_store_full());
                kassert_eq!(s.fs.trip_cause(), None);
                kassert_eq!(file.truncate(PAGE_SIZE as u64), Ok(()));
                kassert_eq!(file.truncate(0), Ok(()));
                kassert_eq!(q.charged(), 1);
                kassert_eq!(s.root.unlink(b"shrink"), Ok(()));
                Ok(())
            })??;
        }
        // An uncached, already-zero sparse tail requires no data write.
        let s = ktest_util::snap_ext4(0x67, 64, 8, 667, true)?;
        let file = s.root.create(b"hole", NewInode::root(0o644)).map_err(|_| "hole")?;
        file.truncate(3 * PAGE_SIZE as u64).map_err(|_| "sparse seed")?;
        s.fs.sync().map_err(|_| "sync")?;
        s.snap.take_snapshot("hole", 0).map_err(|_| "snap")?;
        process::in_test_process(move |_| {
            let q = Arc::new(StoreQuota::new(667, 0));
            process::current_process().install_store_quota(q.clone());
            kassert_eq!(file.truncate(PAGE_SIZE as u64 + 1), Ok(()));
            kassert_eq!(q.charged(), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_partial_eof_and_detached_writes() {
        use crate::linux::process::{self, store_quota::StoreQuota};
        use crate::{kassert, kassert_eq};
        let s = ktest_util::snap_ext4(0x68, 64, 8, 668, true)?;
        let write = s.root.create(b"write", NewInode::root(0o644)).map_err(|_| "create")?;
        let grow = s.root.create(b"grow", NewInode::root(0o644)).map_err(|_| "create")?;
        let detached = s.root.create(b"detach", NewInode::root(0o644)).map_err(|_| "create")?;
        for file in [&write, &grow, &detached] {
            file.write_at(0, b"x").map_err(|_| "seed")?;
        }
        s.fs.sync().map_err(|_| "sync")?;
        s.snap.take_snapshot("tails", 0).map_err(|_| "snap")?;
        let pin = page_cache::mmap_page(&write, 0).map_err(|_| "pin tail")?;
        process::in_test_process(move |_| {
            let q = Arc::new(StoreQuota::new(668, 2));
            process::current_process().install_store_quota(q.clone());
            kassert_eq!(write.write_at(PAGE_SIZE as u64, b"x"), Ok(1));
            kassert_eq!(q.charged(), 2);
            kassert!(pin.page().is_dirty());
            kassert_eq!(write.write_at(2 * PAGE_SIZE as u64, b"x"), Err(VfsError::NoSpc));
            let open = lumen_vfs::OpenGuard::try_new(detached.clone()).map_err(|_| "open")?;
            s.root.unlink(b"detach").map_err(|_| "unlink")?;
            kassert!(detached.is_detached());
            kassert_eq!(detached.write_at(0, b"detached"), Ok(8));
            kassert_eq!(q.charged(), 2);
            drop(open);
            Ok(())
        })??;
        process::in_test_process(move |_| {
            let q = Arc::new(StoreQuota::new(669, 1));
            process::current_process().install_store_quota(q.clone());
            kassert_eq!(grow.truncate(2 * PAGE_SIZE as u64), Err(VfsError::NoSpc));
            kassert_eq!(grow.stat().map_err(|_| "stat")?.size, 1);
            kassert_eq!(q.charged(), 0);
            kassert_eq!(grow.truncate(PAGE_SIZE as u64), Ok(()));
            kassert_eq!(q.charged(), 1);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_reopened_layers_are_active() {
        use crate::linux::process::{self, store_quota::StoreQuota};
        use crate::{kassert, kassert_eq};
        let s = ktest_util::snap_ext4(0x69, 64, 8, 670, true)?;
        let file = s.root.create(b"reopen", NewInode::root(0o644)).map_err(|_| "create")?;
        file.write_at(0, &[0x22; 2 * PAGE_SIZE]).map_err(|_| "seed")?;
        s.fs.sync().map_err(|_| "sync")?;
        s.snap.take_snapshot("reopen", 0).map_err(|_| "snap")?;
        s.snap.mark_clean().map_err(|_| "clean")?;
        drop(file);
        drop(s.root);
        drop(s.fs);
        drop(s.snap);
        let (snap, fs, root) =
            ktest_util::snap_ext4_on(s.base, s.store, 8, |cache| Arc::new(SleepMutex::new(cache)), 671, false)?;
        let file = root.lookup(b"reopen").map_err(|_| "lookup")?;
        process::in_test_process(move |_| {
            let q = Arc::new(StoreQuota::new(670, 1));
            process::current_process().install_store_quota(q.clone());
            kassert_eq!(file.write_at(0, b"x"), Ok(1));
            kassert_eq!(q.charged(), 1);
            kassert_eq!(file.write_at(PAGE_SIZE as u64, b"x"), Err(VfsError::NoSpc));
            kassert!(!snap.is_store_full());
            kassert_eq!(fs.trip_cause(), None);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn ext4_sandbox_store_quota_partial_undo_retains_older_charges() {
        use crate::kassert_eq;
        use crate::linux::process::{self, store_quota::StoreQuota};
        let s = ktest_util::snap_ext4(0x6a, 64, 8, 672, true)?;
        let file = s.root.create(b"layers", NewInode::root(0o644)).map_err(|_| "create")?;
        file.write_at(0, &[0x11; 3 * PAGE_SIZE]).map_err(|_| "seed")?;
        s.fs.sync().map_err(|_| "sync")?;
        s.snap.take_snapshot("first", 0).map_err(|_| "snap")?;
        process::in_test_process(move |_| {
            let q = Arc::new(StoreQuota::new(672, 3));
            process::current_process().install_store_quota(q.clone());
            for count in 1..=3 {
                kassert_eq!(file.write_at(0, b"x"), Ok(1));
                kassert_eq!(q.charged(), count);
                if count < 3 {
                    crate::shell::snap::take_snapshot_on(&s.fs, &s.snap, "next").map_err(|_| "seal")?;
                }
            }
            kassert_eq!(file.write_at(PAGE_SIZE as u64, b"x"), Err(VfsError::NoSpc));
            s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::Latest).map_err(|_| "undo latest")?;
            kassert_eq!(file.write_at(PAGE_SIZE as u64, b"x"), Ok(1));
            kassert_eq!(q.charged(), 3); // Two sealed layers plus the new Open write.
            kassert_eq!(file.write_at(2 * PAGE_SIZE as u64, b"x"), Err(VfsError::NoSpc));
            s.fs.live_undo(&s.snap, lumen_snap::UndoTarget::First).map_err(|_| "undo first")?;
            kassert_eq!(file.write_at(2 * PAGE_SIZE as u64, b"x"), Ok(1));
            kassert_eq!(q.charged(), 1);
            crate::shell::snap::take_snapshot_on(&s.fs, &s.snap, "after first undo").map_err(|_| "seal after undo")?;
            kassert_eq!(file.write_at(0, b"x"), Ok(1));
            kassert_eq!(q.charged(), 2);
            Ok(())
        })?
    }
);
