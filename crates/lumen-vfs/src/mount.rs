//! Mount table, short-held Lock 9 cache probe trait, and the Lock-9 tables
//! (`VfsTables`) behind it.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::cache::{DentryCache, DentryTarget, InodeCache, Released};
use crate::error::VfsError;
use crate::fd::{LockFamily, VfsLock};
use crate::fs::{FileSystem, VfsInode};
use crate::fsnotify::{FsEvent, FsNotifyHooks};
use crate::types::{DevId, Ino, InodeType};

/// Restrictions and writable descriptions on one mount. Linux v6.12
/// `fs/namespace.c:mnt_make_readonly` excludes new writers atomically.
#[derive(Default)]
pub struct MountPolicy(core::sync::atomic::AtomicU64);
impl MountPolicy {
    pub const NOATIME: u64 = 1 << 59;
    pub const RDONLY: u64 = 1 << 60;
    pub const NOSUID: u64 = 1 << 61;
    pub const NODEV: u64 = 1 << 62;
    pub const NOEXEC: u64 = 1 << 63;
    const FLAGS: u64 = Self::NOATIME | Self::RDONLY | Self::NOSUID | Self::NODEV | Self::NOEXEC;
    pub fn flags(&self) -> u64 {
        self.0.load(core::sync::atomic::Ordering::Acquire) & Self::FLAGS
    }
    pub fn set_flags(&self, flags: u64) -> Result<(), VfsError> {
        if flags & !Self::FLAGS != 0 {
            return Err(VfsError::Inval);
        }
        self.0
            .try_update(core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire, |old| {
                let writers = old & !Self::FLAGS;
                if flags & Self::RDONLY != 0 && writers != 0 { None } else { Some(writers | flags) }
            })
            .map(|_| ())
            .map_err(|_| VfsError::Busy)
    }
    pub fn writer(self: &Arc<Self>) -> Result<MountWriter, VfsError> {
        self.0
            .try_update(core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Acquire, |old| {
                if old & Self::RDONLY != 0 || old & !Self::FLAGS == !Self::FLAGS { None } else { Some(old + 1) }
            })
            .map_err(|_| VfsError::RoFs)?;
        Ok(MountWriter(self.clone()))
    }
}
pub struct MountWriter(Arc<MountPolicy>);
impl Clone for MountWriter {
    fn clone(&self) -> Self {
        self.0.writer().expect("existing writer excludes readonly remount")
    }
}
impl Drop for MountWriter {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, core::sync::atomic::Ordering::Release);
    }
}
/// Filesystem policy for inode-only kernel clients and legacy host fixtures.
/// Bind-aware callers must use [`crate::Path`] to preserve mount identity.
pub struct Path<'a> {
    pub inode: &'a dyn VfsInode,
    pub mounts: &'a dyn VfsCacheOps,
}
impl Path<'_> {
    fn flag(&self, flag: u64) -> bool {
        self.mounts.mount_policy(self.inode.dev_id()).is_some_and(|p| p.flags() & flag != 0)
    }
    pub fn readonly(&self) -> bool {
        self.flag(MountPolicy::RDONLY) || self.mounts.fs_read_only(self.inode.dev_id())
    }
    pub fn nosuid(&self) -> bool {
        self.flag(MountPolicy::NOSUID)
    }
    pub fn nodev(&self) -> bool {
        self.flag(MountPolicy::NODEV)
    }
    pub fn noexec(&self) -> bool {
        self.flag(MountPolicy::NOEXEC)
    }
}

/// Filesystem references and mount paths copied under Lock 9.
pub type MountSnapshot = Vec<(Arc<dyn FileSystem>, String)>;

/// Summary of an active mount for `/proc/mounts` and the `mount` command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfo {
    pub dev_id: DevId,
    pub fs_name: &'static str,
    pub mount_path: String,
    pub read_only: bool,
    /// Read-only because of an error ([`FileSystem::errored`]).
    pub errored: bool,
}

impl MountInfo {
    /// `fs` mounted at `mount_path`, asking `fs` for its device, name,
    /// error state and read-only flag: call it only with Lock 9 released.
    /// The error state first: it only ever goes from `false` to `true`, so
    /// an errored row is read-only too even when it errors between the two.
    pub(crate) fn of(fs: &dyn FileSystem, mount_path: String) -> Self {
        let errored = fs.errored();
        let read_only = errored || fs.read_only();
        Self { dev_id: fs.dev_id(), fs_name: fs.name(), mount_path, read_only, errored }
    }
}

struct MountRecord {
    policy: Arc<MountPolicy>,
    mount_id: u64,
    fs: Arc<dyn FileSystem>,
    fs_root_ino: Ino,
    parent_mountpoint: Option<Arc<dyn VfsInode>>,
    mount_path: String,
}

/// Mount summaries paired with retained filesystem references.
pub type MountRows = Vec<(MountInfo, Arc<dyn FileSystem>)>;

/// Kernel namespace adapter for the compatibility inode-only entry points.
/// New mount-aware callers carry Path explicitly; these probes are for boot
/// setup and clients which only ever address the initial namespace.
/// Every returned reference outlives all topology locks.
pub trait MountBackend: Send + Sync {
    fn root(&self) -> Result<crate::Path, VfsError>;
    fn snapshot(&self) -> Vec<(crate::Path, Option<crate::Path>)>;
    fn mount_root(&self, fs: Arc<dyn FileSystem>) -> Result<(), VfsError>;
    fn mount(&self, target: Arc<dyn VfsInode>, name: &str, fs: Arc<dyn FileSystem>) -> Result<(), VfsError>;
    fn umount(&self, dev: DevId, ino: Ino) -> Result<Arc<dyn FileSystem>, VfsError>;
    fn list_mounts(&self) -> Result<MountRows, VfsError>;

    fn by_dev(&self, dev: DevId) -> Option<crate::Path> {
        self.snapshot().into_iter().find(|(path, _)| path.inode().dev_id() == dev).map(|(path, _)| path)
    }
    fn at(&self, dev: DevId, ino: Ino) -> Option<crate::Path> {
        self.snapshot()
            .into_iter()
            .find(|(_, parent)| parent.as_ref().is_some_and(|p| p.inode().dev_id() == dev && p.inode().ino() == ino))
            .map(|(path, _)| path)
    }
}

/// Global mount table tracking root and submounts, parent-mountpoint `..`
/// crossing, and device IDs.
pub struct MountTable {
    next_mount_id: u64,
    root: Option<MountRecord>,
    /// Keyed by `(mountpoint_dev, mountpoint_ino)`.
    mounts: BTreeMap<(DevId, Ino), MountRecord>,
    /// Index from mounted `fs.dev_id()` to `(mountpoint_dev, mountpoint_ino)`.
    dev_to_mp: BTreeMap<DevId, (DevId, Ino)>,
}

impl Default for MountTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MountTable {
    /// Create an empty mount table.
    pub const fn new() -> Self {
        Self { next_mount_id: 1, root: None, mounts: BTreeMap::new(), dev_to_mp: BTreeMap::new() }
    }

    fn alloc_mount_id(&mut self) -> u64 {
        let id = self.next_mount_id;
        self.next_mount_id = self.next_mount_id.wrapping_add(1);
        id
    }

    /// Mount the global root filesystem `/` using a pre-fetched `fs_root_ino`
    /// so callers holding Lock 9 never invoke `FileSystem::root_inode()`.
    /// Takes `fs` by reference, cloned only into the mount, so a refused
    /// one's last reference is never dropped here, under Lock 9 (#320).
    fn mount_root_with_ino(&mut self, fs: &Arc<dyn FileSystem>, fs_root_ino: Ino) -> Result<(), VfsError> {
        if self.root.is_some() {
            return Err(VfsError::Busy);
        }
        let dev = fs.dev_id();
        if self.dev_to_mp.contains_key(&dev) {
            return Err(VfsError::Busy);
        }
        let mount_id = self.alloc_mount_id();
        self.root = Some(MountRecord {
            policy: Arc::new(MountPolicy::default()),
            mount_id,
            fs: Arc::clone(fs),
            fs_root_ino,
            parent_mountpoint: None,
            mount_path: String::from("/"),
        });
        Ok(())
    }

    /// Mount `fs` on directory `mountpoint` at `path` using a pre-fetched
    /// `fs_root_ino` and `mountpoint_type` (the mountpoint's `inode_type()`)
    /// so callers holding Lock 9 never call into either (#320). Takes the
    /// `Arc`s by reference, cloned only into the mount, so a refused one's
    /// last references are never dropped here, under Lock 9 (#320).
    fn mount_with_ino(
        &mut self,
        mountpoint: &Arc<dyn VfsInode>,
        mountpoint_type: InodeType,
        path: &str,
        fs: &Arc<dyn FileSystem>,
        fs_root_ino: Ino,
    ) -> Result<(), VfsError> {
        if self.root.is_none() {
            return Err(VfsError::NoEnt);
        }
        if mountpoint_type != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        let fs_dev = fs.dev_id();
        if self.root.as_ref().is_some_and(|r| r.fs.dev_id() == fs_dev) || self.dev_to_mp.contains_key(&fs_dev) {
            return Err(VfsError::Busy);
        }
        let mp_key = (mountpoint.dev_id(), mountpoint.ino());
        if self.mounts.contains_key(&mp_key) {
            return Err(VfsError::Busy);
        }
        let mount_id = self.alloc_mount_id();
        self.dev_to_mp.insert(fs_dev, mp_key);
        self.mounts.insert(
            mp_key,
            MountRecord {
                policy: Arc::new(MountPolicy::default()),
                mount_id,
                fs: Arc::clone(fs),
                fs_root_ino,
                parent_mountpoint: Some(Arc::clone(mountpoint)),
                mount_path: String::from(path),
            },
        );
        Ok(())
    }

    /// Unmount the filesystem mounted on `(mountpoint_dev, mountpoint_ino)`,
    /// returning its record for the caller to drop after releasing Lock 9
    /// (#320: the mount's may be the last reference to its mountpoint).
    /// Returns `Err(Inval)` if nothing is mounted there, and `Err(Busy)` if
    /// any child filesystem is mounted beneath it.
    fn umount(&mut self, mountpoint_dev: DevId, mountpoint_ino: Ino) -> Result<MountRecord, VfsError> {
        let mp_key = (mountpoint_dev, mountpoint_ino);
        let Some(rec) = self.mounts.get(&mp_key) else {
            return Err(VfsError::Inval);
        };
        let mounted_dev = rec.fs.dev_id();
        let has_child_mount = self.mounts.iter().any(|(&(parent_dev, _), _)| parent_dev == mounted_dev);
        if has_child_mount {
            return Err(VfsError::Busy);
        }
        let rec = self.mounts.remove(&mp_key).ok_or(VfsError::Inval)?;
        self.dev_to_mp.remove(&mounted_dev);
        Ok(rec)
    }

    /// Return the global root filesystem, if mounted.
    pub fn root_fs(&self) -> Option<Arc<dyn FileSystem>> {
        self.root.as_ref().map(|r| Arc::clone(&r.fs))
    }

    pub fn policy(&self, dev: DevId) -> Option<Arc<MountPolicy>> {
        if let Some(root) = &self.root
            && root.fs.dev_id() == dev
        {
            return Some(root.policy.clone());
        }
        self.mounts.get(self.dev_to_mp.get(&dev)?).map(|r| r.policy.clone())
    }

    /// Look up a mounted filesystem by its `DevId`.
    pub fn fs_by_dev(&self, dev: DevId) -> Option<Arc<dyn FileSystem>> {
        if let Some(root) = &self.root
            && root.fs.dev_id() == dev
        {
            return Some(Arc::clone(&root.fs));
        }
        let mp_key = self.dev_to_mp.get(&dev)?;
        self.mounts.get(mp_key).map(|r| Arc::clone(&r.fs))
    }

    /// If `(dev, ino)` is a mountpoint, return the mounted filesystem.
    pub fn mount_at(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn FileSystem>> {
        self.mounts.get(&(dev, ino)).map(|r| Arc::clone(&r.fs))
    }

    /// If `(dev, ino)` is a mountpoint, return the mounted filesystem and its unique `mount_id`.
    pub fn mount_at_with_id(&self, dev: DevId, ino: Ino) -> Option<(Arc<dyn FileSystem>, u64)> {
        self.mounts.get(&(dev, ino)).map(|r| (Arc::clone(&r.fs), r.mount_id))
    }

    /// True if `(mp_dev, mp_ino)` currently hosts the exact mount instance `mount_id`.
    pub fn has_mount_id(&self, mp_dev: DevId, mp_ino: Ino, mount_id: u64) -> bool {
        self.mounts.get(&(mp_dev, mp_ino)).is_some_and(|r| r.mount_id == mount_id)
    }

    /// True if `dev` is currently mounted (either as global `/` or a submount).
    pub fn is_dev_mounted(&self, dev: DevId) -> bool {
        self.root.as_ref().is_some_and(|r| r.fs.dev_id() == dev) || self.dev_to_mp.contains_key(&dev)
    }

    /// Return the underlying parent mountpoint directory for `mounted_dev`.
    pub fn parent_mount(&self, mounted_dev: DevId) -> Option<Arc<dyn VfsInode>> {
        let mp_key = self.dev_to_mp.get(&mounted_dev)?;
        self.mounts.get(mp_key).and_then(|r| r.parent_mountpoint.as_ref().map(Arc::clone))
    }

    /// If `(dev, ino)` is the root inode of a non-root mount, return its parent
    /// mountpoint directory for `..` crossing.
    pub fn parent_mount_if_root(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        let mp_key = self.dev_to_mp.get(&dev)?;
        let rec = self.mounts.get(mp_key)?;
        if rec.fs_root_ino == ino { rec.parent_mountpoint.as_ref().map(Arc::clone) } else { None }
    }

    /// True if `(dev, ino)` is a mountpoint for a mounted child filesystem.
    pub fn is_mountpoint(&self, dev: DevId, ino: Ino) -> bool {
        self.mounts.contains_key(&(dev, ino))
    }

    /// True if `(dev, ino)` is the global root `/` inode.
    pub fn is_global_root(&self, dev: DevId, ino: Ino) -> bool {
        self.root.as_ref().is_some_and(|r| r.fs.dev_id() == dev && r.fs_root_ino == ino)
    }

    /// Snapshot all mounted filesystems so `sync()` can release Lock 9 before I/O.
    pub fn snapshot_filesystems(&self) -> Vec<Arc<dyn FileSystem>> {
        let mut out = Vec::with_capacity(self.mounts.len() + usize::from(self.root.is_some()));
        if let Some(root) = &self.root {
            out.push(Arc::clone(&root.fs));
        }
        for rec in self.mounts.values() {
            out.push(Arc::clone(&rec.fs));
        }
        out
    }

    /// Every mount's filesystem and path, `/` first, for `/proc/mounts` and
    /// `mount`: the caller asks the filesystems for the rest after releasing
    /// Lock 9. As with [`snapshot_filesystems`](Self::snapshot_filesystems),
    /// if `umount` runs meanwhile, the caller may drop a filesystem's last
    /// reference.
    pub fn snapshot_mounts(&self) -> MountSnapshot {
        self.try_snapshot_mounts().expect("mount snapshot allocation")
    }

    /// Snapshot mount references and paths; NoMem means allocation failure.
    pub fn try_snapshot_mounts(&self) -> Result<MountSnapshot, VfsError> {
        let mut out = Vec::new();
        out.try_reserve_exact(self.mounts.len() + usize::from(self.root.is_some())).map_err(|_| VfsError::NoMem)?;
        for rec in self.root.iter().chain(self.mounts.values()) {
            let mut path = String::new();
            path.try_reserve_exact(rec.mount_path.len()).map_err(|_| VfsError::NoMem)?;
            path.push_str(&rec.mount_path);
            out.push((Arc::clone(&rec.fs), path));
        }
        Ok(out)
    }
}

/// Short-held Lock 9 probe interface used by `resolve` and `ops`.
///
/// Every method acquires only Lock 9 (`MountTable`, `DentryCache`, and/or
/// `InodeCache` in strict `MountTable -> DentryCache -> InodeCache` sub-order),
/// returns an owned `Arc` or `Copy` value, and releases the Lock 9 guard(s)
/// before returning so Locks 4–8 are never acquired while holding Lock 9.
///
/// No method taking an inode inserts one whose [`VfsInode::cacheable`] is
/// false into either cache: each one that would hands it back as its
/// success value (`Ok(inode)`, `Some(inode)` or `inode`), unified with
/// nothing. (`dentry_insert` and `dentry_insert_if_gen` take a bare
/// [`DentryTarget`] and can't check. `ops`'s re-publish of a created inode
/// calls them only when the inode was unified with an already cached one,
/// which a non-cacheable inode never is; `link_at` is safe only because no
/// writable filesystem has non-cacheable inodes.)
/// Credential checks run without cache-table locks. The paired init_owner hook
/// runs under the rename lock before dentry publication.
#[derive(Clone, Copy)]
pub enum Permission<'a> {
    Access(u8),
    AccessReal(u8),
    Delete(&'a dyn VfsInode),
}
type InitOwnerHook = fn(&dyn VfsInode, &dyn VfsInode) -> Result<(), VfsError>;
type PermissionHook = for<'a> fn(&dyn VfsInode, Permission<'a>) -> Result<(), VfsError>;

pub trait VfsCacheOps {
    /// Mount identity for inode-only boot opens. Namespace-aware opens already
    /// carry a Path; anonymous descriptions have no mounted filesystem.
    fn inode_path(&self, _inode: &Arc<dyn VfsInode>) -> Result<Option<crate::Path>, VfsError> {
        Ok(None)
    }

    fn init_owner(&self, _inode: &dyn VfsInode, _parent: &dyn VfsInode) -> Result<(), VfsError> {
        Ok(())
    }

    fn mount_policy(&self, _dev: DevId) -> Option<Arc<MountPolicy>> {
        None
    }
    fn permission(&self, _inode: &dyn VfsInode, _operation: Permission<'_>) -> Result<(), VfsError> {
        Ok(())
    }
    fn root_inode(&self) -> Result<Arc<dyn VfsInode>, VfsError>;
    fn is_global_root(&self, dev: DevId, ino: Ino) -> bool;
    fn mount_at(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn FileSystem>>;
    fn mount_at_with_id(&self, dev: DevId, ino: Ino) -> Option<(Arc<dyn FileSystem>, u64)>;
    fn parent_mount(&self, mounted_dev: DevId) -> Option<Arc<dyn VfsInode>>;
    fn parent_mount_if_root(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>>;
    fn is_mountpoint(&self, dev: DevId, ino: Ino) -> bool;
    fn fs_read_only(&self, dev: DevId) -> bool;
    fn fs_by_dev(&self, dev: DevId) -> Option<Arc<dyn FileSystem>>;

    fn cache_gens(&self) -> (u64, u64);
    fn dentry_lookup_inode(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
    ) -> (Option<Arc<dyn VfsInode>>, u64, u64);
    /// Unify a looked-up inode in `InodeCache` and publish its dentry under Lock 9.
    /// Implementations must insert into `DentryCache` only when
    /// `!mounts.is_mountpoint(parent_dev, parent_ino)` (so an active mountpoint's
    /// shadowed children never pollute `DentryCache`), and must return a
    /// mounted inode whose [`VfsInode::cacheable`] is false as `Ok(inode)`,
    /// inserting it into neither cache (`Err` would make callers retry).
    fn publish_lookup_inode(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        inode: Arc<dyn VfsInode>,
        expected_dentry_gen: u64,
        expected_inode_gen: u64,
    ) -> Result<Arc<dyn VfsInode>, Arc<dyn VfsInode>>;
    /// Unify a newly created inode in `InodeCache` and publish its dentry
    /// under Lock 9. Implementations must insert into `DentryCache` only when
    /// `!mounts.is_mountpoint(parent_dev, parent_ino)` and
    /// `(inode.dev_id(), inode.ino())` was not already cached in `InodeCache`
    /// prior to `get_or_insert_created_if_fresh`, so callers outside Lock 9
    /// can verify a pre-existing cached `Arc` is alive before caching its dentry.
    fn publish_created_inode(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        inode: Arc<dyn VfsInode>,
        expected_dentry_gen: u64,
        expected_inode_gen: u64,
    ) -> Result<Arc<dyn VfsInode>, Arc<dyn VfsInode>>;

    fn dentry_gen(&self) -> u64;
    fn dentry_get(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8]) -> Option<DentryTarget>;
    fn dentry_get_with_gen(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8]) -> (Option<DentryTarget>, u64);
    fn dentry_insert(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8], target: DentryTarget);
    /// Insert into `DentryCache` if `invalidation_gen == expected_gen` and
    /// `!mounts.is_mountpoint(parent_dev, parent_ino)` (acquiring `MountTable`
    /// before `DentryCache` per Lock-9 sub-order).
    fn dentry_insert_if_gen(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        target: DentryTarget,
        expected_gen: u64,
    ) -> bool;
    fn dentry_invalidate(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8]);
    fn dentry_invalidate_dir(&self, parent_dev: DevId, parent_ino: Ino);

    fn inode_get(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>>;
    fn inode_get_if_fresh(&self, dev: DevId, ino: Ino, since_gen: u64) -> Option<Arc<dyn VfsInode>>;
    fn inode_get_or_insert(&self, inode: Arc<dyn VfsInode>) -> Arc<dyn VfsInode>;
    fn inode_get_or_insert_if_mounted(
        &self,
        mp_dev: DevId,
        mp_ino: Ino,
        mount_id: u64,
        inode: Arc<dyn VfsInode>,
    ) -> Option<Arc<dyn VfsInode>>;
    /// Unify `inode` in `InodeCache` if fresh (`InodeCache::get_or_insert_if_fresh`).
    /// Like [`Self::publish_lookup_inode`], a mounted inode whose
    /// [`VfsInode::cacheable`] is false comes back as `Ok(inode)`, uncached.
    fn inode_get_or_insert_if_fresh(
        &self,
        inode: Arc<dyn VfsInode>,
        since_gen: u64,
    ) -> Result<Arc<dyn VfsInode>, Arc<dyn VfsInode>>;
    fn inode_remove(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>>;
    fn inode_begin_removal(&self, dev: DevId, ino: Ino, since_gen: u64) -> (Option<Arc<dyn VfsInode>>, u64);
    fn inode_end_removal(&self, dev: DevId, ino: Ino) -> u64;
    fn inode_evict_detached(&self, dev: DevId, ino: Ino) -> bool;
    fn inode_remove_if_same(&self, dev: DevId, ino: Ino, expected: &Arc<dyn VfsInode>) -> Option<Arc<dyn VfsInode>>;
    fn inode_record_removal(&self, dev: DevId, ino: Ino) -> u64;
    fn inode_record_removal_if_absent(&self, dev: DevId, ino: Ino) -> Result<u64, Arc<dyn VfsInode>>;
    /// Remember `parent` as the directory `dir` is removed from, for `..`
    /// from `dir` once its filesystem no longer has its `..` (#318,
    /// `InodeCache::record_removed_dir`), and prune `dir`'s filesystem's
    /// dead records.
    /// `rmdir` and a `rename` over a directory call it before the
    /// filesystem removes `dir`, under its rename lock (ext4's and
    /// tmpfs's), and [`Self::inode_forget_removed_dir`] if that fails with
    /// `dir` still linked (one removed all the same keeps its record).
    fn inode_record_removed_dir(&self, dir: &Arc<dyn VfsInode>, parent: &Arc<dyn VfsInode>);
    /// Drop the record [`Self::inode_record_removed_dir`] made of `dir`.
    fn inode_forget_removed_dir(&self, dir: &Arc<dyn VfsInode>);
    /// The directory `dir` (this very `Arc`) was removed from, if recorded,
    /// pruning the dead records. The parent may have been freed since (`nlink
    /// == 0`, not detached; its number possibly another inode's): the
    /// caller refuses such a one, as `resolve::removed_dir_parent` does.
    fn inode_removed_dir_parent(&self, dir: &Arc<dyn VfsInode>) -> Option<Arc<dyn VfsInode>>;

    /// Allocate a nonzero rename cookie shared across inotify instances.
    fn next_notify_cookie(&self) -> u32 {
        0
    }

    /// Deliver one post-lock filesystem notification (`ops.rs`, `umount`).
    /// Must only be called with no Lock 1–9b held.
    fn emit_fsnotify(&self, _event: FsEvent<'_>) {}
}

/// The Lock-9 VFS lookup tables (#264): the kernel's (`vfs::KernelVfsTables`,
/// over `SleepMutex`) and the host tests' alike, generic over the
/// [`LockFamily`] that guards each table.
///
/// Strict sub-order `MountTable -> DentryCache -> InodeCache`. Never holds
/// any of the three across `FileSystem::root_inode()`, `read_only()` and
/// `name()` (`fs_read_only`, `list_mounts`, `try_list_mounts`, `mounts_with_fs`),
/// `VfsInode::inode_type()` (`mount` asks its mountpoint's first), Locks
/// 1–8, or the drop of an inode or filesystem `Arc` it lets go of (#320):
/// the inodes `umount` evicts and the mountpoint it unmounts, a refused
/// `mount`'s mountpoint, filesystem and filesystem root (`mount_root`'s
/// filesystem and root), and what `InodeCache` lets go of (a stale entry it
/// evicts, an inode a `get_or_insert*` unifies with the cached one), which
/// it hands back in its return value or in a
/// [`Released`](crate::cache::Released) declared before the guards (see
/// [`with_inodes`](Self::with_inodes)), so it drops after them. The calls
/// into the filesystems still made under them are `VfsInode::dev_id`,
/// `ino`, `cacheable` and `is_detached`, and `FileSystem::dev_id`: probing
/// a cached entry or a mount takes them under the lock, so their docs
/// require each to answer without locking or blocking (from an atomic or
/// fixed state in every kernel filesystem).
pub struct VfsTables<F: LockFamily> {
    mounts: Option<F::Lock<MountTable>>,
    backend: Option<&'static dyn MountBackend>,
    dentries: F::Lock<DentryCache>,
    inodes: F::Lock<InodeCache>,
    hooks: Option<FsNotifyHooks>,
    permission: PermissionHook,
    init_owner: InitOwnerHook,
}

impl<F: LockFamily> VfsTables<F> {
    /// Namespace-backed caches. No legacy mount table is allocated: the
    /// backend's namespace is the sole authority for topology and policy.
    pub const fn from_namespace_backend(
        backend: &'static dyn MountBackend,
        dentries: F::Lock<DentryCache>,
        inodes: F::Lock<InodeCache>,
        hooks: FsNotifyHooks,
        permission: PermissionHook,
        init_owner: InitOwnerHook,
    ) -> Self {
        Self { mounts: None, backend: Some(backend), dentries, inodes, hooks: Some(hooks), permission, init_owner }
    }

    fn legacy_mounts(&self) -> &F::Lock<MountTable> {
        self.mounts.as_ref().expect("legacy-only table operation")
    }

    /// Replace both credential hooks together; constructors require both too.
    pub const fn with_credentials(mut self, permission: PermissionHook, init_owner: InitOwnerHook) -> Self {
        self.permission = permission;
        self.init_owner = init_owner;
        self
    }

    /// Tables over the given locks, which must hold empty tables (seeded
    /// ones would bypass the invariants `mount_root`, `mount` and `umount`
    /// keep across the three, such as the root inode being cached): the way
    /// to a `static`, since [`VfsLock::new`] isn't `const` (the kernel
    /// passes locks built by `SleepMutex::new`, a `const fn`, around
    /// [`MountTable::new`], [`DentryCache::with_default_capacity`] and
    /// [`InodeCache::new`], the constructors [`new`](Self::new) uses).
    pub const fn from_locks(
        mounts: F::Lock<MountTable>,
        dentries: F::Lock<DentryCache>,
        inodes: F::Lock<InodeCache>,
        permission: PermissionHook,
        init_owner: InitOwnerHook,
    ) -> Self {
        Self { mounts: Some(mounts), backend: None, dentries, inodes, hooks: None, permission, init_owner }
    }

    /// Like [`from_locks`](Self::from_locks), installing post-lock filesystem
    /// notification hooks (inotify) invoked by `ops.rs` and `umount`.
    pub const fn from_locks_with_hooks(
        mounts: F::Lock<MountTable>,
        dentries: F::Lock<DentryCache>,
        inodes: F::Lock<InodeCache>,
        hooks: FsNotifyHooks,
        permission: PermissionHook,
        init_owner: InitOwnerHook,
    ) -> Self {
        Self { mounts: Some(mounts), backend: None, dentries, inodes, hooks: Some(hooks), permission, init_owner }
    }

    /// Empty tables: [`DentryCache::DEFAULT_CAPACITY`] names and
    /// [`InodeCache::DEFAULT_REMOVAL_HISTORY`] removals remembered, from the
    /// same argument-free constructors the kernel's `static` hands
    /// [`from_locks`](Self::from_locks), so neither names a capacity.
    pub fn new(permission: PermissionHook, init_owner: InitOwnerHook) -> Self {
        Self::from_locks(
            F::Lock::new(MountTable::new()),
            F::Lock::new(DentryCache::with_default_capacity()),
            F::Lock::new(InodeCache::new()),
            permission,
            init_owner,
        )
    }

    /// Empty tables with post-lock filesystem notification hooks installed.
    pub fn with_hooks(hooks: FsNotifyHooks, permission: PermissionHook, init_owner: InitOwnerHook) -> Self {
        Self::from_locks_with_hooks(
            F::Lock::new(MountTable::new()),
            F::Lock::new(DentryCache::with_default_capacity()),
            F::Lock::new(InodeCache::new()),
            hooks,
            permission,
            init_owner,
        )
    }

    /// Mount `fs` at `/` and seed its root inode into `InodeCache`. A
    /// refused `fs`, like every `Arc` here, drops after the locks are
    /// released (#320).
    pub fn mount_root(&self, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
        if let Some(backend) = self.backend {
            backend.mount_root(fs)?;
            return Ok(());
        }
        let root = fs.root_inode();
        let root_ino = root.ino();
        self.legacy_mounts().lock().mount_root_with_ino(&fs, root_ino)?;
        let _seeded = self.with_inodes(|inodes, released| inodes.get_or_insert(root, released));
        Ok(())
    }

    /// Mount `fs` at `mountpoint` (`path`), invalidating stale dentries at
    /// `mountpoint`. Asks `mountpoint` its type before taking the locks, and
    /// a refused mount's `Arc`s, like every one here, drop after they are
    /// released (#320).
    pub fn mount(&self, mountpoint: Arc<dyn VfsInode>, path: &str, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
        if let Some(backend) = self.backend {
            return backend.mount(mountpoint, path, fs);
        }
        let mp_dev = mountpoint.dev_id();
        let mp_ino = mountpoint.ino();
        let mp_type = mountpoint.inode_type();
        let root = fs.root_inode();
        let root_ino = root.ino();
        let mut released = Released::new();
        let _seeded = {
            let mut mounts = self.legacy_mounts().lock();
            let mut dentries = self.dentries.lock();
            let mut inodes = self.inodes.lock();
            mounts.mount_with_ino(&mountpoint, mp_type, path, &fs, root_ino)?;
            dentries.invalidate_dir(mp_dev, mp_ino);
            inodes.get_or_insert(root, &mut released)
        };
        Ok(())
    }

    /// Unmount the filesystem mounted on `(mountpoint_dev, mountpoint_ino)`
    /// and purge its entries from `DentryCache` and `InodeCache`, dropping
    /// the evicted inodes and the rest of the mount (its mountpoint and
    /// path) after the locks are released (#320: the mount's reference to
    /// its mountpoint may be the last).
    pub fn umount(&self, mountpoint_dev: DevId, mountpoint_ino: Ino) -> Result<Arc<dyn FileSystem>, VfsError> {
        if let Some(backend) = self.backend {
            let fs = backend.umount(mountpoint_dev, mountpoint_ino)?;
            let dev = fs.dev_id();
            let evicted = {
                let mut dentries = self.dentries.lock();
                let mut inodes = self.inodes.lock();
                dentries.invalidate_fs(dev);
                dentries.invalidate_dir(mountpoint_dev, mountpoint_ino);
                inodes.evict_fs(dev)
            };
            drop(evicted);
            self.emit_fsnotify(FsEvent::Unmount { dev });
            return Ok(fs);
        }
        let (record, evicted) = {
            let mut mounts = self.legacy_mounts().lock();
            let mut dentries = self.dentries.lock();
            let mut inodes = self.inodes.lock();
            let record = mounts.umount(mountpoint_dev, mountpoint_ino)?;
            let dev = record.fs.dev_id();
            dentries.invalidate_fs(dev);
            dentries.invalidate_dir(mountpoint_dev, mountpoint_ino);
            let evicted = inodes.evict_fs(dev);
            (record, evicted)
        };
        drop(evicted);
        let MountRecord { fs, parent_mountpoint, mount_path, .. } = record;
        let dev = fs.dev_id();
        drop((parent_mountpoint, mount_path));
        self.emit_fsnotify(FsEvent::Unmount { dev });
        Ok(fs)
    }

    /// Every mounted filesystem, the lock released before the caller uses them.
    pub fn snapshot_filesystems(&self) -> Vec<Arc<dyn FileSystem>> {
        if let Some(backend) = self.backend {
            return backend.snapshot().into_iter().map(|(path, _)| path.mount().filesystem().clone()).collect();
        }
        self.legacy_mounts().lock().snapshot_filesystems()
    }

    /// Every cached inode, the lock released before the caller uses them.
    pub fn snapshot_inodes(&self) -> Vec<Arc<dyn VfsInode>> {
        self.inodes.lock().snapshot_all()
    }

    /// How many names `DentryCache` holds.
    pub fn dentry_count(&self) -> usize {
        self.dentries.lock().len()
    }

    /// Every active mount, `/` first; the filesystems are asked for their
    /// device, name and read-only flag after the lock is released.
    pub fn list_mounts(&self) -> Vec<MountInfo> {
        self.mounts_with_fs().into_iter().map(|(info, _)| info).collect()
    }

    /// Fallible snapshot for procfs generation; filesystem queries happen outside Lock 9.
    pub fn try_list_mounts(&self) -> Result<Vec<MountInfo>, VfsError> {
        if let Some(backend) = self.backend {
            return backend.list_mounts().map(|rows| rows.into_iter().map(|(info, _)| info).collect());
        }
        let mounts = self.legacy_mounts().lock().try_snapshot_mounts()?;
        let mut out = Vec::new();
        out.try_reserve_exact(mounts.len()).map_err(|_| VfsError::NoMem)?;
        for (fs, path) in mounts {
            out.push(MountInfo::of(fs.as_ref(), path));
        }
        Ok(out)
    }

    /// [`list_mounts`](Self::list_mounts)' rows, each with its mount's
    /// filesystem, from one snapshot: for a caller that asks a filesystem
    /// for more than [`MountInfo`] holds (the kernel's `mount`, which asks
    /// a tmpfs mount for its quota). The lock is released before the
    /// filesystems are asked, and before the caller uses them.
    pub fn mounts_with_fs(&self) -> Vec<(MountInfo, Arc<dyn FileSystem>)> {
        if let Some(backend) = self.backend {
            return backend.list_mounts().unwrap_or_default();
        }
        let mounts = self.legacy_mounts().lock().snapshot_mounts();
        mounts.into_iter().map(|(fs, path)| (MountInfo::of(fs.as_ref(), path), fs)).collect()
    }

    /// Every cached name.
    #[cfg(test)]
    pub(crate) fn snapshot_dentries(&self) -> Vec<(DevId, Ino, Vec<u8>, DentryTarget)> {
        self.dentries.lock().snapshot_all()
    }

    /// Run `f` on `InodeCache` under its lock, handing it the [`Released`]
    /// for what it lets go of: declared before the guard, so it drops after
    /// it (#320). The single-lock methods go through this; the multi-lock
    /// ones declare their own `Released` before their guards, for the same
    /// reason (locals drop in reverse order, on every path out). Only what
    /// `f` hands the cache is covered: an `Arc` `f` captures and drops
    /// itself drops under the guard.
    fn with_inodes<R>(&self, f: impl FnOnce(&mut InodeCache, &mut Released) -> R) -> R {
        let mut released = Released::new();
        let mut inodes = self.inodes.lock();
        f(&mut inodes, &mut released)
    }

    /// Drop the parents of removed directories' records `InodeCache` let go
    /// (#318), with Lock 9 released: a parent dropping can leave its own
    /// record dead, so prune again until nothing is dropped.
    fn drop_pruned(&self, mut dropped: Vec<Arc<dyn VfsInode>>, only: Option<DevId>) {
        while !dropped.is_empty() {
            drop(dropped);
            dropped = self.inodes.lock().prune_removed_dirs(only);
        }
    }

    /// How many removed directories' parents `InodeCache` keeps (#318).
    #[cfg(test)]
    pub(crate) fn removed_dirs_len(&self) -> usize {
        self.inodes.lock().removed_dirs_len()
    }

    /// Whether a filesystem with `dev` is mounted.
    #[cfg(test)]
    pub(crate) fn is_dev_mounted(&self, dev: DevId) -> bool {
        self.legacy_mounts().lock().is_dev_mounted(dev)
    }
}

/// The `Released` rule (#320): [`VfsTables::with_inodes`].
impl<F: LockFamily> VfsCacheOps for VfsTables<F> {
    fn inode_path(&self, inode: &Arc<dyn VfsInode>) -> Result<Option<crate::Path>, VfsError> {
        let Some(backend) = self.backend else { return Ok(None) };
        let mounts = backend.snapshot();
        let mut matches = mounts.iter().filter(|(path, _)| path.inode().dev_id() == inode.dev_id());
        let Some((path, _)) = matches.next() else { return Ok(None) };
        if matches.next().is_some() {
            return Err(VfsError::Inval);
        }
        path.mount().filesystem_path(inode.clone()).map(Some)
    }

    fn init_owner(&self, inode: &dyn VfsInode, parent: &dyn VfsInode) -> Result<(), VfsError> {
        (self.init_owner)(inode, parent)
    }

    fn mount_policy(&self, dev: DevId) -> Option<Arc<MountPolicy>> {
        if let Some(backend) = self.backend {
            return backend.by_dev(dev).map(|path| path.mount().policy().clone());
        }
        self.legacy_mounts().lock().policy(dev)
    }
    fn permission(&self, inode: &dyn VfsInode, operation: Permission<'_>) -> Result<(), VfsError> {
        (self.permission)(inode, operation)
    }

    fn root_inode(&self) -> Result<Arc<dyn VfsInode>, VfsError> {
        if let Some(backend) = self.backend {
            return backend.root().map(|path| path.inode().clone());
        }
        let root_fs = self.legacy_mounts().lock().root_fs().ok_or(VfsError::NoEnt)?;
        Ok(root_fs.root_inode())
    }

    fn is_global_root(&self, dev: DevId, ino: Ino) -> bool {
        if let Some(backend) = self.backend {
            return backend.root().is_ok_and(|p| p.inode().dev_id() == dev && p.inode().ino() == ino);
        }
        self.legacy_mounts().lock().is_global_root(dev, ino)
    }

    fn mount_at(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn FileSystem>> {
        if let Some(backend) = self.backend {
            return backend.at(dev, ino).map(|path| path.mount().filesystem().clone());
        }
        self.legacy_mounts().lock().mount_at(dev, ino)
    }

    fn mount_at_with_id(&self, dev: DevId, ino: Ino) -> Option<(Arc<dyn FileSystem>, u64)> {
        if let Some(backend) = self.backend {
            return backend.at(dev, ino).map(|path| (path.mount().filesystem().clone(), path.mount().id().get()));
        }
        self.legacy_mounts().lock().mount_at_with_id(dev, ino)
    }

    fn parent_mount(&self, mounted_dev: DevId) -> Option<Arc<dyn VfsInode>> {
        if let Some(backend) = self.backend {
            return backend
                .snapshot()
                .into_iter()
                .find(|(p, _)| p.inode().dev_id() == mounted_dev)
                .and_then(|(_, parent)| parent)
                .map(|p| p.inode().clone());
        }
        self.legacy_mounts().lock().parent_mount(mounted_dev)
    }

    fn parent_mount_if_root(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        if let Some(backend) = self.backend {
            return backend
                .snapshot()
                .into_iter()
                .find(|(p, _)| p.inode().dev_id() == dev && p.inode().ino() == ino)
                .and_then(|(_, parent)| parent)
                .map(|p| p.inode().clone());
        }
        self.legacy_mounts().lock().parent_mount_if_root(dev, ino)
    }

    fn is_mountpoint(&self, dev: DevId, ino: Ino) -> bool {
        if let Some(backend) = self.backend {
            return backend.at(dev, ino).is_some();
        }
        self.legacy_mounts().lock().is_mountpoint(dev, ino)
    }

    fn fs_read_only(&self, dev: DevId) -> bool {
        if let Some(backend) = self.backend {
            return backend.by_dev(dev).is_some_and(|p| p.mount().readonly());
        }
        // The guard is released before `read_only` runs, as `root_inode`
        // does before `root_inode()` (`fs_by_dev` still asks the root
        // filesystem's `dev_id()` under it; the struct doc lists what runs
        // under the guards).
        let (fs, policy) = {
            let mounts = self.legacy_mounts().lock();
            (mounts.fs_by_dev(dev), mounts.policy(dev))
        };
        policy.is_some_and(|p| p.flags() & MountPolicy::RDONLY != 0) || fs.is_some_and(|fs| fs.read_only())
    }

    fn fs_by_dev(&self, dev: DevId) -> Option<Arc<dyn FileSystem>> {
        if let Some(backend) = self.backend {
            return backend.by_dev(dev).map(|path| path.mount().filesystem().clone());
        }
        self.legacy_mounts().lock().fs_by_dev(dev)
    }

    fn cache_gens(&self) -> (u64, u64) {
        let dentries = self.dentries.lock();
        let inodes = self.inodes.lock();
        (dentries.invalidation_gen(), inodes.removal_gen())
    }

    fn dentry_lookup_inode(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
    ) -> (Option<Arc<dyn VfsInode>>, u64, u64) {
        let dentries = self.dentries.lock();
        let inodes = self.inodes.lock();
        let (target_opt, dentry_gen) = dentries.get_with_gen(parent_dev, parent_ino, name);
        let inode_gen = inodes.removal_gen();
        let inode = target_opt.and_then(|t| inodes.get(t.dev, t.ino));
        (inode, dentry_gen, inode_gen)
    }

    fn publish_lookup_inode(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        inode: Arc<dyn VfsInode>,
        expected_dentry_gen: u64,
        expected_inode_gen: u64,
    ) -> Result<Arc<dyn VfsInode>, Arc<dyn VfsInode>> {
        let mut released = Released::new();
        let mounts = self.mounts.as_ref().map(|mounts| mounts.lock());
        let mut dentries = self.dentries.lock();
        let mut inodes = self.inodes.lock();
        if mounts.as_ref().is_some_and(|mounts| !mounts.is_dev_mounted(inode.dev_id())) {
            return Err(inode);
        }
        if !inode.cacheable() {
            return Ok(inode);
        }
        let unified = inodes.get_or_insert_if_fresh(inode, expected_inode_gen, &mut released)?;
        if !mounts.as_ref().is_some_and(|mounts| mounts.is_mountpoint(parent_dev, parent_ino)) {
            let _ = dentries.insert_if_gen(
                parent_dev,
                parent_ino,
                name,
                DentryTarget { dev: unified.dev_id(), ino: unified.ino() },
                expected_dentry_gen,
            );
        }
        Ok(unified)
    }

    fn publish_created_inode(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        inode: Arc<dyn VfsInode>,
        expected_dentry_gen: u64,
        expected_inode_gen: u64,
    ) -> Result<Arc<dyn VfsInode>, Arc<dyn VfsInode>> {
        let mut released = Released::new();
        let mounts = self.mounts.as_ref().map(|mounts| mounts.lock());
        let mut dentries = self.dentries.lock();
        let mut inodes = self.inodes.lock();
        if mounts.as_ref().is_some_and(|mounts| !mounts.is_dev_mounted(inode.dev_id())) {
            return Err(inode);
        }
        if !inode.cacheable() {
            return Ok(inode);
        }
        // A live entry's clone, never the last reference.
        let was_cached = inodes.get(inode.dev_id(), inode.ino()).is_some();
        let unified = inodes.get_or_insert_created_if_fresh(inode, expected_inode_gen, &mut released)?;
        if !was_cached && !mounts.as_ref().is_some_and(|mounts| mounts.is_mountpoint(parent_dev, parent_ino)) {
            let _ = dentries.insert_if_gen(
                parent_dev,
                parent_ino,
                name,
                DentryTarget { dev: unified.dev_id(), ino: unified.ino() },
                expected_dentry_gen,
            );
        }
        Ok(unified)
    }

    fn dentry_gen(&self) -> u64 {
        self.dentries.lock().invalidation_gen()
    }

    fn dentry_get(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8]) -> Option<DentryTarget> {
        self.dentries.lock().get(parent_dev, parent_ino, name)
    }

    fn dentry_get_with_gen(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8]) -> (Option<DentryTarget>, u64) {
        self.dentries.lock().get_with_gen(parent_dev, parent_ino, name)
    }

    fn dentry_insert(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8], target: DentryTarget) {
        self.dentries.lock().insert(parent_dev, parent_ino, name, target);
    }

    fn dentry_insert_if_gen(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        target: DentryTarget,
        expected_gen: u64,
    ) -> bool {
        let mounts = self.mounts.as_ref().map(|mounts| mounts.lock());
        let mut dentries = self.dentries.lock();
        if mounts.as_ref().is_some_and(|mounts| mounts.is_mountpoint(parent_dev, parent_ino)) {
            return false;
        }
        dentries.insert_if_gen(parent_dev, parent_ino, name, target, expected_gen)
    }

    fn dentry_invalidate(&self, parent_dev: DevId, parent_ino: Ino, name: &[u8]) {
        self.dentries.lock().invalidate(parent_dev, parent_ino, name);
    }

    fn dentry_invalidate_dir(&self, parent_dev: DevId, parent_ino: Ino) {
        self.dentries.lock().invalidate_dir(parent_dev, parent_ino);
    }

    fn inode_get(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        self.inodes.lock().get(dev, ino)
    }

    fn inode_get_if_fresh(&self, dev: DevId, ino: Ino, since_gen: u64) -> Option<Arc<dyn VfsInode>> {
        self.with_inodes(|inodes, released| inodes.get_if_fresh(dev, ino, since_gen, released))
    }

    fn inode_get_or_insert(&self, inode: Arc<dyn VfsInode>) -> Arc<dyn VfsInode> {
        if !inode.cacheable() {
            return inode;
        }
        self.with_inodes(|inodes, released| inodes.get_or_insert(inode, released))
    }

    fn inode_get_or_insert_if_mounted(
        &self,
        mp_dev: DevId,
        mp_ino: Ino,
        mount_id: u64,
        inode: Arc<dyn VfsInode>,
    ) -> Option<Arc<dyn VfsInode>> {
        if let Some(backend) = self.backend
            && !backend.at(mp_dev, mp_ino).is_some_and(|path| path.mount().id().get() == mount_id)
        {
            return None;
        }
        let mut released = Released::new();
        let mounts = self.mounts.as_ref().map(|mounts| mounts.lock());
        let mut inodes = self.inodes.lock();
        if mounts.as_ref().is_some_and(|mounts| !mounts.has_mount_id(mp_dev, mp_ino, mount_id)) {
            // `inode` drops after the guards, a parameter.
            return None;
        }
        if !inode.cacheable() {
            return Some(inode);
        }
        Some(inodes.get_or_insert(inode, &mut released))
    }

    fn inode_get_or_insert_if_fresh(
        &self,
        inode: Arc<dyn VfsInode>,
        since_gen: u64,
    ) -> Result<Arc<dyn VfsInode>, Arc<dyn VfsInode>> {
        let mut released = Released::new();
        let mounts = self.mounts.as_ref().map(|mounts| mounts.lock());
        let mut inodes = self.inodes.lock();
        if mounts.as_ref().is_some_and(|mounts| !mounts.is_dev_mounted(inode.dev_id())) {
            return Err(inode);
        }
        if !inode.cacheable() {
            return Ok(inode);
        }
        inodes.get_or_insert_if_fresh(inode, since_gen, &mut released)
    }

    fn inode_remove(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        self.inodes.lock().remove(dev, ino)
    }

    fn inode_begin_removal(&self, dev: DevId, ino: Ino, since_gen: u64) -> (Option<Arc<dyn VfsInode>>, u64) {
        self.inodes.lock().begin_removal_if_fresh(dev, ino, since_gen)
    }

    fn inode_end_removal(&self, dev: DevId, ino: Ino) -> u64 {
        self.with_inodes(|inodes, released| inodes.end_removal(dev, ino, released))
    }

    fn inode_evict_detached(&self, dev: DevId, ino: Ino) -> bool {
        self.with_inodes(|inodes, released| inodes.evict_detached(dev, ino, released))
    }

    fn inode_remove_if_same(&self, dev: DevId, ino: Ino, expected: &Arc<dyn VfsInode>) -> Option<Arc<dyn VfsInode>> {
        self.inodes.lock().remove_if_same(dev, ino, expected)
    }

    fn inode_record_removal(&self, dev: DevId, ino: Ino) -> u64 {
        self.inodes.lock().record_removal(dev, ino)
    }

    fn inode_record_removal_if_absent(&self, dev: DevId, ino: Ino) -> Result<u64, Arc<dyn VfsInode>> {
        self.with_inodes(|inodes, released| inodes.record_removal_if_absent(dev, ino, released))
    }

    fn inode_record_removed_dir(&self, dir: &Arc<dyn VfsInode>, parent: &Arc<dyn VfsInode>) {
        let dropped = self.inodes.lock().record_removed_dir(dir, Arc::clone(parent));
        self.drop_pruned(dropped, Some(dir.dev_id()));
    }

    fn inode_forget_removed_dir(&self, dir: &Arc<dyn VfsInode>) {
        // Dropped after the lock is released, at the end of the statement.
        let parent = self.inodes.lock().forget_removed_dir(dir);
        drop(parent);
    }

    fn inode_removed_dir_parent(&self, dir: &Arc<dyn VfsInode>) -> Option<Arc<dyn VfsInode>> {
        let (parent, dropped) = {
            let mut inodes = self.inodes.lock();
            (inodes.removed_dir_parent(dir), inodes.prune_removed_dirs(None))
        };
        self.drop_pruned(dropped, None);
        parent
    }

    fn next_notify_cookie(&self) -> u32 {
        self.hooks.map_or(0, |h| (h.next_cookie)())
    }

    fn emit_fsnotify(&self, event: FsEvent<'_>) {
        if let Some(h) = self.hooks {
            (h.emit)(event);
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    #[test]
    fn mount_readonly_excludes_writers_and_preserves_restrictions() {
        let policy = Arc::new(MountPolicy::default());
        let restrictions = MountPolicy::NOSUID | MountPolicy::NODEV | MountPolicy::NOEXEC;
        policy.set_flags(restrictions).unwrap();
        let writer = policy.writer().unwrap();
        let mapping = writer.clone();
        assert_eq!(policy.set_flags(restrictions | MountPolicy::RDONLY), Err(VfsError::Busy));
        drop(writer);
        assert_eq!(policy.set_flags(MountPolicy::RDONLY), Err(VfsError::Busy));
        assert_eq!(policy.flags(), restrictions);
        drop(mapping);
        policy.set_flags(restrictions | MountPolicy::RDONLY).unwrap();
        assert!(matches!(policy.writer(), Err(VfsError::RoFs)));
        assert_eq!(policy.set_flags(1), Err(VfsError::Inval));
        policy.set_flags(restrictions).unwrap();
        assert!(policy.writer().is_ok());
    }
}

#[cfg(test)]
#[test]
fn mount_writer_count_cannot_carry_into_flags() {
    let policy = Arc::new(MountPolicy(core::sync::atomic::AtomicU64::new(!MountPolicy::FLAGS)));
    assert!(matches!(policy.writer(), Err(VfsError::RoFs)));
    assert_eq!(policy.flags(), 0);
}
