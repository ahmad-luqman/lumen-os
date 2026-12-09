//! Common mount backend and short-held VFS cache probes. The kernel uses
//! mount namespaces; the legacy inode-only MountTable adapts test fixtures.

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

// Linux v6.12 include/uapi/linux/mount.h.
pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_SYNCHRONOUS: u64 = 16;
pub const MS_REMOUNT: u64 = 32;
pub const MS_MANDLOCK: u64 = 64;
pub const MS_DIRSYNC: u64 = 128;
pub const MS_NOSYMFOLLOW: u64 = 256;
pub const MS_NOATIME: u64 = 1024;
pub const MS_NODIRATIME: u64 = 2048;
pub const MS_BIND: u64 = 4096;
pub const MS_MOVE: u64 = 8192;
pub const MS_REC: u64 = 16384;
pub const MS_SILENT: u64 = 32768;
pub const MS_POSIXACL: u64 = 1 << 16;
pub const MS_KERNMOUNT: u64 = 1 << 22;
pub const MS_INTERNAL: u64 = 0x7c00_0000;
pub const MS_UNBINDABLE: u64 = 1 << 17;
pub const MS_PRIVATE: u64 = 1 << 18;
pub const MS_SLAVE: u64 = 1 << 19;
pub const MS_SHARED: u64 = 1 << 20;
pub const MS_RELATIME: u64 = 1 << 21;
pub const MS_I_VERSION: u64 = 1 << 23;
pub const MS_STRICTATIME: u64 = 1 << 24;
pub const MS_LAZYTIME: u64 = 1 << 25;
pub const MS_PROPAGATION: u64 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;
pub const MNT_FORCE: u32 = 1;
pub const MNT_DETACH: u32 = 2;
pub const MNT_EXPIRE: u32 = 4;
pub const UMOUNT_NOFOLLOW: u32 = 8;

/// One translation table for policy, mount(2), statfs and procfs options.
pub const MOUNT_FLAGS: [(u64, u64, &str); 5] = [
    (MountPolicy::RDONLY, MS_RDONLY, "ro"),
    (MountPolicy::NOSUID, MS_NOSUID, "nosuid"),
    (MountPolicy::NODEV, MS_NODEV, "nodev"),
    (MountPolicy::NOEXEC, MS_NOEXEC, "noexec"),
    (MountPolicy::NOATIME, MS_NOATIME, "noatime"),
];

pub fn policy_flags(flags: u64) -> u64 {
    MOUNT_FLAGS.iter().fold(0, |value, &(policy, ms, _)| value | if flags & ms != 0 { policy } else { 0 })
}

/// Ignore Linux's compatibility flags before dispatching propagation/remount.
/// Lumen deliberately refuses NOSYMFOLLOW and unsupported bits with EINVAL.
pub fn normalize_mount_flags(mut flags: u64) -> Result<u64, VfsError> {
    if flags & 0xffff_0000 == 0xc0ed_0000 {
        flags &= !0xffff_0000;
    }
    flags &= !(MS_SILENT | MS_I_VERSION | MS_LAZYTIME | MS_POSIXACL | MS_KERNMOUNT | MS_INTERNAL);
    let supported = MS_RDONLY
        | MS_NOSUID
        | MS_NODEV
        | MS_NOEXEC
        | MS_SYNCHRONOUS
        | MS_REMOUNT
        | MS_MANDLOCK
        | MS_DIRSYNC
        | MS_NOATIME
        | MS_NODIRATIME
        | MS_BIND
        | MS_MOVE
        | MS_REC
        | MS_PROPAGATION
        | MS_RELATIME
        | MS_STRICTATIME;
    if flags & !supported != 0 { Err(VfsError::Inval) } else { Ok(flags) }
}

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
pub struct InodeMountView<'a> {
    pub inode: &'a dyn VfsInode,
    pub mounts: &'a dyn VfsCacheOps,
}
impl InodeMountView<'_> {
    fn flag(&self, flag: u64) -> bool {
        self.mounts.mount_policy(self.inode.dev_id()).is_some_and(|p| p.flags() & flag != 0)
    }
    pub fn readonly(&self) -> bool {
        self.flag(MountPolicy::RDONLY) || self.mounts.fs_read_only(self.inode.dev_id())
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
    /// A mount's effective flags and its filesystem's error state, outside locks.
    pub fn for_path(path: &crate::Path, mount_path: String) -> Self {
        let mut info = Self::of(path.mount().filesystem().as_ref(), mount_path);
        info.read_only |= path.mount().readonly();
        info
    }

    /// `fs` mounted at `mount_path`, asking `fs` for its device, name,
    /// error state and read-only flag: call it only with Lock 9 released.
    /// The error state first: it only ever goes from `false` to `true`, so
    /// an errored row is read-only too even when it errors between the two.
    pub fn of(fs: &dyn FileSystem, mount_path: String) -> Self {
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
pub trait MountBackend {
    fn namespace_root(&self) -> Result<Option<crate::Path>, VfsError> {
        self.root().map(Some)
    }
    fn inode_path(&self, inode: &Arc<dyn VfsInode>) -> Result<Option<crate::Path>, VfsError> {
        let mounts = self.snapshot();
        let mut matches = mounts.iter().filter(|(path, _)| path.inode().dev_id() == inode.dev_id());
        let Some((path, _)) = matches.next() else { return Ok(None) };
        if matches.next().is_some() {
            return Err(VfsError::Inval);
        }
        path.mount().filesystem_path(inode.clone()).map(Some)
    }
    fn root_inode(&self) -> Result<Arc<dyn VfsInode>, VfsError> {
        self.root().map(|p| p.inode().clone())
    }
    fn mount_policy(&self, dev: DevId) -> Option<Arc<MountPolicy>> {
        self.by_dev(dev).map(|p| p.mount().policy().clone())
    }
    fn is_global_root(&self, dev: DevId, ino: Ino) -> bool {
        self.root().is_ok_and(|p| p.inode().dev_id() == dev && p.inode().ino() == ino)
    }
    fn mount_at(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn FileSystem>> {
        self.at(dev, ino).map(|p| p.mount().filesystem().clone())
    }
    fn mount_at_with_id(&self, dev: DevId, ino: Ino) -> Option<(Arc<dyn FileSystem>, u64)> {
        self.at(dev, ino).map(|p| (p.mount().filesystem().clone(), p.mount().id().get()))
    }
    fn parent_mount(&self, dev: DevId) -> Option<Arc<dyn VfsInode>> {
        self.snapshot()
            .into_iter()
            .find(|(p, _)| p.inode().dev_id() == dev)
            .and_then(|(_, p)| p)
            .map(|p| p.inode().clone())
    }
    fn parent_mount_if_root(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        self.snapshot()
            .into_iter()
            .find(|(p, _)| p.inode().dev_id() == dev && p.inode().ino() == ino)
            .and_then(|(_, p)| p)
            .map(|p| p.inode().clone())
    }
    fn is_mountpoint(&self, dev: DevId, ino: Ino) -> bool {
        self.at(dev, ino).is_some()
    }
    fn fs_read_only(&self, dev: DevId) -> bool {
        self.by_dev(dev).is_some_and(|p| p.mount().readonly())
    }
    fn fs_by_dev(&self, dev: DevId) -> Option<Arc<dyn FileSystem>> {
        self.by_dev(dev).map(|p| p.mount().filesystem().clone())
    }
    fn snapshot_filesystems(&self) -> Vec<Arc<dyn FileSystem>> {
        self.snapshot().into_iter().map(|(p, _)| p.mount().filesystem().clone()).collect()
    }

    fn root(&self) -> Result<crate::Path, VfsError>;
    fn snapshot(&self) -> Vec<(crate::Path, Option<crate::Path>)>;
    fn mount_root(&self, fs: Arc<dyn FileSystem>, caches: &dyn MountCaches) -> Result<(), VfsError>;
    fn mount(
        &self,
        target: Arc<dyn VfsInode>,
        name: &str,
        fs: Arc<dyn FileSystem>,
        caches: &dyn MountCaches,
    ) -> Result<(), VfsError>;
    fn umount(&self, dev: DevId, ino: Ino, caches: &dyn MountCaches) -> Result<Arc<dyn FileSystem>, VfsError>;
    fn list_mounts(&self) -> Result<MountRows, VfsError>;

    fn by_dev(&self, dev: DevId) -> Option<crate::Path> {
        let mut matches = self.snapshot().into_iter().filter(|(path, _)| path.inode().dev_id() == dev);
        let (path, _) = matches.next()?;
        if matches.next().is_some() { None } else { Some(path) }
    }
    fn at(&self, dev: DevId, ino: Ino) -> Option<crate::Path> {
        self.snapshot()
            .into_iter()
            .find(|(_, parent)| parent.as_ref().is_some_and(|p| p.inode().dev_id() == dev && p.inode().ino() == ino))
            .map(|(path, _)| path)
    }
}

/// Resolve policy only from the supplied mount. Namespace-backed mounted
/// inodes without their location are invalid; legacy fixtures may use device policy.
pub fn resolved_policy(
    env: &dyn VfsCacheOps,
    inode: &dyn VfsInode,
    path: Option<&crate::Path>,
) -> Result<u64, VfsError> {
    if let Some(path) = path {
        return Ok(path.mount().flags());
    }
    if env.mount_location_required(inode.dev_id()) {
        return Err(VfsError::Inval);
    }
    Ok(env.mount_policy(inode.dev_id()).map_or(0, |p| p.flags()))
}

/// The write gate for mounted paths and inode-only fixtures. A returned guard
/// excludes read-only remounts until the operation or description releases it.
pub fn want_write(
    env: &dyn VfsCacheOps,
    inode: &dyn VfsInode,
    path: Option<&crate::Path>,
    allow_special: bool,
) -> Result<Option<crate::MountWriteGuard>, VfsError> {
    if let Some(path) = path {
        return path.want_write(allow_special);
    }
    resolved_policy(env, inode, None)?;
    if !crate::resolve::write_gate(inode, (InodeMountView { inode, mounts: env }).readonly(), allow_special)? {
        return Ok(None);
    }
    env.mount_policy(inode.dev_id()).map(|p| p.writer().map(crate::MountWriteGuard::from_policy)).transpose()
}

/// Test one restriction on the resolved mount, refusing a missing mounted location.
pub fn restricted(
    env: &dyn VfsCacheOps,
    inode: &dyn VfsInode,
    path: Option<&crate::Path>,
    flag: u64,
) -> Result<bool, VfsError> {
    Ok(resolved_policy(env, inode, path)? & flag != 0)
}

/// Legacy inode-only fixture topology. Kernel topology lives in MntNamespace;
/// this adapter permits one mount per device and cannot represent bind views.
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
/// Every method acquires only Lock 9 (namespace tree or legacy `MountTable`,
/// `DentryCache`, and/or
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
/// Credential checks run without cache-table locks. The paired new_inode hook
/// computes the final identity under the rename lock before filesystem creation.
#[derive(Clone, Copy)]
pub enum Permission<'a> {
    Access(u8),
    AccessReal(u8),
    Delete(&'a dyn VfsInode),
}
type NewInodeHook = fn(&dyn VfsInode, u16, bool) -> Result<crate::NewInode, VfsError>;
type PermissionHook = for<'a> fn(&dyn VfsInode, Permission<'a>) -> Result<(), VfsError>;

pub trait VfsCacheOps {
    /// Atomic-only global ancestry version; standalone host fixtures are isolated.
    fn rename_version(&self) -> Result<u64, VfsError> {
        Ok(0)
    }

    /// Explicit root for namespace-backed walks started without a directory.
    fn namespace_root(&self) -> Result<Option<crate::Path>, VfsError> {
        Ok(None)
    }

    /// Namespace-backed mounted inodes require an explicit resolved location.
    /// Legacy host fixtures and genuinely unmounted pseudo inodes do not.
    fn mount_location_required(&self, _dev: DevId) -> bool {
        false
    }

    /// Mount identity for inode-only boot opens. Namespace-aware opens already
    /// carry a Path; anonymous descriptions have no mounted filesystem.
    fn inode_path(&self, _inode: &Arc<dyn VfsInode>) -> Result<Option<crate::Path>, VfsError> {
        Ok(None)
    }

    /// Compute final identity before creation; errors must leave the namespace untouched.
    /// The default is root ownership for standalone host fixtures.
    fn new_inode(&self, _parent: &dyn VfsInode, mode: u16, _directory: bool) -> Result<crate::NewInode, VfsError> {
        Ok(crate::NewInode::root(mode))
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

    /// Preserve a held inode's last directory entry before removing its last
    /// link. Failed removals forget it through `inode_forget_removed_dir`.
    fn inode_record_removed_name(&self, _inode: &Arc<dyn VfsInode>, _parent: &Arc<dyn VfsInode>, _name: &[u8]) {}
    fn inode_removed_name(&self, _inode: &Arc<dyn VfsInode>) -> Option<crate::cache::InodeName> {
        None
    }

    /// Allocate a nonzero rename cookie shared across inotify instances.
    fn next_notify_cookie(&self) -> u32 {
        0
    }

    /// Deliver one post-lock filesystem notification (`ops.rs`, `umount`).
    /// Must only be called with no Lock 1–9b held.
    fn emit_fsnotify(&self, _event: FsEvent<'_>) {}
}

enum Backend<F: LockFamily> {
    Legacy(LegacyMounts<F>),
    Namespace(&'static (dyn MountBackend + Send + Sync)),
}
impl<F: LockFamily> Backend<F> {
    fn get(&self) -> &dyn MountBackend {
        match self {
            Self::Legacy(table) => table,
            Self::Namespace(backend) => *backend,
        }
    }
    fn namespace(&self) -> bool {
        matches!(self, Self::Namespace(_))
    }
    fn legacy_guard(&self) -> Option<<F::Lock<MountTable> as VfsLock<MountTable>>::Guard<'_>> {
        match self {
            Self::Legacy(table) => Some(table.mounts.lock()),
            Self::Namespace(_) => None,
        }
    }
}

/// References retired by cache publication. Drop only after the backend's lock.
pub struct MountCacheRetired {
    _released: Released,
    _inodes: Vec<Arc<dyn VfsInode>>,
}
/// Cache updates ordered with a backend's topology mutation. The return value
/// owns every released inode so none is destroyed under the topology lock.
pub trait MountCaches {
    fn seed(&self, root: Arc<dyn VfsInode>, point: Option<(DevId, Ino)>) -> MountCacheRetired;
    fn mount_created(&self, dev: DevId);
    fn mount_dropped(&self, dev: DevId) -> MountCacheRetired;
}

/// Legacy inode-only host fixtures, adapted to the common mount interface.
struct LegacyMounts<F: LockFamily> {
    mounts: F::Lock<MountTable>,
}

/// Shared VFS caches with exactly one mount backend: namespace or legacy fixture.
/// Namespace probes release their tree guard before taking cache locks. Legacy
/// fixtures retain MountTable -> DentryCache -> InodeCache ordering. Neither
/// holds a guard across filesystem I/O, Locks 1–8, or final inode/mount drops.
/// Retired cache references leave through return values or `Released` holders
/// declared before guards; see [`Self::with_inodes`].
pub struct VfsTables<F: LockFamily> {
    backend: Backend<F>,
    dentries: F::Lock<DentryCache>,
    inodes: F::Lock<InodeCache>,
    hooks: Option<FsNotifyHooks>,
    permission: PermissionHook,
    new_inode: NewInodeHook,
}

/// Pre-allocated scratch storage for [`VfsTables::invalidate_fs_caches_with`]
/// so cache invalidation after a live `undo` commit point allocates nothing
/// under Lock 9 and drops evicted inode references strictly outside Lock 9
/// (M11 N2, #658).
pub struct FsInvalidationScratch {
    evicted: Vec<Arc<dyn VfsInode>>,
}

impl<F: LockFamily> VfsTables<F> {
    /// Register a mount before it can publish cache entries. The same inode
    /// lock serializes final retirement against all namespace-cache insertions.
    pub fn mount_created(&self, dev: DevId) {
        *self.inodes.lock().mounted.entry(dev).or_default() += 1;
    }

    /// Evict after the final mount (including detached open mounts) disappears.
    /// No filesystem callback or final Arc drop occurs while the caches are locked.
    pub fn mount_dropped(&self, dev: DevId) {
        drop(<Self as MountCaches>::mount_dropped(self, dev));
    }

    /// Namespace-backed caches. No legacy mount table is allocated: the
    /// backend's namespace is the sole authority for topology and policy.
    pub const fn from_namespace_backend(
        backend: &'static (dyn MountBackend + Send + Sync),
        dentries: F::Lock<DentryCache>,
        inodes: F::Lock<InodeCache>,
        hooks: FsNotifyHooks,
        permission: PermissionHook,
        new_inode: NewInodeHook,
    ) -> Self {
        Self { backend: Backend::Namespace(backend), dentries, inodes, hooks: Some(hooks), permission, new_inode }
    }

    /// Replace both credential hooks together; constructors require both too.
    pub const fn with_credentials(mut self, permission: PermissionHook, new_inode: NewInodeHook) -> Self {
        self.permission = permission;
        self.new_inode = new_inode;
        self
    }

    /// Construct a legacy fixture backend over empty tables. Const-compatible
    /// locks allow static fixtures; the kernel uses `from_namespace_backend`.
    pub const fn from_locks(
        mounts: F::Lock<MountTable>,
        dentries: F::Lock<DentryCache>,
        inodes: F::Lock<InodeCache>,
        permission: PermissionHook,
        new_inode: NewInodeHook,
    ) -> Self {
        Self { backend: Backend::Legacy(LegacyMounts { mounts }), dentries, inodes, hooks: None, permission, new_inode }
    }

    /// Like [`from_locks`](Self::from_locks), installing post-lock filesystem
    /// notification hooks (inotify) invoked by `ops.rs` and `umount`.
    pub const fn from_locks_with_hooks(
        mounts: F::Lock<MountTable>,
        dentries: F::Lock<DentryCache>,
        inodes: F::Lock<InodeCache>,
        hooks: FsNotifyHooks,
        permission: PermissionHook,
        new_inode: NewInodeHook,
    ) -> Self {
        Self {
            backend: Backend::Legacy(LegacyMounts { mounts }),
            dentries,
            inodes,
            hooks: Some(hooks),
            permission,
            new_inode,
        }
    }

    /// Empty legacy fixture tables with [`DentryCache::DEFAULT_CAPACITY`]
    /// names and [`InodeCache::DEFAULT_REMOVAL_HISTORY`] tracked removals,
    /// using the same constructors as [`Self::from_locks`] fixtures.
    pub fn new(permission: PermissionHook, new_inode: NewInodeHook) -> Self {
        Self::from_locks(
            F::Lock::new(MountTable::new()),
            F::Lock::new(DentryCache::with_default_capacity()),
            F::Lock::new(InodeCache::new()),
            permission,
            new_inode,
        )
    }

    /// Empty tables with post-lock filesystem notification hooks installed.
    pub fn with_hooks(hooks: FsNotifyHooks, permission: PermissionHook, new_inode: NewInodeHook) -> Self {
        Self::from_locks_with_hooks(
            F::Lock::new(MountTable::new()),
            F::Lock::new(DentryCache::with_default_capacity()),
            F::Lock::new(InodeCache::new()),
            hooks,
            permission,
            new_inode,
        )
    }

    /// Mount `fs` at `/` and seed its root inode into `InodeCache`. A
    /// refused `fs`, like every `Arc` here, drops after the locks are
    /// released (#320).
    pub fn mount_root(&self, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
        self.backend.get().mount_root(fs, self)
    }

    /// Mount `fs` at `mountpoint` (`path`), invalidating stale dentries at
    /// `mountpoint`. Asks `mountpoint` its type before taking the locks, and
    /// a refused mount's `Arc`s, like every one here, drop after they are
    /// released (#320).
    pub fn mount(&self, mountpoint: Arc<dyn VfsInode>, path: &str, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
        self.backend.get().mount(mountpoint, path, fs, self)
    }

    /// Unmount the filesystem mounted on `(mountpoint_dev, mountpoint_ino)`
    /// and purge its entries from `DentryCache` and `InodeCache`, dropping
    /// the evicted inodes and the rest of the mount (its mountpoint and
    /// path) after the locks are released (#320: the mount's reference to
    /// its mountpoint may be the last).
    pub fn umount(&self, mountpoint_dev: DevId, mountpoint_ino: Ino) -> Result<Arc<dyn FileSystem>, VfsError> {
        let fs = self.backend.get().umount(mountpoint_dev, mountpoint_ino, self)?;
        self.dentries.lock().invalidate_dir(mountpoint_dev, mountpoint_ino);
        self.emit_fsnotify(FsEvent::Unmount { dev: fs.dev_id() });
        Ok(fs)
    }

    /// Every mounted filesystem, the lock released before the caller uses them.
    pub fn snapshot_filesystems(&self) -> Vec<Arc<dyn FileSystem>> {
        self.backend.get().snapshot_filesystems()
    }

    /// Every cached inode, the lock released before the caller uses them.
    pub fn snapshot_inodes(&self) -> Vec<Arc<dyn VfsInode>> {
        self.inodes.lock().snapshot_all()
    }

    /// How many names `DentryCache` holds.
    pub fn dentry_count(&self) -> usize {
        self.dentries.lock().len()
    }

    /// Pre-allocate scratch capacity for [`Self::invalidate_fs_caches_with`]
    /// and pre-populate `dev`'s `fs_evict_gen` slot before a live `undo`
    /// commit point (M11 N2, #658).
    pub fn prepare_fs_invalidation(&self, dev: DevId) -> Result<FsInvalidationScratch, VfsError> {
        let mut inodes = self.inodes.lock();
        inodes.ensure_dev_evict_slot(dev)?;
        let needed = inodes.dev_entry_count(dev);
        drop(inodes);
        let mut evicted = Vec::new();
        evicted.try_reserve_exact(needed.saturating_add(8)).map_err(|_| VfsError::NoMem)?;
        Ok(FsInvalidationScratch { evicted })
    }

    /// Purge all `DentryCache` and `InodeCache` entries for `dev` in Lock-9
    /// order (`DentryCache -> InodeCache`), dropping every evicted inode only
    /// after both Lock-9 guards are released (M11 N2, #658).
    ///
    /// Never reallocates `scratch` after the commit point: any cache entries
    /// inserted past `scratch`'s capacity stay stale via the bumped
    /// `fs_evict_gen` and are dropped lazily on next probe. Returns the number
    /// of deferred entries (0 in the common case).
    pub fn invalidate_fs_caches_with(&self, dev: DevId, scratch: &mut FsInvalidationScratch) -> usize {
        let overflow = {
            let mut dentries = self.dentries.lock();
            let mut inodes = self.inodes.lock();
            dentries.invalidate_fs(dev);
            inodes.evict_fs_into(dev, &mut scratch.evicted)
        };
        scratch.evicted.clear();
        overflow
    }

    /// Every active mount, `/` first; the filesystems are asked for their
    /// device, name and read-only flag after the lock is released.
    pub fn list_mounts(&self) -> Vec<MountInfo> {
        self.mounts_with_fs().into_iter().map(|(info, _)| info).collect()
    }

    /// Fallible snapshot for procfs generation; filesystem queries happen outside Lock 9.
    pub fn try_list_mounts(&self) -> Result<Vec<MountInfo>, VfsError> {
        self.backend.get().list_mounts().map(|rows| rows.into_iter().map(|(info, _)| info).collect())
    }

    /// [`list_mounts`](Self::list_mounts)' rows, each with its mount's
    /// filesystem, from one snapshot: for a caller that asks a filesystem
    /// for more than [`MountInfo`] holds (the kernel's `mount`, which asks
    /// a tmpfs mount for its quota). The lock is released before the
    /// filesystems are asked, and before the caller uses them.
    pub fn mounts_with_fs(&self) -> Vec<(MountInfo, Arc<dyn FileSystem>)> {
        self.backend.get().list_mounts().unwrap_or_else(|error| {
            log::warn!(target: "vfs", "mount listing failed: {error}");
            Vec::new()
        })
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
    pub(crate) fn with_inodes<R>(&self, f: impl FnOnce(&mut InodeCache, &mut Released) -> R) -> R {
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
        self.backend.get().fs_by_dev(dev).is_some()
    }
}

/// The `Released` rule (#320): [`VfsTables::with_inodes`].
impl<F: LockFamily> VfsCacheOps for VfsTables<F> {
    fn rename_version(&self) -> Result<u64, VfsError> {
        if self.backend.namespace() { crate::namespace::rename_version() } else { Ok(0) }
    }

    fn namespace_root(&self) -> Result<Option<crate::Path>, VfsError> {
        self.backend.get().namespace_root()
    }

    fn mount_location_required(&self, dev: DevId) -> bool {
        self.backend.namespace() && self.inodes.lock().mounted.contains_key(&dev)
    }

    fn inode_path(&self, inode: &Arc<dyn VfsInode>) -> Result<Option<crate::Path>, VfsError> {
        self.backend.get().inode_path(inode)
    }

    fn new_inode(&self, parent: &dyn VfsInode, mode: u16, directory: bool) -> Result<crate::NewInode, VfsError> {
        (self.new_inode)(parent, mode, directory)
    }

    fn mount_policy(&self, dev: DevId) -> Option<Arc<MountPolicy>> {
        self.backend.get().mount_policy(dev)
    }
    fn permission(&self, inode: &dyn VfsInode, operation: Permission<'_>) -> Result<(), VfsError> {
        (self.permission)(inode, operation)
    }

    fn root_inode(&self) -> Result<Arc<dyn VfsInode>, VfsError> {
        self.backend.get().root_inode()
    }

    fn is_global_root(&self, dev: DevId, ino: Ino) -> bool {
        self.backend.get().is_global_root(dev, ino)
    }

    fn mount_at(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn FileSystem>> {
        self.backend.get().mount_at(dev, ino)
    }

    fn mount_at_with_id(&self, dev: DevId, ino: Ino) -> Option<(Arc<dyn FileSystem>, u64)> {
        self.backend.get().mount_at_with_id(dev, ino)
    }

    fn parent_mount(&self, mounted_dev: DevId) -> Option<Arc<dyn VfsInode>> {
        self.backend.get().parent_mount(mounted_dev)
    }

    fn parent_mount_if_root(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        self.backend.get().parent_mount_if_root(dev, ino)
    }

    fn is_mountpoint(&self, dev: DevId, ino: Ino) -> bool {
        self.backend.get().is_mountpoint(dev, ino)
    }

    fn fs_read_only(&self, dev: DevId) -> bool {
        self.backend.get().fs_read_only(dev)
    }

    fn fs_by_dev(&self, dev: DevId) -> Option<Arc<dyn FileSystem>> {
        self.backend.get().fs_by_dev(dev)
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
        let mounts = self.backend.legacy_guard();
        let mut dentries = self.dentries.lock();
        let mut inodes = self.inodes.lock();
        if !inodes.mounted.contains_key(&inode.dev_id()) {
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
        let mounts = self.backend.legacy_guard();
        let mut dentries = self.dentries.lock();
        let mut inodes = self.inodes.lock();
        if !inodes.mounted.contains_key(&inode.dev_id()) {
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
        let mut dentries = self.dentries.lock();
        let inodes = self.inodes.lock();
        if inodes.mounted.contains_key(&parent_dev) && inodes.mounted.contains_key(&target.dev) {
            dentries.insert(parent_dev, parent_ino, name, target);
        }
    }

    fn dentry_insert_if_gen(
        &self,
        parent_dev: DevId,
        parent_ino: Ino,
        name: &[u8],
        target: DentryTarget,
        expected_gen: u64,
    ) -> bool {
        let mounts = self.backend.legacy_guard();
        let mut dentries = self.dentries.lock();
        if mounts.as_ref().is_some_and(|mounts| mounts.is_mountpoint(parent_dev, parent_ino)) {
            return false;
        }
        let inodes = self.inodes.lock();
        if !inodes.mounted.contains_key(&parent_dev) || !inodes.mounted.contains_key(&target.dev) {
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
        self.with_inodes(|inodes, released| {
            if !inodes.mounted.contains_key(&inode.dev_id()) {
                return inode;
            }
            inodes.get_or_insert(inode, released)
        })
    }

    fn inode_get_or_insert_if_mounted(
        &self,
        mp_dev: DevId,
        mp_ino: Ino,
        mount_id: u64,
        inode: Arc<dyn VfsInode>,
    ) -> Option<Arc<dyn VfsInode>> {
        if !self.backend.get().mount_at_with_id(mp_dev, mp_ino).is_some_and(|(_, id)| id == mount_id) {
            return None;
        }
        let mut released = Released::new();
        let mounts = self.backend.legacy_guard();
        let mut inodes = self.inodes.lock();
        if mounts.as_ref().is_some_and(|mounts| !mounts.has_mount_id(mp_dev, mp_ino, mount_id)) {
            // `inode` drops after the guards, a parameter.
            return None;
        }
        if !inodes.mounted.contains_key(&inode.dev_id()) {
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
        let mut inodes = self.inodes.lock();
        if !inodes.mounted.contains_key(&inode.dev_id()) {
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

    fn inode_record_removed_name(&self, inode: &Arc<dyn VfsInode>, parent: &Arc<dyn VfsInode>, name: &[u8]) {
        let name = Arc::from(name);
        let dropped = self.inodes.lock().record_removed_name(inode, parent.clone(), name);
        self.drop_pruned(dropped, Some(inode.dev_id()));
    }

    fn inode_removed_name(&self, inode: &Arc<dyn VfsInode>) -> Option<crate::cache::InodeName> {
        let (name, dropped) = {
            let mut inodes = self.inodes.lock();
            (inodes.removed_name(inode), inodes.prune_removed_dirs(None))
        };
        self.drop_pruned(dropped, None);
        name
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

impl<F: LockFamily> MountBackend for LegacyMounts<F> {
    fn root(&self) -> Result<crate::Path, VfsError> {
        Err(VfsError::NoEnt)
    }
    fn snapshot(&self) -> Vec<(crate::Path, Option<crate::Path>)> {
        Vec::new()
    }
    fn mount_root(&self, fs: Arc<dyn FileSystem>, caches: &dyn MountCaches) -> Result<(), VfsError> {
        let root = fs.root_inode();
        let retired = {
            let mut mounts = self.mounts.lock();
            mounts.mount_root_with_ino(&fs, root.ino())?;
            caches.mount_created(fs.dev_id());
            caches.seed(root, None)
        };
        drop(retired);
        Ok(())
    }
    fn mount(
        &self,
        point: Arc<dyn VfsInode>,
        name: &str,
        fs: Arc<dyn FileSystem>,
        caches: &dyn MountCaches,
    ) -> Result<(), VfsError> {
        let kind = point.inode_type();
        let root = fs.root_inode();
        let retired = {
            let mut mounts = self.mounts.lock();
            mounts.mount_with_ino(&point, kind, name, &fs, root.ino())?;
            caches.mount_created(fs.dev_id());
            caches.seed(root, Some((point.dev_id(), point.ino())))
        };
        drop(retired);
        Ok(())
    }
    fn umount(&self, dev: DevId, ino: Ino, caches: &dyn MountCaches) -> Result<Arc<dyn FileSystem>, VfsError> {
        let (record, retired) = {
            let mut mounts = self.mounts.lock();
            let record = mounts.umount(dev, ino)?;
            let retired = caches.mount_dropped(record.fs.dev_id());
            (record, retired)
        };
        drop(retired);
        Ok(record.fs)
    }
    fn snapshot_filesystems(&self) -> Vec<Arc<dyn FileSystem>> {
        self.mounts.lock().snapshot_filesystems()
    }
    fn list_mounts(&self) -> Result<MountRows, VfsError> {
        let snapshot = self.mounts.lock().try_snapshot_mounts()?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(snapshot.len()).map_err(|_| VfsError::NoMem)?;
        for (fs, path) in snapshot {
            rows.push((MountInfo::of(fs.as_ref(), path), fs));
        }
        Ok(rows)
    }
    fn namespace_root(&self) -> Result<Option<crate::Path>, VfsError> {
        Ok(None)
    }
    fn inode_path(&self, inode: &Arc<dyn VfsInode>) -> Result<Option<crate::Path>, VfsError> {
        let _ = inode;
        Ok(None)
    }
    fn mount_policy(&self, dev: DevId) -> Option<Arc<MountPolicy>> {
        self.mounts.lock().policy(dev)
    }
    fn root_inode(&self) -> Result<Arc<dyn VfsInode>, VfsError> {
        let root_fs = self.mounts.lock().root_fs().ok_or(VfsError::NoEnt)?;
        Ok(root_fs.root_inode())
    }
    fn is_global_root(&self, dev: DevId, ino: Ino) -> bool {
        self.mounts.lock().is_global_root(dev, ino)
    }
    fn mount_at(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn FileSystem>> {
        self.mounts.lock().mount_at(dev, ino)
    }
    fn mount_at_with_id(&self, dev: DevId, ino: Ino) -> Option<(Arc<dyn FileSystem>, u64)> {
        self.mounts.lock().mount_at_with_id(dev, ino)
    }
    fn parent_mount(&self, mounted_dev: DevId) -> Option<Arc<dyn VfsInode>> {
        self.mounts.lock().parent_mount(mounted_dev)
    }
    fn parent_mount_if_root(&self, dev: DevId, ino: Ino) -> Option<Arc<dyn VfsInode>> {
        self.mounts.lock().parent_mount_if_root(dev, ino)
    }
    fn is_mountpoint(&self, dev: DevId, ino: Ino) -> bool {
        self.mounts.lock().is_mountpoint(dev, ino)
    }
    fn fs_read_only(&self, dev: DevId) -> bool {
        // The guard is released before `read_only` runs, as `root_inode`
        // does before `root_inode()` (`fs_by_dev` still asks the root
        // filesystem's `dev_id()` under it; the struct doc lists what runs
        // under the guards).
        let (fs, policy) = {
            let mounts = self.mounts.lock();
            (mounts.fs_by_dev(dev), mounts.policy(dev))
        };
        policy.is_some_and(|p| p.flags() & MountPolicy::RDONLY != 0) || fs.is_some_and(|fs| fs.read_only())
    }
    fn fs_by_dev(&self, dev: DevId) -> Option<Arc<dyn FileSystem>> {
        self.mounts.lock().fs_by_dev(dev)
    }
}

impl<F: LockFamily> MountCaches for VfsTables<F> {
    fn seed(&self, root: Arc<dyn VfsInode>, point: Option<(DevId, Ino)>) -> MountCacheRetired {
        let mut released = Released::new();
        let mut dentries = self.dentries.lock();
        let mut inodes = self.inodes.lock();
        if let Some((dev, ino)) = point {
            dentries.invalidate_dir(dev, ino);
        }
        let inode =
            if !inodes.mounted.contains_key(&root.dev_id()) { root } else { inodes.get_or_insert(root, &mut released) };
        MountCacheRetired { _released: released, _inodes: alloc::vec![inode] }
    }
    fn mount_created(&self, dev: DevId) {
        VfsTables::mount_created(self, dev);
    }
    fn mount_dropped(&self, dev: DevId) -> MountCacheRetired {
        let mut dentries = self.dentries.lock();
        let mut inodes = self.inodes.lock();
        let count = inodes.mounted.get_mut(&dev).expect("registered mount");
        *count -= 1;
        if *count != 0 {
            return MountCacheRetired { _released: Released::new(), _inodes: Vec::new() };
        }
        inodes.mounted.remove(&dev);
        dentries.invalidate_fs(dev);
        MountCacheRetired { _released: Released::new(), _inodes: inodes.evict_fs(dev) }
    }
}
