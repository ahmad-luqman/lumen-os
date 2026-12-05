//! The initial mount namespace and the weak namespace registry (#656).
//!
//! Topology has one owner: MntNamespace::tree. Registry and initial-namespace
//! spinlocks only clone or replace references; allocation and final drops run
//! after their guards have been released.

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

#[cfg(feature = "ktest")]
use lumen_vfs::ResolveFlags;
use lumen_vfs::mount::{MountBackend, MountRows};
#[cfg(feature = "ktest")]
use lumen_vfs::namespace::resolve::resolve_path;
use lumen_vfs::namespace::resolve::{CachedLookup, compute_cwd_path};
use lumen_vfs::{DevId, FileSystem, Ino, MountInfo, Path, VfsError, VfsInode};

use super::KernelLocks;
use crate::sync::SpinLock;

pub type MntNamespace = lumen_vfs::MntNamespace<KernelLocks>;
static INITIAL: SpinLock<Option<Arc<MntNamespace>>> = SpinLock::new(None);
struct NamespaceRegistry {
    // Boot needs one weak reference, not a heap-allocated one-entry slice.
    first: Option<Weak<MntNamespace>>,
    additional: Option<Arc<[Weak<MntNamespace>]>>,
}
static MNT_NAMESPACES: SpinLock<NamespaceRegistry> = SpinLock::new(NamespaceRegistry { first: None, additional: None });

/// The boot namespace. Its lifetime spans all boot filesystem users.
pub fn initial() -> Result<Arc<MntNamespace>, VfsError> {
    INITIAL.lock().clone().ok_or(VfsError::NoEnt)
}

/// Compatibility for kernel-created cwd guards, whose filesystem has one
/// mount in the boot tree. Ambiguous and bound views require an explicit Path.
pub fn boot_inode_path(inode: Arc<dyn VfsInode>) -> Result<Path, VfsError> {
    let mounts = initial()?.mounts();
    let mut matches = mounts.iter().filter(|(path, _)| path.inode().dev_id() == inode.dev_id());
    let mount = matches.next().ok_or(VfsError::NoEnt)?.0.mount();
    if matches.next().is_some() {
        return Err(VfsError::Inval);
    }
    mount.filesystem_path(inode)
}

/// Publish a weak reference without allocating or destroying a namespace under
/// the registry's 10c leaf. A concurrent publisher causes a fresh snapshot.
pub fn register(namespace: &Arc<MntNamespace>) {
    loop {
        let old = {
            let mut registry = MNT_NAMESPACES.lock();
            if registry.first.is_none() {
                registry.first = Some(Arc::downgrade(namespace));
                return;
            }
            registry.additional.clone()
        };
        let mut next: Vec<_> =
            old.as_deref().unwrap_or_default().iter().filter(|entry| entry.strong_count() != 0).cloned().collect();
        next.push(Arc::downgrade(namespace));
        let next: Arc<[Weak<MntNamespace>]> = Arc::from(next);
        let replaced = {
            let mut registry = MNT_NAMESPACES.lock();
            let unchanged = match (&registry.additional, &old) {
                (None, None) => true,
                (Some(current), Some(old)) => Arc::ptr_eq(current, old),
                _ => false,
            };
            if unchanged { Some(registry.additional.replace(next.clone())) } else { None }
        };
        if replaced.is_some() {
            drop(replaced);
            return;
        }
    }
}

pub(super) struct BootMounts;
pub(super) static BOOT_MOUNTS: BootMounts = BootMounts;

impl MountBackend for BootMounts {
    fn root(&self) -> Result<Path, VfsError> {
        if let Some((root, _)) =
            crate::linux::process::try_current_thread().and_then(|thread| thread.process().fs_paths())
        {
            return Ok(root);
        }
        initial()?.root()
    }

    fn snapshot(&self) -> Vec<(Path, Option<Path>)> {
        initial().map_or_else(|_| Vec::new(), |namespace| namespace.mounts())
    }

    fn mount_root(&self, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
        let namespace = MntNamespace::new(fs, 0)?;
        {
            let mut initial = INITIAL.lock();
            if initial.is_some() {
                return Err(VfsError::Busy);
            }
            *initial = Some(namespace.clone());
        }
        register(&namespace);
        Ok(())
    }

    fn mount(&self, target: Arc<dyn VfsInode>, _name: &str, fs: Arc<dyn FileSystem>) -> Result<(), VfsError> {
        let namespace = initial()?;
        // Inode-only boot callers cannot disambiguate multiple views. Keep
        // their existing single-device, single-mount contract; namespace
        // syscalls use MntNamespace::mount directly with a resolved Path.
        if self.by_dev(fs.dev_id()).is_some() || self.at(target.dev_id(), target.ino()).is_some() {
            return Err(VfsError::Busy);
        }
        // Boot already resolved the mountpoint. Recover its unique mount
        // directly, avoiding redundant cached names for /tmp and /proc.
        let path = boot_inode_path(target)?;
        namespace.mount(&path, fs, 0)?;
        Ok(())
    }

    fn umount(&self, dev: DevId, ino: Ino) -> Result<Arc<dyn FileSystem>, VfsError> {
        let namespace = initial()?;
        let target = self.at(dev, ino).ok_or(VfsError::Inval)?;
        let fs = target.mount().filesystem().clone();
        // Preserve the internal boot-table teardown contract: children make
        // it busy, but existing open descriptions survive the removal.
        // Linux umount2 must call MntNamespace::umount with its own flags.
        if namespace
            .mounts()
            .iter()
            .any(|(_, parent)| parent.as_ref().is_some_and(|parent| parent.mount().id() == target.mount().id()))
        {
            return Err(VfsError::Busy);
        }
        namespace.umount(&target, 2)?;
        Ok(fs)
    }

    fn list_mounts(&self) -> Result<MountRows, VfsError> {
        let namespace = initial()?;
        let root = namespace.root()?;
        let lookup = CachedLookup { caches: super::tables(), real_access: false };
        let mut result = Vec::new();
        let mut mounts = namespace.mounts();
        // Preserve the boot adapter's historical mountpoint ordering.
        mounts.sort_by_key(|(_, parent)| parent.as_ref().map(|path| (path.inode().dev_id(), path.inode().ino())));
        for (path, _) in mounts {
            let name = compute_cwd_path(&lookup, &root, &path)?;
            let fs = path.mount().filesystem().clone();
            let errored = fs.errored();
            result.push((
                MountInfo {
                    dev_id: fs.dev_id(),
                    fs_name: fs.name(),
                    mount_path: String::from_utf8_lossy(&name).into_owned(),
                    read_only: errored || path.mount().readonly(),
                    errored,
                },
                fs,
            ));
        }
        Ok(result)
    }
}

crate::ktest!(
    fn mount_namespace_boot_table_uses_mount_objects() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::VfsCacheOps;
        let namespace = initial().map_err(|_| "boot namespace")?;
        let root = namespace.root().map_err(|_| "boot root")?;
        kassert!(Arc::ptr_eq(root.inode(), &super::tables().root_inode().map_err(|_| "table root")?));
        let lookup = CachedLookup { caches: super::tables(), real_access: false };
        for name in [b"/".as_slice(), b"/tmp", b"/dev", b"/proc", b"/dev/pts", b"/dev/shm"] {
            let path = resolve_path(
                &lookup,
                &root,
                &root,
                name,
                ResolveFlags { follow_final: true, require_dir: true, ..ResolveFlags::default() },
            )
            .map_err(|_| "resolve boot mount")?;
            kassert!(path.is_mount_root());
            kassert_eq!(namespace.check_mnt(&path), Ok(()));
            kassert_eq!(compute_cwd_path(&lookup, &root, &path).map_err(|_| "mount path")?, name);
        }
        let opened = crate::linux::process::open_kernel_file(b"/tmp", lumen_vfs::OpenFlags::O_PATH, 0)
            .map_err(|_| "ordinary path open")?;
        let kept = opened.open_guard().path().ok_or("open guard lost mount")?;
        kassert_eq!(namespace.check_mnt(&kept), Ok(()));
        kassert_eq!(compute_cwd_path(&lookup, &root, &kept).map_err(|_| "opened path")?, b"/tmp");
        let mounts = super::try_list_mounts().map_err(|_| "mount rows")?;
        kassert_eq!(mounts.len(), namespace.mounts().len());
        kassert!(mounts.iter().any(|row| row.mount_path == "/dev/pts"));
        kassert!(mounts.iter().any(|row| row.mount_path == "/dev/shm"));
        Ok(())
    }
);

crate::ktest!(
    fn mount_namespace_cached_walk_clamps_root_and_bind_dotdot() {
        use crate::{kassert, kassert_eq};
        let fs = super::tmpfs::Tmpfs::new(DevId::makedev(0, 65500), 64 * 4096);
        let inode = fs.root_inode();
        let jail = inode.mkdir(b"jail", 0o755).map_err(|_| "jail")?;
        let data = inode.mkdir(b"data", 0o755).map_err(|_| "data")?;
        data.create(b"marker", 0o600).map_err(|_| "marker")?;
        jail.mkdir(b"data", 0o755).map_err(|_| "bind target")?;
        jail.symlink(b"absolute", b"/data/marker").map_err(|_| "symlink")?;
        let namespace = MntNamespace::new(fs, 0).map_err(|_| "namespace")?;
        let root = namespace.root().map_err(|_| "root")?;
        let lookup = CachedLookup { caches: super::tables(), real_access: false };
        let flags = ResolveFlags { follow_final: true, ..ResolveFlags::default() };
        let walk = |start: &Path, name: &[u8]| resolve_path(&lookup, &root, start, name, flags);
        let jail = walk(&root, b"jail").map_err(|_| "jail path")?;
        let source = walk(&root, b"data").map_err(|_| "source path")?;
        let target = walk(&jail, b"data").map_err(|_| "target path")?;
        let bound = namespace.bind(&source, &target, false, &lookup).map_err(|_| "bind")?;
        kassert_eq!(resolve_path(&lookup, &jail, &jail, b"../../", flags).map_err(|_| "root clamp")?, jail);
        kassert_eq!(resolve_path(&lookup, &jail, &bound, b"..", flags).map_err(|_| "bind parent")?, jail);
        let marker = resolve_path(&lookup, &jail, &jail, b"absolute", flags).map_err(|_| "absolute symlink")?;
        kassert_eq!(marker.mount().id(), bound.mount().id());
        kassert!(Arc::ptr_eq(marker.inode(), &data.lookup(b"marker").map_err(|_| "marker inode")?));
        Ok(())
    }
);

crate::ktest!(
    fn mount_namespace_remount_readonly_busy_writer() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenGuard, mount::MountPolicy};
        let fs = super::tmpfs::Tmpfs::new(DevId::makedev(0, 65501), 64 * 4096);
        fs.root_inode().create(b"file", 0o600).map_err(|_| "file")?;
        let namespace = MntNamespace::new(fs, 0).map_err(|_| "namespace")?;
        let root = namespace.root().map_err(|_| "root")?;
        let lookup = CachedLookup { caches: super::tables(), real_access: false };
        let file = resolve_path(&lookup, &root, &root, b"file", ResolveFlags::default()).map_err(|_| "resolve")?;
        let mut guard = OpenGuard::try_from_path(&file).map_err(|_| "guard")?;
        guard.hold_mount_writer(super::tables()).map_err(|_| "write reference")?;
        kassert_eq!(namespace.remount_bind(&root, MountPolicy::RDONLY, false), Err(VfsError::Busy));
        let mapping = guard.clone();
        drop(guard);
        kassert_eq!(namespace.remount_bind(&root, MountPolicy::RDONLY, false), Err(VfsError::Busy));
        drop(mapping);
        kassert_eq!(namespace.remount_bind(&root, MountPolicy::RDONLY, false), Ok(()));
        let mut guard = OpenGuard::try_from_path(&file).map_err(|_| "readonly guard")?;
        kassert_eq!(guard.hold_mount_writer(super::tables()), Err(VfsError::RoFs));
        kassert!(root.mount().readonly());
        Ok(())
    }
);

crate::ktest!(
    fn mount_namespace_boot_teardown_retains_open_guard() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFlags, mkdir_at, unlink_at};
        let tables = super::tables();
        let name = b"/tmp/ns-boot-teardown";
        let point = mkdir_at(tables, None, name, 0o755, 0).map_err(|_| "mountpoint")?;
        let fs = super::tmpfs::Tmpfs::new(DevId::makedev(0, 65502), 64 * 4096);
        fs.root_inode().create(b"file", 0o600).map_err(|_| "file")?.write_at(0, b"kept").map_err(|_| "write")?;
        let sub = fs.root_inode().mkdir(b"sub", 0o755).map_err(|_| "submountpoint")?;
        tables.mount(point.clone(), "/tmp/ns-boot-teardown", fs).map_err(|_| "mount")?;
        let opened = crate::linux::process::open_kernel_file(b"/tmp/ns-boot-teardown/file", OpenFlags::O_RDONLY, 0)
            .map_err(|_| "open")?;
        let weak = Arc::downgrade(opened.open_guard().path().ok_or("retained mount")?.mount());
        let child = super::tmpfs::Tmpfs::new(DevId::makedev(0, 65503), 64 * 4096);
        tables.mount(sub.clone(), "/tmp/ns-boot-teardown/sub", child).map_err(|_| "submount")?;
        kassert_eq!(tables.umount(point.dev_id(), point.ino()).err(), Some(VfsError::Busy));
        tables.umount(sub.dev_id(), sub.ino()).map_err(|_| "child teardown")?;
        tables.umount(point.dev_id(), point.ino()).map_err(|_| "parent teardown")?;
        kassert!(weak.upgrade().is_some());
        let mut data = [0; 4];
        kassert_eq!(opened.inode().read_at(0, &mut data).map_err(|_| "read after teardown")?, 4);
        kassert_eq!(&data, b"kept");
        drop(opened);
        kassert!(weak.upgrade().is_none());
        unlink_at(tables, None, name, true).map_err(|_| "remove mountpoint")?;
        Ok(())
    }
);

/// An unmounted kernel pseudo inode has a disconnected view, like Linux's
/// pipefs/sockfs/nsfs internal mounts. It never acquires a procfs mount's policy.
pub(crate) fn anonymous_path(inode: Arc<dyn VfsInode>) -> Result<lumen_vfs::Path, VfsError> {
    struct Anonymous(Arc<dyn VfsInode>);
    impl lumen_vfs::FileSystem for Anonymous {
        fn dev_id(&self) -> lumen_vfs::DevId {
            self.0.dev_id()
        }
        fn name(&self) -> &'static str {
            "anonymous"
        }
        fn root_inode(&self) -> Arc<dyn VfsInode> {
            self.0.clone()
        }
        fn sync(&self) -> Result<(), VfsError> {
            Ok(())
        }
        fn read_only(&self) -> bool {
            false
        }
    }
    MntNamespace::new(Arc::new(Anonymous(inode)), 0)?.root()
}

crate::ktest!(
    fn mount_namespace_registry_keeps_boot_inline_and_tracks_copies() {
        use crate::kassert;
        let boot = initial().map_err(|_| "boot namespace")?;
        let first = MNT_NAMESPACES.lock().first.clone().ok_or("inline registry entry")?;
        kassert!(first.ptr_eq(&Arc::downgrade(&boot)));
        let fs = super::tmpfs::Tmpfs::new(DevId::makedev(0, 65504), 64 * 4096);
        let namespace = MntNamespace::new(fs, 0).map_err(|_| "new namespace")?;
        let weak = Arc::downgrade(&namespace);
        register(&namespace);
        let entries = MNT_NAMESPACES.lock().additional.clone().ok_or("additional registry entries")?;
        kassert!(entries.iter().any(|entry| entry.ptr_eq(&weak)));
        drop(namespace);
        kassert!(weak.upgrade().is_none());
        Ok(())
    }
);
