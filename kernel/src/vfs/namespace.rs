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
use lumen_vfs::mount::{MountBackend, MountCaches, MountRows};
use lumen_vfs::namespace::resolve::compute_cwd_path;
#[cfg(feature = "ktest")]
use lumen_vfs::namespace::resolve::resolve_path;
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

/// A process's exact root boundary, or the initial root for kernel threads.
pub fn current_root() -> Result<Path, VfsError> {
    if let Some((root, _)) = crate::linux::process::try_current_thread().and_then(|thread| thread.process().fs_paths())
    {
        return Ok(root);
    }
    initial()?.root()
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

/// Snapshot each filesystem once across all live registered namespaces.
/// Filesystems reachable only through lazily detached mounts are omitted.
/// Registry guards only clone weak references; upgrades, tree snapshots, and
/// the last namespace/filesystem drops all happen after the registry leaf.
pub(super) fn filesystems() -> Vec<Arc<dyn FileSystem>> {
    let (first, additional) = {
        let registry = MNT_NAMESPACES.lock();
        (registry.first.clone(), registry.additional.clone())
    };
    let mut filesystems = alloc::collections::BTreeMap::new();
    for entry in first.iter().chain(additional.as_deref().unwrap_or_default()) {
        if let Some(namespace) = entry.upgrade() {
            for (path, _) in namespace.mounts() {
                let fs = path.mount().filesystem();
                filesystems.entry(fs.dev_id()).or_insert_with(|| fs.clone());
            }
        }
    }
    filesystems.into_values().collect()
}

/// Pre-allocated buffers for detaching stale mounts across every registered
/// mount namespace after a live `undo` commit point (M11 N2, #658).
pub(crate) struct StaleDetachPlan {
    namespaces: Vec<Arc<MntNamespace>>,
    scratch: lumen_vfs::StaleDetachScratch,
}

/// Clone live namespaces from `MNT_NAMESPACES` into `out` bounded strictly by
/// `out.capacity()` with zero heap allocations after a live `undo` commit point
/// (#658). Never drops an `Arc<MntNamespace>` under the registry spinlock.
/// Returns the number of live namespaces skipped due to capacity overflow.
fn live_namespaces_into(out: &mut Vec<Arc<MntNamespace>>) -> usize {
    out.clear();
    let mut overflow = 0usize;
    let registry = MNT_NAMESPACES.lock();
    for entry in registry.first.iter().chain(registry.additional.as_deref().unwrap_or_default()) {
        if out.len() < out.capacity() {
            if let Some(ns) = entry.upgrade() {
                out.push(ns);
            }
        } else if entry.strong_count() > 0 {
            overflow += 1;
        }
    }
    overflow
}

/// Counts reported by [`detach_stale_mounts_with`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StaleDetachStats {
    pub detached: usize,
    /// Stale mounts skipped because per-namespace or removed scratch filled.
    pub overflow_mounts: usize,
    /// Live namespaces skipped because `plan.namespaces` filled (kept apart
    /// from `overflow_mounts` since skipped namespaces may hold no stale mount).
    pub overflow_namespaces: usize,
}

/// Pre-allocate scratch capacity for detaching stale mounts across every
/// registered mount namespace before a live `undo` commit point (M11 N2, #658).
pub(crate) fn prepare_stale_detach() -> Result<StaleDetachPlan, VfsError> {
    let count = {
        let registry = MNT_NAMESPACES.lock();
        registry
            .first
            .iter()
            .chain(registry.additional.as_deref().unwrap_or_default())
            .filter(|w| w.strong_count() > 0)
            .count()
    };
    let mut namespaces = Vec::new();
    namespaces.try_reserve_exact(count.saturating_add(8)).map_err(|_| VfsError::NoMem)?;
    let _ = live_namespaces_into(&mut namespaces);
    let max_mounts = namespaces.iter().map(|ns| ns.mount_count()).max().unwrap_or(0);
    let total_mounts: usize = namespaces.iter().map(|ns| ns.mount_count()).fold(0usize, usize::saturating_add);
    namespaces.clear();
    let scratch = lumen_vfs::StaleDetachScratch::try_with_capacities(
        max_mounts.saturating_add(8),
        total_mounts.saturating_add(8),
    )?;
    Ok(StaleDetachPlan { namespaces, scratch })
}

/// Detach every non-root mount whose mountpoint or bind root is stale across
/// every registered mount namespace, using pre-allocated buffers from
/// [`prepare_stale_detach`] (M11 N2, #658).
///
/// Never reallocates after the commit point and never drops retired mounts or
/// namespace `Arc`s inside this call: both stay retained in `plan` until the
/// caller drops `plan` after step 8 (once the gate has reopened), so dropping
/// a filesystem's last mount (`mount_dropped -> evict_fs`) cannot allocate
/// inside the post-commit window.
pub(crate) fn detach_stale_mounts_with(plan: &mut StaleDetachPlan) -> StaleDetachStats {
    let overflow_namespaces = live_namespaces_into(&mut plan.namespaces);
    let mut detached = 0usize;
    let mut overflow_mounts = 0usize;
    for ns in plan.namespaces.iter() {
        let (ns_detached, ns_overflow) = ns.detach_stale_mounts_with(&mut plan.scratch);
        detached += ns_detached;
        overflow_mounts += ns_overflow;
    }
    StaleDetachStats { detached, overflow_mounts, overflow_namespaces }
}

pub(super) struct BootMounts;
pub(super) static BOOT_MOUNTS: BootMounts = BootMounts;

impl MountBackend for BootMounts {
    fn root(&self) -> Result<Path, VfsError> {
        current_root()
    }

    fn snapshot(&self) -> Vec<(Path, Option<Path>)> {
        initial().map_or_else(
            |error| {
                log::warn!(target: "vfs", "initial mount snapshot failed: {error}");
                Vec::new()
            },
            |namespace| namespace.mounts(),
        )
    }

    fn mount_root(&self, fs: Arc<dyn FileSystem>, caches: &dyn MountCaches) -> Result<(), VfsError> {
        let root = fs.root_inode();
        let namespace = MntNamespace::new_initial(fs, 0)?;
        {
            let mut initial = INITIAL.lock();
            if initial.is_some() {
                return Err(VfsError::Busy);
            }
            *initial = Some(namespace.clone());
        }
        register(&namespace);
        drop(caches.seed(root, None));
        Ok(())
    }

    fn mount(
        &self,
        target: Arc<dyn VfsInode>,
        _name: &str,
        fs: Arc<dyn FileSystem>,
        caches: &dyn MountCaches,
    ) -> Result<(), VfsError> {
        let namespace = initial()?;
        // Inode-only boot callers cannot disambiguate multiple views. Keep
        // their existing single-device, single-mount contract; namespace
        // syscalls use MntNamespace::mount directly with a resolved Path.
        if self.by_dev(fs.dev_id()).is_some() || self.at(target.dev_id(), target.ino()).is_some() {
            return Err(VfsError::Busy);
        }
        // Boot already resolved the mountpoint. Recover its unique mount
        // directly, avoiding redundant cached names for /tmp and /proc.
        let root = fs.root_inode();
        let point = (target.dev_id(), target.ino());
        let path = lumen_vfs::VfsCacheOps::inode_path(super::tables(), &target)?.ok_or(VfsError::NoEnt)?;
        namespace.mount(&path, fs, 0)?;
        drop(caches.seed(root, Some(point)));
        Ok(())
    }

    fn umount(&self, dev: DevId, ino: Ino, _caches: &dyn MountCaches) -> Result<Arc<dyn FileSystem>, VfsError> {
        let namespace = initial()?;
        let target = self.at(dev, ino).ok_or(VfsError::Inval)?;
        let fs = target.mount().filesystem().clone();
        // Preserve the internal boot-table teardown contract: children make
        // it busy, but existing open descriptions survive the removal.
        // Linux umount2 must call MntNamespace::umount with its own flags.
        namespace.unmount_leaf(&target)?;
        Ok(fs)
    }

    fn list_mounts(&self) -> Result<MountRows, VfsError> {
        let namespace = initial()?;
        let root = namespace.root()?;
        let lookup = crate::vfs::lookup();
        let mut result = Vec::new();
        for (path, _) in namespace.mounts() {
            let Ok(name) = compute_cwd_path(&lookup, &root, &path) else { continue };
            let fs = path.mount().filesystem().clone();
            result.push((MountInfo::for_path(&path, String::from_utf8_lossy(&name).into_owned()), fs));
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
        let lookup = crate::vfs::lookup();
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
        let jail = inode.mkdir(b"jail", lumen_vfs::NewInode::root(0o755)).map_err(|_| "jail")?;
        let data = inode.mkdir(b"data", lumen_vfs::NewInode::root(0o755)).map_err(|_| "data")?;
        data.create(b"marker", lumen_vfs::NewInode::root(0o600)).map_err(|_| "marker")?;
        jail.mkdir(b"data", lumen_vfs::NewInode::root(0o755)).map_err(|_| "bind target")?;
        jail.symlink(b"absolute", b"/data/marker", lumen_vfs::NewInode::root(0o777)).map_err(|_| "symlink")?;
        let namespace = MntNamespace::new(fs, 0).map_err(|_| "namespace")?;
        let root = namespace.root().map_err(|_| "root")?;
        let lookup = crate::vfs::lookup();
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
        fs.root_inode().create(b"file", lumen_vfs::NewInode::root(0o600)).map_err(|_| "file")?;
        let namespace = MntNamespace::new(fs, 0).map_err(|_| "namespace")?;
        let root = namespace.root().map_err(|_| "root")?;
        let lookup = crate::vfs::lookup();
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
        fs.root_inode()
            .create(b"file", lumen_vfs::NewInode::root(0o600))
            .map_err(|_| "file")?
            .write_at(0, b"kept")
            .map_err(|_| "write")?;
        let sub = fs.root_inode().mkdir(b"sub", lumen_vfs::NewInode::root(0o755)).map_err(|_| "submountpoint")?;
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
    // Internal pseudo mounts do not publish global cache entries or make
    // another description of the same anonymous device a mounted file.
    struct AnonymousLocks;
    impl lumen_vfs::LockFamily for AnonymousLocks {
        type Lock<T> = super::KernelVfsLock<T>;
        type LeafLock<T: Send> = super::KernelLeafLock<T>;
    }
    lumen_vfs::MntNamespace::<AnonymousLocks>::new(Arc::new(Anonymous(inode)), 0)?.root()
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

crate::ktest!(
    fn mount_namespace_final_mount_evicts_caches_and_rejects_late_insert() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::VfsCacheOps;
        for detach in [false, true] {
            let dev = DevId::makedev(0, 65510 + u32::from(detach));
            let fs = super::tmpfs::Tmpfs::new(dev, 64 * 4096);
            let namespace = MntNamespace::new(fs, 0).map_err(|_| "namespace")?;
            let root = namespace.root().map_err(|_| "root")?;
            let inode = root.inode().create(b"cached", lumen_vfs::NewInode::root(0o600)).map_err(|_| "create")?;
            let lookup = crate::vfs::lookup();
            let path = resolve_path(&lookup, &root, &root, b"cached", ResolveFlags::default()).map_err(|_| "lookup")?;
            let held = lumen_vfs::OpenGuard::try_from_path(&path).map_err(|_| "open")?;
            kassert!(super::tables().inode_get(dev, inode.ino()).is_some());
            if detach {
                namespace.umount(&root, lumen_vfs::mount::MNT_DETACH).map_err(|_| "detach")?;
            }
            drop(path);
            drop(root);
            drop(namespace);
            kassert!(super::tables().inode_get(dev, inode.ino()).is_some());
            drop(held);
            kassert!(super::tables().inode_get(dev, inode.ino()).is_none());
            kassert_eq!(super::tables().mount_location_required(dev), false);
            let _late = super::tables().inode_get_or_insert(inode.clone());
            kassert!(super::tables().inode_get(dev, inode.ino()).is_none());
        }
        Ok(())
    }
);

crate::ktest!(
    fn mount_namespace_sync_visits_private_filesystems_once_and_skips_expired() {
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::{AtomicUsize, Ordering};
        struct Counted {
            inner: Arc<super::tmpfs::Tmpfs>,
            syncs: AtomicUsize,
        }
        impl FileSystem for Counted {
            fn dev_id(&self) -> DevId {
                self.inner.dev_id()
            }
            fn name(&self) -> &'static str {
                "counted"
            }
            fn root_inode(&self) -> Arc<dyn VfsInode> {
                self.inner.root_inode()
            }
            fn read_only(&self) -> bool {
                false
            }
            fn sync(&self) -> Result<(), VfsError> {
                self.syncs.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }
        let fs = Arc::new(Counted {
            inner: super::tmpfs::Tmpfs::new(DevId::makedev(0, 65520), 64 * 4096),
            syncs: AtomicUsize::new(0),
        });
        let namespace = MntNamespace::new(fs.clone(), 0).map_err(|_| "namespace")?;
        let root = namespace.root().map_err(|_| "root")?;
        let child = root.inode().mkdir(b"bind", lumen_vfs::NewInode::root(0o755)).map_err(|_| "mkdir")?;
        let target = root.mount().filesystem_path(child).map_err(|_| "target")?;
        let bound = namespace.bind(&root, &target, false, &super::lookup()).map_err(|_| "bind")?;
        register(&namespace);
        let copy = namespace.copy_mnt_ns(&root, &root).map_err(|_| "copy")?;
        register(&copy.namespace);
        super::sync_all().map_err(|_| "sync")?;
        kassert_eq!(fs.syncs.load(Ordering::Relaxed), 1);
        let weak = Arc::downgrade(&namespace);
        drop((namespace, copy, bound, target, root));
        kassert!(weak.upgrade().is_none());
        super::sync_all().map_err(|_| "sync expired")?;
        kassert_eq!(fs.syncs.load(Ordering::Relaxed), 1);
        Ok(())
    }
);

crate::ktest!(
    fn mount_namespace_policy_requires_location_and_rejects_ambiguous_device() {
        use crate::{kassert, kassert_eq};
        crate::linux::process::in_test_process(|_| {
            let ns = initial().map_err(|_| "initial")?;
            let root = ns.root().map_err(|_| "root")?;
            kassert_eq!(
                lumen_vfs::mount::resolved_policy(super::tables(), &**root.inode(), None),
                Err(VfsError::Inval)
            );
            let tmp = resolve_path(&super::lookup(), &root, &root, b"/tmp", Default::default()).map_err(|_| "tmp")?;
            tmp.inode().mkdir(b"s2-policy", lumen_vfs::NewInode::root(0o755)).map_err(|_| "mkdir")?;
            let target = resolve_path(&super::lookup(), &root, &root, b"/tmp/s2-policy", Default::default())
                .map_err(|_| "target")?;
            let first = ns.bind(&root, &target, false, &super::lookup()).map_err(|_| "bind")?;
            let second = ns.bind(&root, &first, false, &super::lookup()).map_err(|_| "bind again")?;
            let ambiguous = BOOT_MOUNTS.by_dev(DevId::ROOT).is_none();
            ns.umount(&second, lumen_vfs::mount::MNT_DETACH).map_err(|_| "detach second")?;
            ns.umount(&first, lumen_vfs::mount::MNT_DETACH).map_err(|_| "detach first")?;
            tmp.inode().rmdir(b"s2-policy").map_err(|_| "cleanup")?;
            kassert!(ambiguous);
            Ok(())
        })?
    }
);
