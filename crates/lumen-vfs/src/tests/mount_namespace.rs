//! S2 mount-object behavior over the same MemFs and instrumented Lock 9 used
//! by the existing VFS tests. No kernel substitute or boolean-only model.
use super::*;
use crate::mount::MountPolicy;
use crate::namespace::resolve::{PathLookup, follow_dotdot, follow_mounts, path_connected};
use crate::namespace::{MntNamespace, Path};

type Namespace = MntNamespace<TestLocks>;

struct Lookup;
impl PathLookup for Lookup {
    fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        assert_test_lock9_free();
        dir.inode().lookup(name)
    }
    fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError> {
        assert_test_lock9_free();
        dir.inode().lookup(b"..")
    }
    fn search(&self, _: &Path) -> Result<(), VfsError> {
        assert_test_lock9_free();
        Ok(())
    }
    fn magic_link(&self, _: &Path) -> Option<Result<Path, VfsError>> {
        assert_test_lock9_free();
        None
    }
}

fn setup() -> (Arc<Namespace>, Arc<MemFs>, Path) {
    let fs = MemFs::new(DevId::ROOT, "root", false);
    let ns = Namespace::new(fs.clone(), 0).unwrap();
    let root = ns.root().unwrap();
    (ns, fs, root)
}
fn walk(root: &Path, start: &Path, name: &[u8]) -> Path {
    crate::namespace::resolve::resolve_path(
        &Lookup,
        root,
        start,
        name,
        ResolveFlags { follow_final: true, ..ResolveFlags::default() },
    )
    .unwrap()
}
fn dir(parent: &Path, name: &[u8]) -> Path {
    parent.inode().mkdir(name, crate::NewInode::root(0o755)).unwrap();
    walk(parent, parent, name)
}

#[test]
fn mount_tree_stacks_and_distinguishes_same_filesystem_views() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let child = dir(&source, b"child");
    let first = ns.bind(&source, &target, false, &Lookup).unwrap();
    let second = ns.bind(&source, &target, false, &Lookup).unwrap();
    assert_ne!(first.mount().id(), second.mount().id());
    assert_eq!(follow_mounts(&target), second);
    assert_eq!(walk(&root, &root, b"/target/child").inode().ino(), child.inode().ino());
    assert_eq!(follow_dotdot(&second, &root, &Lookup).unwrap(), root);
    assert_eq!(follow_dotdot(&first, &first, &Lookup).unwrap(), first);
    assert_eq!(ns.mounts().len(), 3);
    assert_eq!(source.same_mount(&child), Ok(()));
    assert_eq!(source.same_mount(&first), Err(VfsError::XDev));
    assert_eq!(first.same_mount(&second), Err(VfsError::XDev));
    assert_eq!(ns.make_private(&source), Err(VfsError::Inval));
    assert_eq!(ns.make_private(&first), Ok(()));
}

#[test]
fn dotdot_at_callers_root_never_walks_up() {
    let (ns, _, root) = setup();
    let outside = dir(&root, b"outside");
    let jail = dir(&outside, b"jail");
    let inside = dir(&jail, b"inside");
    assert_eq!(follow_dotdot(&jail, &jail, &Lookup).unwrap(), jail);
    assert_eq!(walk(&jail, &inside, b"../../../../"), jail);
    // The same clamp applies at a bind root, before climbing its mountpoint.
    let target = dir(&root, b"target");
    let bound = ns.bind(&jail, &target, false, &Lookup).unwrap();
    assert_eq!(walk(&bound, &bound, b"../../../"), bound);
    // Linux intentionally does not confine a retained outside cwd/dirfd.
    assert_eq!(walk(&jail, &outside, b".."), root);
    assert_eq!(walk(&root, &bound, b".."), root);
}

#[test]
fn bind_dotdot_rejects_directory_renamed_out_of_subtree() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    dir(&source, b"child");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    let held = walk(&root, &bound, b"child");
    assert!(path_connected(&held, &Lookup).unwrap());
    source.inode().rename(b"child", root.inode(), b"escaped", RenameFlags::default()).unwrap();
    assert!(!path_connected(&held, &Lookup).unwrap());
    assert_eq!(follow_dotdot(&held, &root, &Lookup), Err(VfsError::NoEnt));
    assert_eq!(walk(&root, &bound, b".."), root);
    assert_eq!(walk(&root, &root, b"escaped/.."), root);
}

#[test]
fn absolute_symlinks_restart_at_moved_root() {
    let (_, _, root) = setup();
    let jail = dir(&root, b"jail");
    let inner = dir(&jail, b"inner");
    let marker = jail.inode().create(b"marker", crate::NewInode::root(0o644)).unwrap();
    root.inode().create(b"marker", crate::NewInode::root(0o644)).unwrap();
    inner.inode().symlink(b"absolute", b"/marker", crate::NewInode::root(0o777)).unwrap();
    inner.inode().symlink(b"relative", b"../../marker", crate::NewInode::root(0o777)).unwrap();
    assert_eq!(walk(&jail, &inner, b"absolute").inode().ino(), marker.ino());
    assert_eq!(walk(&jail, &inner, b"relative").inode().ino(), marker.ino());
    assert_eq!(walk(&jail, &root, b"/marker").inode().ino(), marker.ino());
}

#[test]
fn namespace_copy_remaps_paths_and_keeps_flags_and_topology_independent() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    let cwd = dir(&bound, b"cwd");
    ns.remount_bind(&bound, MountPolicy::NOSUID, false).unwrap();
    let copy = ns.copy_mnt_ns(&root, &cwd).unwrap();
    assert_ne!(ns.id(), copy.namespace.id());
    assert!(ns.id() > crate::procfs::INO_INIT_USER_NS);
    assert!(u32::try_from(copy.namespace.id()).is_ok());
    let net = crate::procfs::allocate_ns_ino().unwrap();
    assert_ne!(crate::procfs::ProcKind::NetNs(net).ino(), crate::procfs::ProcKind::MntNs(ns.id()).ino());
    assert_ne!(copy.root.mount().id(), root.mount().id());
    assert_ne!(copy.cwd.mount().id(), cwd.mount().id());
    assert!(Arc::ptr_eq(copy.cwd.inode(), cwd.inode()));
    assert!(Arc::ptr_eq(copy.cwd.mount().filesystem(), cwd.mount().filesystem()));
    let copied_bound = walk(&copy.root, &copy.root, b"target");
    assert_eq!(copied_bound.mount().flags(), MountPolicy::NOSUID);
    copy.namespace.remount_bind(&copied_bound, MountPolicy::RDONLY, false).unwrap();
    assert_eq!(bound.mount().flags(), MountPolicy::NOSUID);
    assert_eq!(ns.check_mnt(&copied_bound), Err(VfsError::Inval));
    assert_eq!(copy.namespace.check_mnt(&bound), Err(VfsError::Inval));
    // Retained old paths use their own namespace, even with the new root.
    assert_eq!(walk(&copy.root, &bound, b"cwd").mount().id(), bound.mount().id());
    assert_eq!(follow_mounts(&target), bound);
    copy.namespace.umount(&copied_bound, 2).unwrap();
    assert_eq!(follow_mounts(&target), bound);
    assert_ne!(walk(&copy.root, &copy.root, b"target"), copied_bound);
    // A cwd in a third namespace is intentionally not remapped.
    let (_, _, foreign) = setup();
    let again = ns.copy_mnt_ns(&root, &foreign).unwrap();
    assert_eq!(again.cwd, foreign);
}

#[test]
fn recursive_bind_copies_only_submounts_under_source_and_is_finite_on_self() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let other = dir(&root, b"other");
    let mp = dir(&source, b"mp");
    let fs = MemFs::new(DevId::TMPFS, "tmp", false);
    let nested = ns.mount(&mp, fs, MountPolicy::NOEXEC).unwrap();
    nested.inode().create(b"marker", crate::NewInode::root(0o644)).unwrap();
    ns.mount(&other, MemFs::new(DevId::PROCFS, "proc", false), 0).unwrap();
    let plain = ns.bind(&source, &target, false, &Lookup).unwrap();
    assert_eq!(walk(&root, &plain, b"mp").mount().id(), plain.mount().id());
    let recursive = ns.bind(&source, &target, true, &Lookup).unwrap();
    let copied = walk(&root, &recursive, b"mp");
    assert_ne!(copied.mount().id(), nested.mount().id());
    assert_ne!(copied.mount().id(), recursive.mount().id());
    assert_eq!(copied.mount().flags(), MountPolicy::NOEXEC);
    assert_eq!(walk(&root, &copied, b"marker").inode().dev_id(), DevId::TMPFS);
    assert_eq!(ns.mounts().len(), 6);
    let before = ns.mounts().len();
    ns.bind(&source, &source, true, &Lookup).unwrap();
    assert_eq!(ns.mounts().len(), before + 2);
}

#[test]
fn remount_replaces_restrictions_preserves_atime_and_excludes_writers() {
    let (ns, _, root) = setup();
    ns.remount_bind(&root, MountPolicy::NOSUID | MountPolicy::NODEV | MountPolicy::NOATIME, true).unwrap();
    let writer = root.mount().writer().unwrap();
    let mapping = writer.clone();
    assert_eq!(ns.remount_bind(&root, MountPolicy::RDONLY, false), Err(VfsError::Busy));
    drop(writer);
    assert_eq!(ns.remount_bind(&root, MountPolicy::RDONLY, false), Err(VfsError::Busy));
    drop(mapping);
    ns.remount_bind(&root, MountPolicy::RDONLY, false).unwrap();
    assert_eq!(root.mount().flags(), MountPolicy::RDONLY | MountPolicy::NOATIME);
    assert!(matches!(root.mount().writer(), Err(VfsError::RoFs)));
    ns.remount_bind(&root, 0, true).unwrap();
    assert_eq!(root.mount().flags(), 0);
    assert!(root.mount().writer().is_ok());
    let subdir = dir(&root, b"subdir");
    assert_eq!(ns.remount_bind(&subdir, 0, false), Err(VfsError::Inval));
    assert_eq!(ns.remount_bind(&root, 1, false), Err(VfsError::Inval));
}

#[test]
fn umount_busy_counts_users_writers_and_submounts_and_accepts_force() {
    let (ns, _, root) = setup();
    let target = dir(&root, b"target");
    let mounted = ns.mount(&target, MemFs::new(DevId::TMPFS, "tmp", false), 0).unwrap();
    let held = OpenGuard::try_from_path(&mounted).unwrap();
    assert_eq!(ns.umount(&mounted, 0), Err(VfsError::Busy));
    assert_eq!(ns.umount(&mounted, 1), Err(VfsError::Busy));
    drop(held);
    let writer = mounted.mount().writer().unwrap();
    assert_eq!(ns.umount(&mounted, 0), Err(VfsError::Busy));
    drop(writer);
    let sub = dir(&mounted, b"sub");
    let child = ns.mount(&sub, MemFs::new(DevId::DEVFS, "dev", false), 0).unwrap();
    drop(sub);
    assert_eq!(ns.umount(&mounted, 0), Err(VfsError::Busy));
    ns.umount(&child, 0).unwrap();
    assert_eq!(ns.umount(&mounted, 4), Err(VfsError::Inval));
    assert_eq!(ns.umount(&mounted, 16), Err(VfsError::Inval));
    ns.umount(&mounted, 1 | 8).unwrap();
    assert_eq!(follow_mounts(&target), target);
    assert_eq!(ns.check_mnt(&mounted), Err(VfsError::Inval));
}

#[test]
fn lazy_umount_keeps_paths_alive_but_removes_parent_and_children() {
    let (ns, _, root) = setup();
    let target = dir(&root, b"target");
    let mounted = ns.mount(&target, MemFs::new(DevId::TMPFS, "tmp", false), 0).unwrap();
    let marker = mounted.inode().create(b"marker", crate::NewInode::root(0o644)).unwrap();
    marker.write_at(0, b"alive").unwrap();
    let sub = dir(&mounted, b"sub");
    let child = ns.mount(&sub, MemFs::new(DevId::DEVFS, "dev", false), 0).unwrap();
    let weak = Arc::downgrade(mounted.mount());
    ns.umount(&mounted, 2).unwrap();
    assert_eq!(ns.mounts().len(), 1);
    assert_eq!(follow_mounts(&target), target);
    assert_eq!(follow_mounts(&sub), sub);
    assert_eq!(follow_dotdot(&mounted, &root, &Lookup).unwrap(), mounted);
    assert_eq!(follow_dotdot(&child, &root, &Lookup).unwrap(), child);
    let held_file = walk(&root, &mounted, b"marker");
    let mut bytes = [0; 5];
    assert_eq!(held_file.inode().read_at(0, &mut bytes).unwrap(), 5);
    assert_eq!(&bytes, b"alive");
    drop((mounted, sub));
    assert!(weak.upgrade().is_some());
    drop(held_file);
    assert!(weak.upgrade().is_none());
}

#[test]
fn pivot_root_checks_order_and_reparents_tree() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"new");
    dir(&source, b"old");
    let new = ns.bind(&source, &source, false, &Lookup).unwrap();
    let old = walk(&root, &new, b"old");
    let (_, _, foreign) = setup();
    assert_eq!(ns.pivot_root(&root, &foreign, &root, &Lookup), Err(VfsError::Inval));
    assert_eq!(ns.pivot_root(&root, &root, &old, &Lookup), Err(VfsError::Busy));
    assert_eq!(ns.pivot_root(&root, &new, &root, &Lookup), Err(VfsError::Busy));
    // Busy precedes the current-root-not-mount-root check.
    assert_eq!(ns.pivot_root(&source, &source, &old, &Lookup), Err(VfsError::Busy));
    assert_eq!(ns.pivot_root(&source, &new, &old, &Lookup), Err(VfsError::Inval));
    assert_eq!(ns.pivot_root(&root, &old, &old, &Lookup), Err(VfsError::Inval));
    let sibling = dir(&root, b"sibling");
    let sibling = ns.bind(&sibling, &sibling, false, &Lookup).unwrap();
    assert_eq!(ns.pivot_root(&root, &new, &sibling, &Lookup), Err(VfsError::Inval));
    // put_old is below new, but new is outside the caller's mount-root chroot.
    assert_eq!(ns.pivot_root(&sibling, &new, &old, &Lookup), Err(VfsError::Inval));
    ns.pivot_root(&root, &new, &old, &Lookup).unwrap();
    assert_eq!(ns.root().unwrap(), new);
    assert_eq!(walk(&new, &new, b"old"), root);
    assert_eq!(walk(&new, &new, b".."), new);
    assert_eq!(walk(&new, &root, b".."), new);
    ns.umount(&root, 2).unwrap();
    assert_eq!(ns.mounts().len(), 1);
    assert_eq!(ns.root().unwrap(), new);
}

#[test]
fn pivot_root_unlinked_precedes_busy_and_failed_checks_do_not_mutate() {
    let (ns, fs, root) = setup();
    let source = dir(&root, b"new");
    let new = ns.bind(&source, &source, false, &Lookup).unwrap();
    let guard = OpenGuard::new_unchecked(source.inode().clone());
    fs.root_inode().rmdir(b"new").unwrap();
    assert_eq!(ns.pivot_root(&root, &new, &root, &Lookup), Err(VfsError::NoEnt));
    assert_eq!(ns.root().unwrap(), root);
    assert_eq!(ns.mounts().len(), 2);
    drop(guard);
}

#[test]
fn magic_paths_keep_foreign_mount_identity_and_search_is_enforced() {
    struct Magic {
        target: Path,
        denied: Ino,
    }
    impl PathLookup for Magic {
        fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
            Lookup.lookup(dir, name)
        }
        fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError> {
            Lookup.parent(dir)
        }
        fn search(&self, dir: &Path) -> Result<(), VfsError> {
            assert_test_lock9_free();
            if dir.inode().ino() == self.denied { Err(VfsError::Acces) } else { Ok(()) }
        }
        fn magic_link(&self, _: &Path) -> Option<Result<Path, VfsError>> {
            Some(Ok(self.target.clone()))
        }
    }
    let (ns, _, root) = setup();
    let (other, _, foreign) = setup();
    root.inode().symlink(b"magic", b"/wrong", crate::NewInode::root(0o777)).unwrap();
    let target = dir(&foreign, b"target");
    let mounted = other.mount(&target, MemFs::new(DevId::TMPFS, "tmp", false), 0).unwrap();
    let resolver = Magic { target: target.clone(), denied: u64::MAX };
    let result = crate::namespace::resolve::resolve_path(
        &resolver,
        &root,
        &root,
        b"magic",
        ResolveFlags { follow_final: true, ..ResolveFlags::default() },
    )
    .unwrap();
    assert_eq!(result, mounted);
    assert_eq!(ns.check_mnt(&result), Err(VfsError::Inval));
    assert_eq!(ns.bind(&result, &root, false, &Lookup), Err(VfsError::Inval));
    assert_eq!(ns.remount_bind(&result, 0, false), Err(VfsError::Inval));
    assert_eq!(ns.umount(&result, 2), Err(VfsError::Inval));
    let resolver = Magic { target, denied: root.inode().ino() };
    assert_eq!(
        crate::namespace::resolve::resolve_path(&resolver, &root, &root, b"magic", ResolveFlags::default(),),
        Err(VfsError::Acces)
    );
}

#[test]
fn namespace_walk_keeps_physical_components_and_symlink_limits() {
    let (_, _, root) = setup();
    let sub = dir(&root, b"sub");
    root.inode().create(b"file", crate::NewInode::root(0o644)).unwrap();
    root.inode().symlink(b"link", b"sub", crate::NewInode::root(0o777)).unwrap();
    root.inode().symlink(b"loop", b"loop", crate::NewInode::root(0o777)).unwrap();
    let resolve = |path: &[u8], flags| crate::namespace::resolve::resolve_path(&Lookup, &root, &root, path, flags);
    assert_eq!(resolve(b"link/..", ResolveFlags::default()).unwrap(), root);
    assert_eq!(resolve(b"link/", ResolveFlags::default()).unwrap(), sub);
    assert_eq!(resolve(b"link", ResolveFlags::default()).unwrap().inode().inode_type(), InodeType::Symlink);
    assert_eq!(resolve(b"missing/..", ResolveFlags::default()), Err(VfsError::NoEnt));
    assert_eq!(resolve(b"file/..", ResolveFlags::default()), Err(VfsError::NotDir));
    assert_eq!(resolve(b"file/", ResolveFlags::default()), Err(VfsError::NotDir));
    assert_eq!(resolve(b"loop/", ResolveFlags::default()), Err(VfsError::Loop));
    assert_eq!(resolve(b"", ResolveFlags::default()), Err(VfsError::NoEnt));
    assert_eq!(resolve(b"", ResolveFlags { empty_path: true, ..ResolveFlags::default() }).unwrap(), root);
    assert_eq!(resolve(b"nul\0", ResolveFlags::default()), Err(VfsError::Inval));
    assert_eq!(resolve(&vec![b'a'; NAME_MAX + 1], ResolveFlags::default()), Err(VfsError::NameTooLong));
    assert_eq!(resolve(&vec![b'/'; PATH_MAX], ResolveFlags::default()), Err(VfsError::NameTooLong));
    for i in 1..=41 {
        let target = if i == 1 { String::from("sub") } else { format!("s{}", i - 1) };
        root.inode().symlink(format!("s{i}").as_bytes(), target.as_bytes(), crate::NewInode::root(0o777)).unwrap();
    }
    assert_eq!(resolve(b"s40/", ResolveFlags::default()).unwrap(), sub);
    assert_eq!(resolve(b"s41/", ResolveFlags::default()), Err(VfsError::Loop));
}

#[test]
fn namespace_mutations_release_filesystems_after_tree_lock() {
    let fs = FreshArcReusingFs::new(DevId::ROOT, "root", false, true);
    let root_state = fs.inner.clone();
    let ns = Namespace::new(fs, 0).unwrap();
    let root = ns.root().unwrap();
    let target = dir(&root, b"target");
    let fs = FreshArcReusingFs::new(DevId::TMPFS, "tmp", false, true);
    let state = fs.inner.clone();
    let mounted = ns.mount(&target, fs, 0).unwrap();
    let nested = dir(&mounted, b"nested");
    let fs = FreshArcReusingFs::new(DevId::DEVFS, "dev", false, true);
    let nested_state = fs.inner.clone();
    drop(ns.mount(&nested, fs, 0).unwrap());
    let copy = ns.copy_mnt_ns(&root, &mounted).unwrap();
    drop(copy);
    drop(nested);
    nested_state.fs_drops.expect(1, "tree-only child on lazy umount", || ns.umount(&mounted, 2).unwrap());
    state.fs_drops.expect(1, "last detached path", || drop(mounted));
    let (_, _, foreign) = setup();
    let fs = FreshArcReusingFs::new(DevId::PROCFS, "refused", false, true);
    let refused = fs.inner.clone();
    refused.fs_drops.expect(1, "refused mount", || {
        assert_eq!(ns.mount(&foreign, fs, 0), Err(VfsError::Inval));
    });
    drop((root, target));
    root_state.fs_drops.expect(1, "namespace destructor", || drop(ns));
    for state in [root_state, state, nested_state, refused] {
        assert!(state.handle_drops.get().0 > 0);
        assert_eq!(state.handle_drops.get().1, 0);
        assert_eq!(state.type_asks_under_lock9.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn namespace_teardown_leaves_retained_paths_detached() {
    let (ns, _, root) = setup();
    let target = dir(&root, b"target");
    let bound = ns.bind(&root, &target, false, &Lookup).unwrap();
    let weak = Arc::downgrade(&ns);
    drop(ns);
    assert!(weak.upgrade().is_none());
    assert_eq!(follow_dotdot(&bound, &root, &Lookup).unwrap(), bound);
    assert_eq!(follow_mounts(&target), target);
}

#[test]
fn topology_changes_during_bind_or_pivot_return_again_without_partial_mutation() {
    struct RacingLookup<'a> {
        ns: &'a Arc<Namespace>,
        target: &'a Path,
        fired: AtomicBool,
    }
    impl PathLookup for RacingLookup<'_> {
        fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
            Lookup.lookup(dir, name)
        }
        fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError> {
            if !self.fired.swap(true, Ordering::Relaxed) {
                self.ns.mount(self.target, MemFs::new(DevId::DEVFS, "racer", false), 0).unwrap();
            }
            Lookup.parent(dir)
        }
        fn search(&self, dir: &Path) -> Result<(), VfsError> {
            Lookup.search(dir)
        }
        fn magic_link(&self, _: &Path) -> Option<Result<Path, VfsError>> {
            None
        }
    }
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let unrelated = dir(&root, b"unrelated");
    let below = dir(&source, b"below");
    ns.mount(&below, MemFs::new(DevId::TMPFS, "tmp", false), 0).unwrap();
    let count = ns.mounts().len();
    let race = RacingLookup { ns: &ns, target: &unrelated, fired: AtomicBool::new(false) };
    assert_eq!(ns.bind(&source, &target, true, &race), Err(VfsError::Again));
    assert!(race.fired.load(Ordering::Relaxed));
    assert_eq!(ns.mounts().len(), count + 1);
    assert_eq!(follow_mounts(&target), target);
    let new = ns.bind(&source, &source, false, &Lookup).unwrap();
    let old = dir(&new, b"old");
    let count = ns.mounts().len();
    let race = RacingLookup { ns: &ns, target: &unrelated, fired: AtomicBool::new(false) };
    assert_eq!(ns.pivot_root(&root, &new, &old, &race), Err(VfsError::Again));
    assert!(race.fired.load(Ordering::Relaxed));
    assert_eq!(ns.mounts().len(), count + 1);
    assert_eq!(ns.root().unwrap(), root);
    assert_eq!(follow_mounts(&old), old);
}

#[test]
fn open_guard_keeps_mount_identity_policy_and_detached_lifetime() {
    let (ns, fs, root) = setup();
    let tables = mounted_tables(fs);
    let source = dir(&root, b"source");
    source.inode().create(b"file", crate::NewInode::root(0o600)).unwrap();
    let target = dir(&root, b"target");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    let path = walk(&root, &bound, b"file");
    let weak = Arc::downgrade(path.mount());
    let mut guard = OpenGuard::try_from_path(&path).unwrap();
    assert_eq!(guard.path().unwrap(), path);
    guard.hold_mount_writer(tables.as_ref()).unwrap();
    assert_eq!(ns.remount_bind(&bound, MountPolicy::RDONLY, false), Err(VfsError::Busy));
    // A writer on the bind must not charge the source mount's policy.
    ns.remount_bind(&root, MountPolicy::RDONLY, false).unwrap();
    let cloned = guard.clone();
    drop(guard);
    assert_eq!(ns.remount_bind(&bound, MountPolicy::RDONLY, false), Err(VfsError::Busy));
    ns.umount(&bound, 2).unwrap();
    drop((bound, path));
    assert!(weak.upgrade().is_some());
    assert_eq!(cloned.inode().write_at(0, b"kept").unwrap(), 4);
    assert_eq!(cloned.path().unwrap().inode().open_count(), 1);
    drop(cloned);
    assert!(weak.upgrade().is_none());
}

#[test]
fn cached_namespace_walk_unifies_inodes_without_conflating_bind_paths() {
    use crate::namespace::resolve::{CachedLookup, resolve_path};
    let fs = FreshArcReusingFs::new(DevId::ROOT, "root", false, true);
    let tables = mounted_tables(fs.clone());
    let ns = Namespace::new(fs, 0).unwrap();
    let root = ns.root().unwrap();
    let source = dir(&root, b"source");
    source.inode().create(b"file", crate::NewInode::root(0o600)).unwrap();
    let target = dir(&root, b"target");
    ns.bind(&source, &target, false, &Lookup).unwrap();
    let lookup = CachedLookup { caches: tables.as_ref(), real_access: false };
    let first = resolve_path(&lookup, &root, &root, b"source/file", ResolveFlags::default()).unwrap();
    let bound = resolve_path(&lookup, &root, &root, b"target/file", ResolveFlags::default()).unwrap();
    assert!(Arc::ptr_eq(first.inode(), bound.inode()));
    assert_ne!(first.mount().id(), bound.mount().id());
    assert_eq!(first.same_mount(&bound), Err(VfsError::XDev));
}

#[test]
fn namespace_resolution_keeps_parent_and_shared_symlink_budget() {
    use crate::namespace::resolve::resolve_with_depth;
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    source.inode().create(b"file", crate::NewInode::root(0o600)).unwrap();
    root.inode().symlink(b"link", b"source/file", crate::NewInode::root(0o777)).unwrap();
    let target = dir(&root, b"target");
    ns.bind(&source, &target, false, &Lookup).unwrap();
    let how = ResolveFlags { follow_final: true, ..ResolveFlags::default() };
    let result = resolve_with_depth(&Lookup, &root, &root, b"source/file", how, &mut 0).unwrap();
    assert_eq!(result.parent, Some((source, b"file".to_vec())));
    let result = resolve_with_depth(&Lookup, &root, &root, b"target/", how, &mut 0).unwrap();
    assert!(result.parent.is_none());
    assert!(result.has_trailing_slash);
    let mut depth = MAX_SYMLINK_DEPTH - 1;
    assert!(resolve_with_depth(&Lookup, &root, &root, b"link", how, &mut depth).is_ok());
    assert_eq!(depth, MAX_SYMLINK_DEPTH);
    assert_eq!(resolve_with_depth(&Lookup, &root, &root, b"link", how, &mut depth).err(), Some(VfsError::Loop));
}

#[test]
fn namespace_getcwd_names_bind_mounts_and_rejects_outside_or_deleted_paths() {
    use crate::namespace::resolve::compute_cwd_path;
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    dir(&source, b"child");
    let target = dir(&root, b"target");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    let child = walk(&root, &bound, b"child");
    assert_eq!(compute_cwd_path(&Lookup, &root, &child).unwrap(), b"/target/child");
    assert_eq!(compute_cwd_path(&Lookup, &bound, &child).unwrap(), b"/child");
    assert_eq!(compute_cwd_path(&Lookup, &bound, &source), Err(VfsError::NoEnt));
    source.inode().rename(b"child", source.inode(), b"renamed", RenameFlags::default()).unwrap();
    assert_eq!(compute_cwd_path(&Lookup, &root, &child).unwrap(), b"/target/renamed");
    let guard = OpenGuard::try_from_path(&child).unwrap();
    source.inode().rmdir(b"renamed").unwrap();
    assert_eq!(compute_cwd_path(&Lookup, &root, &child), Err(VfsError::NoEnt));
    drop(guard);
    ns.umount(&bound, 2).unwrap();
    assert_eq!(compute_cwd_path(&Lookup, &root, &bound), Err(VfsError::NoEnt));
}

#[test]
fn cached_namespace_magic_links_never_guess_a_missing_mount() {
    use crate::namespace::resolve::{CachedLookup, resolve_path};
    let (ns, fs, root) = setup();
    let file = root.inode().create(b"file", crate::NewInode::root(0o600)).unwrap();
    fs.add_magic_link(&fs.root, b"magic", b"/file", file);
    let tables = mounted_tables(fs);
    let lookup = CachedLookup { caches: tables.as_ref(), real_access: false };
    assert_eq!(
        resolve_path(&lookup, &root, &root, b"magic", ResolveFlags { follow_final: true, ..ResolveFlags::default() }),
        Err(VfsError::Inval)
    );
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    assert_eq!(root.mount().filesystem_path(source.inode().clone()).unwrap(), source);
    assert_eq!(bound.mount().filesystem_path(source.inode().clone()), Err(VfsError::Inval));
}

#[test]
fn mount_guard_preserves_virtual_control_write_policy() {
    let dev = DevId::ROOT;
    let root_inode = Arc::new(PolicyDir {
        lock_id: next_lock_id(),
        dev,
        open_count: AtomicU32::new(0),
        children: Mutex::new(BTreeMap::new()),
        locks: Mutex::new(AdvisoryLocks::new()),
    });
    let registry = Arc::new(Mutex::new(BTreeMap::new()));
    let next = Arc::new(AtomicU64::new(4));
    let plain = MemInode::new_file(dev, 2, 0o644, registry.clone(), next.clone());
    let control: Arc<dyn VfsInode> = Arc::new(SpecialPolicyInode {
        inner: MemInode::new_file(dev, 3, 0o644, registry, next),
        dev,
        cacheable: false,
        write_policy: WritePolicy::SkipRoMount,
        pseudo_path: None,
        magic_result: None,
        magic_calls: Arc::new(AtomicU64::new(0)),
        readlink_calls: Arc::new(AtomicU64::new(0)),
        truncate_calls: Arc::new(AtomicU64::new(0)),
    });
    root_inode.children.lock().unwrap().insert(b"plain".to_vec(), plain);
    root_inode.children.lock().unwrap().insert(b"control".to_vec(), control);
    let fs = Arc::new(PolicyFs { dev, root: root_inode });
    let tables = mounted_tables(fs.clone());
    let ns = Namespace::new(fs, 0).unwrap();
    let root = ns.root().unwrap();
    let plain = walk(&root, &root, b"plain");
    let control = walk(&root, &root, b"control");
    let mut plain = OpenGuard::try_from_path(&plain).unwrap();
    let mut control = OpenGuard::try_from_path(&control).unwrap();
    assert_eq!(plain.hold_mount_writer(tables.as_ref()), Err(VfsError::RoFs));
    assert_eq!(control.hold_mount_writer(tables.as_ref()), Ok(()));
    assert_eq!(control.inode().write_at(0, b"0 0 1\n"), Err(VfsError::Perm));
}

#[test]
fn path_operations_preserve_bind_identity_and_reject_cross_mount_mutations() {
    use crate::resolve::LookupStart;
    let (ns, fs, root) = setup();
    let tables = mounted_tables(fs);
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    let a = LookupStart::Path { root: &root, start: &source };
    let b = LookupStart::Path { root: &root, start: &bound };
    let flags = OpenFlags(OpenFlags::O_CREAT | OpenFlags::O_RDWR);
    let opened = open_inode_guarded(tables.as_ref(), b, b"file", flags, 0o600, 0).unwrap();
    let file = opened.into_parts().0;
    assert_eq!(file.path().unwrap().mount().id(), bound.mount().id());
    assert_eq!(ns.remount_bind(&bound, MountPolicy::RDONLY, false), Err(VfsError::Busy));
    assert_eq!(link_at(tables.as_ref(), b, b"file", a, b"linked", false, false), Err(VfsError::XDev));
    assert_eq!(rename_at2(tables.as_ref(), b, b"file", a, b"renamed", RenameFlags(0)), Err(VfsError::XDev));
    assert_eq!(
        rename_at2(tables.as_ref(), b, b"file", a, b"renamed", RenameFlags(RenameFlags::EXCHANGE)),
        Err(VfsError::XDev)
    );
    link_at(tables.as_ref(), b, b"file", b, b"linked", false, false).unwrap();
    rename_at2(tables.as_ref(), b, b"linked", b, b"renamed", RenameFlags(0)).unwrap();
    drop(file);
    ns.remount_bind(&bound, MountPolicy::RDONLY, false).unwrap();
    assert_eq!(open_inode_guarded(tables.as_ref(), b, b"new", flags, 0o600, 0).err(), Some(VfsError::RoFs));
    assert_eq!(
        open_inode_guarded(tables.as_ref(), b, b"file", OpenFlags(OpenFlags::O_TRUNC), 0, 0).err(),
        Some(VfsError::RoFs)
    );
    assert_eq!(mkdir_at(tables.as_ref(), b, b"newdir", 0o755, 0).err(), Some(VfsError::RoFs));
    assert_eq!(symlink_at(tables.as_ref(), b"file", b, b"sym").err(), Some(VfsError::RoFs));
    assert_eq!(unlink_at(tables.as_ref(), b, b"file", false), Err(VfsError::RoFs));
    assert!(source.inode().lookup(b"new").is_err());
    // A retained fd walks its own tree after namespace copy and detach.
    let kept = OpenGuard::try_from_path(&bound).unwrap();
    let copy = ns.copy_mnt_ns(&root, &root).unwrap();
    ns.umount(&bound, 2).unwrap();
    let location = kept.path().unwrap();
    let outside = LookupStart::Path { root: &copy.root, start: &location };
    let opened = open_inode_guarded(tables.as_ref(), outside, b"file", OpenFlags(0), 0, 0).unwrap();
    let file = opened.into_parts().0;
    assert_eq!(file.path().unwrap().mount().id(), bound.mount().id());
}

#[test]
fn path_create_symlinks_and_parent_operations_use_callers_root() {
    use crate::resolve::LookupStart;
    let (_ns, fs, root) = setup();
    let tables = mounted_tables(fs);
    let jail = dir(&root, b"jail");
    dir(&jail, b"child");
    jail.inode().symlink(b"absolute", b"/child/new", crate::NewInode::root(0o777)).unwrap();
    let start = LookupStart::Path { root: &jail, start: &jail };
    let file = open_inode_guarded(
        tables.as_ref(),
        start,
        b"absolute",
        OpenFlags(OpenFlags::O_CREAT | OpenFlags::O_RDWR),
        0o600,
        0,
    )
    .unwrap();
    assert_eq!(file.inode().ino(), walk(&jail, &jail, b"child/new").inode().ino());
    assert_eq!(file.inode().dev_id(), jail.inode().dev_id());
    assert!(root.inode().lookup(b"child").is_err());
    mkdir_at(tables.as_ref(), start, b"/../made", 0o755, 0).unwrap();
    assert!(jail.inode().lookup(b"made").is_ok());
    assert!(root.inode().lookup(b"made").is_err());
    jail.inode().symlink(b"loop", b"loop", crate::NewInode::root(0o777)).unwrap();
    assert_eq!(
        open_inode_guarded(tables.as_ref(), start, b"loop", OpenFlags(OpenFlags::O_CREAT), 0o600, 0).err(),
        Some(VfsError::Loop)
    );
}

#[test]
fn file_bind_pins_unlinked_source_and_reports_mountpoint_name() {
    use crate::namespace::resolve::{compute_path_name, filesystem_name};
    use crate::resolve::LookupStart;
    let (ns, fs, root) = setup();
    let tables = mounted_tables(fs);
    root.inode().create(b"source-file", crate::NewInode::root(0o644)).unwrap();
    root.inode().create(b"target-file", crate::NewInode::root(0o644)).unwrap();
    let source = walk(&root, &root, b"source-file");
    source.inode().write_at(0, b"retained").unwrap();
    let target = walk(&root, &root, b"target-file");
    let bound = ns.bind(&source, &target, false, &Lookup).unwrap();
    assert_eq!(filesystem_name(root.inode(), source.inode()).unwrap(), b"/source-file");
    assert_eq!(compute_path_name(&Lookup, &root, &bound).unwrap(), b"/target-file");
    let start = LookupStart::Path { root: &root, start: &root };
    assert_eq!(unlink_at(tables.as_ref(), start, b"target-file", false), Err(VfsError::Busy));
    unlink_at(tables.as_ref(), start, b"source-file", false).unwrap();
    let opened = open_inode_guarded(tables.as_ref(), start, b"target-file", OpenFlags(0), 0, 0).unwrap();
    let mut bytes = [0; 8];
    assert_eq!(opened.inode().read_at(0, &mut bytes), Ok(8));
    assert_eq!(&bytes, b"retained");
    ns.umount(&bound, 2).unwrap();
    assert_eq!(opened.inode().read_at(0, &mut bytes), Ok(8));
}

#[test]
fn named_magic_path_recovers_renamed_file_without_following_reused_name() {
    use crate::resolve::{LookupStart, resolve_named_path};
    let (_ns, fs, root) = setup();
    let tables = mounted_tables(fs.clone());
    let file = root.inode().create(b"before", crate::NewInode::root(0o755)).unwrap();
    let path = root.mount().filesystem_path(file.clone()).unwrap();
    let magic = fs.add_magic_link(&fs.root, b"fd", b"/before", file);
    *magic.magic_path.lock().unwrap() = Some(path.clone());
    let start = LookupStart::Path { root: &root, start: &root };
    let flags = ResolveFlags { follow_final: true, ..ResolveFlags::default() };
    let renamed = b"/after".as_slice();
    rename_at2(tables.as_ref(), start, b"/before", start, renamed, RenameFlags::default()).unwrap();
    for reused in [false, true] {
        if reused {
            drop(
                open_inode_guarded(tables.as_ref(), start, b"/before", OpenFlags(OpenFlags::O_CREAT), 0o755, 0)
                    .unwrap(),
            );
        }
        let found = resolve_named_path(tables.as_ref(), start, b"/fd", flags).unwrap();
        assert_eq!(found.resolved.location(), Some(&path));
        assert_eq!(found.identity.unwrap(), renamed);
    }
    // A textual magic-link cycle still spends the shared symlink budget.
    magic.inner.lock().unwrap().symlink_target = b"/fd".to_vec();
    assert_eq!(resolve_named_path(tables.as_ref(), start, b"/fd", flags).unwrap().identity, Err(VfsError::Loop));
    // Break the test fixture's root -> magic -> Path -> mount -> root cycle.
    magic.magic_path.lock().unwrap().take();
}

#[test]
fn pivot_dot_keeps_absolute_root_and_detaches_only_old_tree() {
    let (ns, _, root) = setup();
    let target = dir(&root, b"new");
    let new = ns.mount(&target, MemFs::new(DevId::TMPFS, "new", false), 0).unwrap();
    let marker = new.inode().create(b"marker", crate::NewInode::root(0o644)).unwrap();
    new.inode().symlink(b"absolute", b"/marker", crate::NewInode::root(0o777)).unwrap();
    ns.pivot_root(&root, &new, &new, &Lookup).unwrap();
    assert_eq!(walk(&new, &new, b"/"), new);
    assert_eq!(walk(&new, &new, b"/absolute").inode().ino(), marker.ino());
    let old = follow_mounts(&walk(&new, &new, b"."));
    assert_eq!(old, root);
    ns.umount(&old, 2).unwrap();
    assert_eq!(ns.root().unwrap(), new);
    assert_eq!(ns.check_mnt(&new), Ok(()));
    assert_eq!(walk(&new, &new, b"/marker").inode().ino(), marker.ino());
}

#[test]
fn readonly_filesystem_refuses_all_mount_write_gates() {
    let fs = MemFs::new(DevId::ROOT, "readonly", true);
    let file = fs.root_inode().create(b"file", crate::NewInode::root(0o600)).unwrap();
    let ns = Namespace::new(fs, 0).unwrap();
    let root = ns.root().unwrap();
    let path = walk(&root, &root, b"file");
    assert_eq!(path.want_write(false).map(drop), Err(VfsError::RoFs));
    assert!(matches!(path.want_write(false), Err(VfsError::RoFs)));
    assert!(matches!(root.mount().writer(), Err(VfsError::RoFs)));
    let mut guard = OpenGuard::try_from_path(&path).unwrap();
    let tables = VfsTables::<TestLocks>::new(|_, _| Ok(()), |_, mode, _| Ok(crate::NewInode::root(mode)));
    assert_eq!(guard.hold_mount_writer(&tables), Err(VfsError::RoFs));
    assert_eq!(guard.inode().ino(), file.ino());
}

#[test]
fn umount_ignores_live_topology_snapshots() {
    let (ns, _, root) = setup();
    let target = dir(&root, b"target");
    let mounted = ns.mount(&target, MemFs::new(DevId::TMPFS, "tmp", false), 0).unwrap();
    let snapshot = ns.mounts();
    let extra_path = mounted.clone();
    ns.umount(&mounted, 0).unwrap();
    assert_eq!(snapshot.len(), 2);
    assert_eq!(ns.check_mnt(&extra_path), Err(VfsError::Inval));
}

#[test]
fn mount_change_retry_bounds_conflicts_and_preserves_errors() {
    let mut attempts = 0;
    assert_eq!(
        crate::namespace::retry_mount_change::<()>(std::thread::yield_now, || {
            attempts += 1;
            Err(VfsError::Again)
        }),
        Err(VfsError::Busy)
    );
    assert_eq!(attempts, 16);
    attempts = 0;
    assert_eq!(
        crate::namespace::retry_mount_change::<()>(std::thread::yield_now, || {
            attempts += 1;
            Err(VfsError::Inval)
        }),
        Err(VfsError::Inval)
    );
    assert_eq!(attempts, 1);
}

#[test]
fn pivot_retries_a_tree_change_between_snapshot_and_attach() {
    use core::sync::atomic::{AtomicBool, Ordering};
    struct RacingLookup {
        ns: Arc<Namespace>,
        target: Path,
        fired: AtomicBool,
    }
    impl PathLookup for RacingLookup {
        fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
            Lookup.lookup(dir, name)
        }
        fn search(&self, dir: &Path) -> Result<(), VfsError> {
            Lookup.search(dir)
        }
        fn magic_link(&self, _: &Path) -> Option<Result<Path, VfsError>> {
            None
        }
        fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError> {
            if !self.fired.swap(true, Ordering::SeqCst) {
                self.ns.mount(&self.target, MemFs::new(DevId::TMPFS, "racer", false), 0)?;
            }
            Lookup.parent(dir)
        }
    }
    let (ns, _, root) = setup();
    let source = dir(&root, b"new");
    let target = dir(&root, b"racer");
    let new = ns.bind(&source, &source, false, &Lookup).unwrap();
    let old = dir(&new, b"old");
    let racing = RacingLookup { ns: ns.clone(), target, fired: AtomicBool::new(false) };
    let mut attempts = 0;
    crate::namespace::retry_mount_change(std::thread::yield_now, || {
        attempts += 1;
        ns.pivot_root(&root, &new, &old, &racing)
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(ns.root().unwrap(), new);
}

#[test]
fn namespace_ancestry_retries_renames_in_another_filesystem() {
    use core::cell::Cell;
    struct RenamingLookup {
        version: Cell<u64>,
        fired: Cell<bool>,
    }
    impl PathLookup for RenamingLookup {
        fn rename_version(&self) -> Result<u64, VfsError> {
            Ok(self.version.get())
        }
        fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
            Lookup.lookup(dir, name)
        }
        fn search(&self, dir: &Path) -> Result<(), VfsError> {
            Lookup.search(dir)
        }
        fn magic_link(&self, _: &Path) -> Option<Result<Path, VfsError>> {
            None
        }
        fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError> {
            if !self.fired.replace(true) {
                self.version.set(self.version.get() + 1);
            }
            Lookup.parent(dir)
        }
    }
    for pivot in [false, true] {
        let (ns, _, root) = setup();
        let source = dir(&root, b"source");
        let target = dir(&root, b"target");
        let mounted = ns.mount(&source, MemFs::new(DevId::TMPFS, "other-fs", false), 0).unwrap();
        let child = dir(&mounted, b"old");
        let lookup = RenamingLookup { version: Cell::new(0), fired: Cell::new(false) };
        if !pivot {
            ns.bind(&child, &child, false, &Lookup).unwrap();
        }
        let mut attempts = 0;
        crate::namespace::retry_mount_change(std::thread::yield_now, || {
            attempts += 1;
            if pivot {
                ns.pivot_root(&root, &mounted, &child, &lookup)
            } else {
                ns.bind(&mounted, &target, true, &lookup).map(drop)
            }
        })
        .unwrap();
        assert_eq!(attempts, 2);
    }
}

static RENAME_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn rename_version_refuses_overlapping_filesystem_mutations() {
    let _serial = RENAME_TEST.lock().unwrap();
    let before = crate::namespace::rename_version().unwrap();
    let first = crate::namespace::RenameGuard::begin();
    let second = crate::namespace::RenameGuard::begin();
    assert_eq!(crate::namespace::rename_version(), Err(VfsError::Again));
    drop(first);
    assert_eq!(crate::namespace::rename_version(), Err(VfsError::Again));
    drop(second);
    assert_ne!(crate::namespace::rename_version().unwrap(), before);
}

#[test]
fn dotdot_overmount_at_root_keeps_the_original_path() {
    let (ns, _, root) = setup();
    let (_, _, outside_root) = setup();
    let over = ns.mount(&root, MemFs::new(DevId::TMPFS, "over", false), 0).unwrap();
    assert_eq!(follow_dotdot(&over, &root, &Lookup).unwrap(), over);
    assert_eq!(follow_dotdot(&over, &outside_root, &Lookup).unwrap(), over);
    ns.umount(&over, 2).unwrap();
    assert_eq!(follow_dotdot(&over, &root, &Lookup).unwrap(), over);
}

#[test]
fn mount_flag_table_and_linux_ignored_flags_agree() {
    use crate::mount::*;
    for (policy, ms, name) in MOUNT_FLAGS {
        assert_eq!(policy_flags(ms), policy);
        assert!(!name.is_empty());
    }
    let ignored = MS_SILENT | MS_LAZYTIME | MS_I_VERSION | MS_POSIXACL | MS_KERNMOUNT | MS_INTERNAL;
    assert_eq!(normalize_mount_flags(MS_REC | MS_PRIVATE | ignored), Ok(MS_REC | MS_PRIVATE));
    assert_eq!(normalize_mount_flags(MS_REMOUNT | MS_BIND | MS_RDONLY | ignored), Ok(MS_REMOUNT | MS_BIND | MS_RDONLY));
    assert_eq!(normalize_mount_flags(MS_NOSYMFOLLOW), Err(VfsError::Inval));
    assert_eq!(normalize_mount_flags(1 << 63), Err(VfsError::Inval));
}

#[test]
fn pivot_refuses_a_covered_put_old() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"new");
    let new = ns.bind(&source, &source, false, &Lookup).unwrap();
    let old = dir(&new, b"old");
    ns.mount(&old, MemFs::new(DevId::TMPFS, "covered", false), 0).unwrap();
    assert_eq!(ns.pivot_root(&root, &new, &old, &Lookup), Err(VfsError::Busy));
    assert_eq!(ns.root().unwrap(), root);
}

#[test]
fn detached_bind_subtree_dotdot_and_rebind_restrictions() {
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let first_target = dir(&root, b"first");
    let second_target = dir(&root, b"second");
    let first = ns.bind(&source, &first_target, false, &Lookup).unwrap();
    ns.remount_bind(&first, MountPolicy::RDONLY | MountPolicy::NOSUID, false).unwrap();
    let second = ns.bind(&first, &second_target, false, &Lookup).unwrap();
    assert_eq!(second.mount().flags(), MountPolicy::RDONLY | MountPolicy::NOSUID);
    assert_eq!(ns.umount(&source, 0), Err(VfsError::Inval));
    ns.umount(&second, 2).unwrap();
    assert_eq!(follow_dotdot(&second, &root, &Lookup).unwrap(), second);
}

#[test]
fn deleted_path_uses_last_name_and_live_parent_in_its_bind() {
    use crate::namespace::resolve::{CachedLookup, compute_path_name};
    use crate::resolve::LookupStart;
    let (ns, fs, root) = setup();
    let tables = mounted_tables(fs);
    let parent = dir(&root, b"parent");
    let target = dir(&root, b"view");
    ns.bind(&root, &target, false, &Lookup).unwrap();
    parent.inode().create(b"before", crate::NewInode::root(0o700)).unwrap();
    let location = walk(&root, &root, b"view/parent/before");
    let held = crate::OpenGuard::try_from_path(&location).unwrap();
    let start = LookupStart::Path { root: &root, start: &root };
    crate::rename_at2(tables.as_ref(), start, b"parent/before", start, b"parent/after", RenameFlags::default())
        .unwrap();
    crate::unlink_at(tables.as_ref(), start, b"parent/after", false).unwrap();
    // Reuse both old file names: identity must be the held inode, not a new lookup.
    parent.inode().create(b"before", crate::NewInode::root(0o700)).unwrap();
    parent.inode().create(b"after", crate::NewInode::root(0o700)).unwrap();
    crate::rename_at2(tables.as_ref(), start, b"parent", start, b"moved", RenameFlags::default()).unwrap();
    let lookup = CachedLookup { caches: tables.as_ref(), real_access: false };
    assert_eq!(compute_path_name(&lookup, &root, &location).unwrap(), b"/view/moved/after (deleted)");
    assert!(Arc::ptr_eq(held.inode(), location.inode()));
}

#[test]
fn overwritten_open_path_retains_its_deleted_name() {
    use crate::namespace::resolve::{CachedLookup, compute_path_name};
    use crate::resolve::LookupStart;
    let (_ns, fs, root) = setup();
    let tables = mounted_tables(fs);
    root.inode().create(b"victim", crate::NewInode::root(0o700)).unwrap();
    root.inode().create(b"replacement", crate::NewInode::root(0o700)).unwrap();
    let location = walk(&root, &root, b"victim");
    let _held = crate::OpenGuard::try_from_path(&location).unwrap();
    let start = LookupStart::Path { root: &root, start: &root };
    crate::rename_at2(tables.as_ref(), start, b"replacement", start, b"victim", RenameFlags::default()).unwrap();
    let lookup = CachedLookup { caches: tables.as_ref(), real_access: false };
    assert_eq!(compute_path_name(&lookup, &root, &location).unwrap(), b"/victim (deleted)");
}

#[test]
fn mount_listing_uses_target_root_mount_order_flags_and_escaped_names() {
    let (ns, _, root) = setup();
    let hidden = dir(&root, b"hidden");
    let boxdir = dir(&root, b"box");
    let jail = ns.bind(&boxdir, &boxdir, false, &Lookup).unwrap();
    let point = dir(&jail, b"a b\t\\\n");
    let source = dir(&root, b"source");
    let bound = ns.bind(&source, &point, false, &Lookup).unwrap();
    ns.remount_bind(&bound, MountPolicy::RDONLY | MountPolicy::NOSUID | MountPolicy::NODEV, false).unwrap();
    ns.bind(&hidden, &hidden, false, &Lookup).unwrap();
    let text = String::from_utf8(crate::procfs::format_namespace_mounts(&Lookup, &ns, &jail, true).unwrap()).unwrap();
    let rows: Vec<_> = text.lines().collect();
    assert_eq!(rows.len(), 2);
    assert!(rows[0].starts_with(&alloc::format!("{} ", jail.mount().id().get())));
    assert!(rows[0].contains(" /box / rw - root none rw"));
    assert!(rows[1].starts_with(&alloc::format!("{} ", bound.mount().id().get())));
    assert!(rows[1].contains(" /source /a\\040b\\011\\134\\012 ro,nosuid,nodev - root none rw"));
    let mounts =
        String::from_utf8(crate::procfs::format_namespace_mounts(&Lookup, &ns, &jail, false).unwrap()).unwrap();
    assert_eq!(mounts, "root / root rw 0 0\nroot /a\\040b\\011\\134\\012 root ro,nosuid,nodev 0 0\n");
}

#[test]
fn bind_waits_for_active_rename_without_spending_retries() {
    let _serial = RENAME_TEST.lock().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let _rename = crate::namespace::RenameGuard::begin();
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        for _ in 0..4 {
            std::thread::yield_now();
        }
    });
    ready_rx.recv().unwrap();
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"target");
    let mut waits = 0;
    let mut attempts = 0;
    let result = crate::namespace::retry_mount_change(
        || {
            waits += 1;
            if waits == 32 {
                release_tx.send(()).unwrap();
            }
            std::thread::yield_now();
        },
        || {
            attempts += 1;
            ns.bind(&source, &target, false, &Lookup)
        },
    );
    let _ = release_tx.send(());
    worker.join().unwrap();
    assert!(waits >= 32);
    assert_eq!(attempts, 1);
    assert_eq!(follow_mounts(&target), result.unwrap());
}

#[test]
fn dotdot_follows_mount_stacked_on_parent_directory() {
    let (ns, _, root) = setup();
    let a = dir(&root, b"a");
    let b = dir(&a, b"b");
    let over = ns.mount(&a, MemFs::new(DevId::TMPFS, "over", false), 0).unwrap();
    assert_eq!(follow_dotdot(&b, &root, &Lookup).unwrap(), over);
}

#[test]
fn mountinfo_distinguishes_readonly_bind_from_writable_filesystem() {
    let (ns, _, root) = setup();
    let target = dir(&root, b"readonly");
    let bind = ns.bind(&root, &target, false, &Lookup).unwrap();
    ns.remount_bind(&bind, MountPolicy::RDONLY, false).unwrap();
    let text = crate::procfs::format_namespace_mounts(&Lookup, &ns, &root, true).unwrap();
    let text = core::str::from_utf8(&text).unwrap();
    assert!(text.lines().any(|line| line.contains(" /readonly ro - root none rw")), "{text}");
}

#[test]
fn bind_rejects_directory_file_type_mismatches() {
    let (ns, _, root) = setup();
    let directory = dir(&root, b"directory");
    root.inode().create(b"file", crate::NewInode::root(0o644)).unwrap();
    let file = walk(&root, &root, b"file");
    assert!(matches!(ns.bind(&directory, &file, false, &Lookup), Err(VfsError::NotDir)));
    assert!(matches!(ns.bind(&file, &directory, false, &Lookup), Err(VfsError::NotDir)));
}

#[test]
fn path_name_stops_at_plain_directory_root_before_mount_root() {
    use crate::namespace::resolve::{compute_cwd_path, compute_path_name, compute_path_name_beneath};
    let (_ns, _, root) = setup();
    let jail = dir(&root, b"jail");
    let bin = dir(&jail, b"bin");
    bin.inode().create(b"app", crate::NewInode::root(0o755)).unwrap();
    let app = walk(&root, &root, b"/jail/bin/app");
    let outside = dir(&root, b"outside");
    assert!(!jail.is_mount_root());
    assert_eq!(compute_path_name(&Lookup, &jail, &app).unwrap(), b"/bin/app");
    assert_eq!(compute_path_name(&Lookup, &root, &app).unwrap(), b"/jail/bin/app");
    assert_eq!(compute_path_name(&Lookup, &outside, &app).unwrap(), b"/jail/bin/app");
    assert_eq!(compute_path_name(&Lookup, &jail, &bin).unwrap(), b"/bin");
    assert_eq!(compute_path_name(&Lookup, &jail, &jail).unwrap(), b"/");
    assert_eq!(compute_cwd_path(&Lookup, &jail, &bin).unwrap(), b"/bin");
    assert_eq!(compute_cwd_path(&Lookup, &outside, &bin), Err(VfsError::NoEnt));
    assert_eq!(compute_path_name_beneath(&Lookup, &outside, &app), Err(VfsError::NoEnt));
}

#[test]
fn path_name_crosses_submounts_to_bind_root_by_mount_and_inode() {
    use crate::namespace::resolve::{compute_cwd_path, compute_path_name};
    let (ns, _, root) = setup();
    let source = dir(&root, b"source");
    let target = dir(&root, b"jail");
    let jail = ns.bind(&source, &target, false, &Lookup).unwrap();
    let point = dir(&jail, b"sub");
    let sub = ns.mount(&point, MemFs::new(DevId::TMPFS, "sub", false), 0).unwrap();
    let bin = dir(&sub, b"bin");
    bin.inode().create(b"app", crate::NewInode::root(0o755)).unwrap();
    let app = walk(&root, &root, b"/jail/sub/bin/app");
    assert_eq!(compute_path_name(&Lookup, &jail, &app).unwrap(), b"/sub/bin/app");
    assert_eq!(compute_path_name(&Lookup, &root, &app).unwrap(), b"/jail/sub/bin/app");
    // The same inode in another mount is not the reader's boundary.
    assert_eq!(source.inode().ino(), jail.inode().ino());
    assert_eq!(compute_path_name(&Lookup, &source, &app).unwrap(), b"/jail/sub/bin/app");
    assert_eq!(compute_cwd_path(&Lookup, &jail, &bin).unwrap(), b"/sub/bin");
    assert_eq!(compute_cwd_path(&Lookup, &source, &bin), Err(VfsError::NoEnt));
    ns.umount(&sub, crate::mount::MNT_DETACH).unwrap();
    assert_eq!(compute_path_name(&Lookup, &jail, &app), Err(VfsError::NoEnt));
}
