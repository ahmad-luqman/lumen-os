//! Mount identities and private namespace trees (#656).
//!
//! Tree probes clone references under Lock 9 and release it before inode calls.
//! Mutations return removed references out of the guard's scope. Filesystems
//! remain shared across bind mounts and namespace copies; policy and topology do
//! not. The kernel boot mount adapter uses this tree as its only topology.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::mount::{MountPolicy, MountWriter};
use crate::{FileSystem, Ino, InodeType, LockFamily, VfsError, VfsInode, VfsLock};

pub mod resolve;

static NEXT_MOUNT: AtomicU64 = AtomicU64::new(1);
static NEXT_NAMESPACE: AtomicU64 = AtomicU64::new(1);

fn unique_id(next: &AtomicU64) -> Result<u64, VfsError> {
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1)).map_err(|_| VfsError::Overflow)
}

/// Globally unique mount identity, never reused, including after detachment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MountId(u64);
impl MountId {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Erases only the lock implementation, so Path is independent of LockFamily.
/// Each probe releases its tree guard before returning references to its caller.
trait MountOwner: Send + Sync {
    fn parent(&self, id: MountId) -> Option<Path>;
    fn child(&self, id: MountId, ino: Ino) -> Option<Path>;
}

/// One filesystem view. Its root may be a bound subtree, and its flags and
/// writer count belong only to this mount. Parent links belong to MountTree.
pub struct Mount {
    id: MountId,
    fs: Arc<dyn FileSystem>,
    root: crate::OpenGuard,
    fs_root: Ino,
    policy: Arc<MountPolicy>,
    ns: Weak<dyn MountOwner>,
}

impl Mount {
    fn new(
        fs: Arc<dyn FileSystem>,
        root: Arc<dyn VfsInode>,
        fs_root: Ino,
        flags: u64,
        ns: Weak<dyn MountOwner>,
    ) -> Result<Arc<Self>, VfsError> {
        let policy = Arc::new(MountPolicy::default());
        policy.set_flags(flags)?;
        let root = crate::OpenGuard::try_new(root)?;
        Ok(Arc::new(Self { id: MountId(unique_id(&NEXT_MOUNT)?), fs, root, fs_root, policy, ns }))
    }

    pub fn id(&self) -> MountId {
        self.id
    }

    pub fn filesystem(&self) -> &Arc<dyn FileSystem> {
        &self.fs
    }

    pub fn root_ino(&self) -> Ino {
        self.root.inode().ino()
    }

    pub(crate) fn policy(&self) -> &Arc<MountPolicy> {
        &self.policy
    }

    pub fn flags(&self) -> u64 {
        self.policy.flags()
    }

    /// Includes a filesystem's errors=remount-ro state; call outside tree locks.
    pub fn readonly(&self) -> bool {
        self.flags() & MountPolicy::RDONLY != 0 || self.fs.read_only()
    }

    /// Pins this mount as well as its writable policy until the description or
    /// writable mapping releases it (Linux v6.12 fs/namespace.c:mnt_want_write).
    pub fn writer(self: &Arc<Self>) -> Result<MountWriteGuard, VfsError> {
        if self.fs.read_only() {
            return Err(VfsError::RoFs);
        }
        Ok(MountWriteGuard { mount: self.clone(), writer: self.policy.writer()? })
    }

    /// Recover a location for inode-only boot clients on a filesystem-root
    /// mount. Subtree mounts require actual path resolution and are refused.
    pub fn filesystem_path(self: &Arc<Self>, inode: Arc<dyn VfsInode>) -> Result<Path, VfsError> {
        if self.root_ino() != self.fs_root || inode.dev_id() != self.fs.dev_id() {
            return Err(VfsError::Inval);
        }
        Ok(Path { mnt: self.clone(), inode })
    }

    fn root_path(self: &Arc<Self>) -> Path {
        Path { mnt: self.clone(), inode: self.root.inode().clone() }
    }
}

/// A write reference keeps a detached mount alive and excludes read-only remounts.
#[derive(Clone)]
pub struct MountWriteGuard {
    mount: Arc<Mount>,
    writer: MountWriter,
}
impl MountWriteGuard {
    pub fn mount(&self) -> &Arc<Mount> {
        &self.mount
    }

    /// Clone the policy reference for a mapping while retaining mount identity.
    pub fn clone_for_mapping(&self) -> Self {
        Self { mount: self.mount.clone(), writer: self.writer.clone() }
    }
}

/// A mount and an inode resolved beneath its root. Fields are private so an
/// inode from another mount cannot silently acquire this mount's policy.
/// A later rename can disconnect a bind path; follow_dotdot rechecks ancestry.
#[derive(Clone)]
pub struct Path {
    pub(crate) mnt: Arc<Mount>,
    pub(crate) inode: Arc<dyn VfsInode>,
}
impl Path {
    pub fn mount(&self) -> &Arc<Mount> {
        &self.mnt
    }

    pub fn inode(&self) -> &Arc<dyn VfsInode> {
        &self.inode
    }

    /// Check mount policy before mutating this inode, preserving procfs's
    /// virtual-control and special-file exceptions (Linux fs/open.c).
    pub fn check_write(&self, allow_special: bool) -> Result<(), VfsError> {
        let policy = self.inode.write_policy();
        let skip = policy == crate::WritePolicy::SkipRoMount || (allow_special && self.inode.inode_type().is_special());
        if !skip && self.mnt.readonly() {
            return Err(VfsError::RoFs);
        }
        if policy == crate::WritePolicy::Immutable {
            return Err(VfsError::Perm);
        }
        Ok(())
    }

    pub fn is_mount_root(&self) -> bool {
        self.inode.ino() == self.mnt.root_ino()
    }

    /// Linux v6.12 fs/namei.c:do_linkat/do_renameat2 compare mounts, even when
    /// both views have the same superblock. Call after earlier errno checks.
    pub fn same_mount(&self, other: &Self) -> Result<(), VfsError> {
        if self.mnt.id == other.mnt.id { Ok(()) } else { Err(VfsError::XDev) }
    }
}
impl PartialEq for Path {
    fn eq(&self, other: &Self) -> bool {
        self.mnt.id == other.mnt.id && self.inode.ino() == other.inode.ino()
    }
}
impl Eq for Path {}
impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Path").field("mount", &self.mnt.id).field("ino", &self.inode.ino()).finish()
    }
}

#[derive(Clone)]
struct MountEntry {
    mount: Arc<Mount>,
    parent: Option<(MountId, Arc<dyn VfsInode>)>,
}

/// Private topology indexed by mount identity, never by filesystem device.
/// No method invokes I/O or drops its last inode/filesystem/mount reference.
#[derive(Default)]
pub struct MountTree {
    root: Option<MountId>,
    mounts: BTreeMap<MountId, MountEntry>,
    children: BTreeMap<(MountId, Ino), MountId>,
    generation: u64,
}
impl MountTree {
    fn contains(&self, path: &Path) -> bool {
        self.mounts.contains_key(&path.mnt.id)
    }

    fn parent(&self, id: MountId) -> Option<Path> {
        let (id, inode) = self.mounts.get(&id)?.parent.as_ref()?;
        Some(Path { mnt: self.mounts.get(id)?.mount.clone(), inode: inode.clone() })
    }

    fn child(&self, id: MountId, ino: Ino) -> Option<Path> {
        self.mounts.get(self.children.get(&(id, ino))?).map(|entry| entry.mount.root_path())
    }

    fn topmost(&self, path: &Path) -> Path {
        let mut path = path.clone();
        while let Some(child) = self.child(path.mnt.id, path.inode.ino()) {
            path = child;
        }
        path
    }

    fn attach(&mut self, mount: &Arc<Mount>, target: &Path) {
        let previous = self.children.insert((target.mnt.id, target.inode.ino()), mount.id);
        assert!(previous.is_none(), "attachment target must be topmost");
        let previous = self
            .mounts
            .insert(mount.id, MountEntry { mount: mount.clone(), parent: Some((target.mnt.id, target.inode.clone())) });
        assert!(previous.is_none(), "a mount is attached only once");
        self.generation += 1;
    }

    fn descendant(&self, mut id: MountId, ancestor: MountId) -> bool {
        loop {
            if id == ancestor {
                return true;
            }
            let Some((parent, _)) = self.mounts.get(&id).and_then(|m| m.parent.as_ref()) else {
                return false;
            };
            id = *parent;
        }
    }

    fn snapshot(&self) -> Self {
        Self {
            root: self.root,
            mounts: self.mounts.clone(),
            children: self.children.clone(),
            generation: self.generation,
        }
    }
}

/// A private mount tree. Kernel callers use their sleeping Lock-9 family;
/// Path erases that choice through the mount's weak owner reference.
/// Last namespace and Path references must be dropped outside all spinlocks.
pub struct MntNamespace<F: LockFamily> {
    id: u64,
    tree: F::Lock<MountTree>,
}

impl<F: LockFamily + 'static> MountOwner for MntNamespace<F>
where
    F::Lock<MountTree>: Send + Sync,
{
    fn parent(&self, id: MountId) -> Option<Path> {
        self.tree.lock().parent(id)
    }
    fn child(&self, id: MountId, ino: Ino) -> Option<Path> {
        self.tree.lock().child(id, ino)
    }
}

/// A copied namespace and the caller's root/cwd translated to its new mounts.
pub struct NamespaceCopy<F: LockFamily> {
    pub namespace: Arc<MntNamespace<F>>,
    pub root: Path,
    pub cwd: Path,
}

impl<F: LockFamily + 'static> MntNamespace<F>
where
    F::Lock<MountTree>: Send + Sync,
{
    fn empty() -> Result<Arc<Self>, VfsError> {
        Ok(Arc::new(Self { id: unique_id(&NEXT_NAMESPACE)?, tree: F::Lock::new(MountTree::default()) }))
    }

    fn owner(self: &Arc<Self>) -> Weak<dyn MountOwner> {
        let owner: Arc<dyn MountOwner> = self.clone();
        Arc::downgrade(&owner)
    }

    pub fn new(fs: Arc<dyn FileSystem>, flags: u64) -> Result<Arc<Self>, VfsError> {
        let root = fs.root_inode();
        let ino = root.ino();
        let ns = Self::empty()?;
        let mount = Mount::new(fs, root, ino, flags, ns.owner())?;
        {
            let mut tree = ns.tree.lock();
            tree.root = Some(mount.id);
            tree.mounts.insert(mount.id, MountEntry { mount: mount.clone(), parent: None });
        }
        Ok(ns)
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn root(&self) -> Result<Path, VfsError> {
        let tree = self.tree.lock();
        tree.mounts.get(&tree.root.ok_or(VfsError::NoEnt)?).map(|m| m.mount.root_path()).ok_or(VfsError::NoEnt)
    }

    /// Reject detached or foreign mount targets (v6.12 fs/namespace.c:check_mnt).
    pub fn check_mnt(&self, path: &Path) -> Result<(), VfsError> {
        if self.tree.lock().contains(path) { Ok(()) } else { Err(VfsError::Inval) }
    }

    /// Stable references for procfs/sync; format paths and query filesystems
    /// after this returns. Snapshots are references and can make umount busy.
    pub fn mounts(&self) -> Vec<(Path, Option<Path>)> {
        let tree = self.tree.lock();
        tree.mounts.values().map(|entry| (entry.mount.root_path(), tree.parent(entry.mount.id))).collect()
    }

    /// Attach a fresh filesystem instance, stacking on the topmost mount at
    /// target. FileSystem callbacks happen before taking the tree lock.
    pub fn mount(self: &Arc<Self>, target: &Path, fs: Arc<dyn FileSystem>, flags: u64) -> Result<Path, VfsError> {
        if target.inode.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        let root = fs.root_inode();
        let ino = root.ino();
        let mount = Mount::new(fs, root, ino, flags, self.owner())?;
        {
            let mut tree = self.tree.lock();
            if !tree.contains(target) {
                return Err(VfsError::Inval);
            }
            let target = tree.topmost(target);
            tree.attach(&mount, &target);
        }
        Ok(mount.root_path())
    }

    /// Copy a subtree view and, with recurse, its submounts. The source tree is
    /// snapshotted before copying so a recursive bind onto itself is finite.
    /// The caller serializes directory renames while checking ancestry, as
    /// required by PathLookup's ancestry contract.
    pub fn bind(
        self: &Arc<Self>,
        source: &Path,
        target: &Path,
        recurse: bool,
        lookup: &dyn resolve::PathLookup,
    ) -> Result<Path, VfsError> {
        if (source.inode.inode_type() == InodeType::Dir) != (target.inode.inode_type() == InodeType::Dir) {
            return Err(VfsError::NotDir);
        }
        let snapshot = self.tree.lock().snapshot();
        if !snapshot.contains(source) || !snapshot.contains(target) {
            return Err(VfsError::Inval);
        }
        let mount = Mount::new(
            source.mnt.fs.clone(),
            source.inode.clone(),
            source.mnt.fs_root,
            source.mnt.flags(),
            self.owner(),
        )?;
        let mut copies = BTreeMap::new();
        copies.insert(source.mnt.id, mount.clone());
        if recurse {
            for (&id, entry) in &snapshot.mounts {
                if id != source.mnt.id
                    && snapshot.descendant(id, source.mnt.id)
                    && resolve::is_under(&entry.mount.root_path(), source, lookup, &|id| snapshot.parent(id))?
                {
                    copies.insert(
                        id,
                        Mount::new(
                            entry.mount.fs.clone(),
                            entry.mount.root.inode().clone(),
                            entry.mount.fs_root,
                            entry.mount.flags(),
                            self.owner(),
                        )?,
                    );
                }
            }
        }
        {
            let mut tree = self.tree.lock();
            if tree.generation != snapshot.generation {
                return Err(VfsError::Again);
            }
            let target = tree.topmost(target);
            tree.attach(&mount, &target);
            // All copies and mountpoints remain held outside the guard; even
            // a failed preparation cannot destroy an instance under Lock 9.
            for (&old_id, copy) in &copies {
                if old_id == source.mnt.id {
                    continue;
                }
                let (parent, inode) = snapshot.mounts[&old_id].parent.as_ref().expect("submount parent");
                let parent = Path { mnt: copies[parent].clone(), inode: inode.clone() };
                tree.attach(copy, &parent);
            }
        }
        Ok(mount.root_path())
    }

    /// Replace restrictions on one mount. Unspecified atime policy is kept,
    /// other restrictions are replaced, per v6.12 do_reconfigure_mnt/path_mount.
    pub fn remount_bind(&self, target: &Path, flags: u64, atime_specified: bool) -> Result<(), VfsError> {
        let tree = self.tree.lock();
        if !tree.contains(target) || !target.is_mount_root() {
            return Err(VfsError::Inval);
        }
        let flags = if atime_specified { flags } else { flags | (target.mnt.flags() & MountPolicy::NOATIME) };
        target.mnt.policy.set_flags(flags)
    }

    /// Every mount is private; MS_PRIVATE is valid only on a mount root.
    pub fn make_private(&self, target: &Path) -> Result<(), VfsError> {
        self.check_mnt(target)?;
        if target.is_mount_root() { Ok(()) } else { Err(VfsError::Inval) }
    }

    /// Linux v6.12 copy_mnt_ns: new mount identities and policies over shared
    /// filesystems, remapping only root/cwd mounts that occur in the source.
    pub fn copy_mnt_ns(&self, root: &Path, cwd: &Path) -> Result<NamespaceCopy<F>, VfsError> {
        let snapshot = self.tree.lock().snapshot();
        let ns = Self::empty()?;
        let mut copies = BTreeMap::new();
        for (&id, entry) in &snapshot.mounts {
            copies.insert(
                id,
                Mount::new(
                    entry.mount.fs.clone(),
                    entry.mount.root.inode().clone(),
                    entry.mount.fs_root,
                    entry.mount.flags(),
                    ns.owner(),
                )?,
            );
        }
        // Build unpublished topology with no destination guard at all.
        let mut tree = MountTree { root: snapshot.root.map(|id| copies[&id].id), ..MountTree::default() };
        for (&id, entry) in &snapshot.mounts {
            let mount = copies[&id].clone();
            let parent = entry.parent.as_ref().map(|(id, inode)| (copies[id].id, inode.clone()));
            if let Some((id, inode)) = &parent {
                tree.children.insert((*id, inode.ino()), mount.id);
            }
            tree.mounts.insert(mount.id, MountEntry { mount, parent });
        }
        let empty = core::mem::replace(&mut *ns.tree.lock(), tree);
        drop(empty);
        let remap = |path: &Path| Path {
            mnt: copies.get(&path.mnt.id).unwrap_or(&path.mnt).clone(),
            inode: path.inode.clone(),
        };
        Ok(NamespaceCopy { namespace: ns, root: remap(root), cwd: remap(cwd) })
    }

    /// Detach with Linux's two-reference allowance (tree + syscall path).
    /// Other paths, writers and submounts make a plain umount busy. MNT_FORCE
    /// adds no behavior for these filesystems; EXPIRE/unknown bits are refused.
    /// UMOUNT_NOFOLLOW must also be applied by the caller during resolution.
    pub fn umount(&self, target: &Path, flags: u32) -> Result<(), VfsError> {
        const FORCE: u32 = 1;
        const DETACH: u32 = 2;
        const NOFOLLOW: u32 = 8;
        if flags & !(FORCE | DETACH | NOFOLLOW) != 0 {
            return Err(VfsError::Inval);
        }
        let mut removed = Vec::new();
        {
            let mut tree = self.tree.lock();
            if !tree.contains(target) || !target.is_mount_root() {
                return Err(VfsError::Inval);
            }
            let ids: BTreeSet<_> =
                tree.mounts.keys().copied().filter(|id| tree.descendant(*id, target.mnt.id)).collect();
            if flags & DETACH == 0 && (ids.len() != 1 || Arc::strong_count(&target.mnt) > 2) {
                return Err(VfsError::Busy);
            }
            for id in ids {
                let entry = tree.mounts.remove(&id).expect("selected mount");
                if let Some((parent, inode)) = &entry.parent {
                    tree.children.remove(&(*parent, inode.ino()));
                }
                if tree.root == Some(id) {
                    tree.root = None;
                }
                removed.push(entry);
            }
            tree.generation += 1;
        }
        drop(removed);
        Ok(())
    }

    /// Validate and pivot in Linux v6.12 fs/namespace.c:pivot_root errno order.
    /// The caller resolves directory paths after checking CAP_SYS_ADMIN, and
    /// serializes directory renames while this method checks ancestry. A changed
    /// mount snapshot returns EAGAIN without mutation, for the caller to retry.
    /// The returned old/new roots drive chroot_fs_refs after releasing Lock 9.
    pub fn pivot_root(
        &self,
        root: &Path,
        new: &Path,
        put_old: &Path,
        lookup: &dyn resolve::PathLookup,
    ) -> Result<(Path, Path), VfsError> {
        let snapshot = self.tree.lock().snapshot();
        if !snapshot.contains(root) || !snapshot.contains(new) || !snapshot.contains(put_old) {
            return Err(VfsError::Inval);
        }
        if new.inode.inode_type() != InodeType::Dir || put_old.inode.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        if new.inode.is_detached() || new.inode.stat()?.nlink == 0 {
            return Err(VfsError::NoEnt);
        }
        if new.mnt.id == root.mnt.id || put_old.mnt.id == root.mnt.id {
            return Err(VfsError::Busy);
        }
        if !root.is_mount_root() || snapshot.mounts[&new.mnt.id].parent.is_none() || !new.is_mount_root() {
            return Err(VfsError::Inval);
        }
        if !resolve::is_under(put_old, new, lookup, &|id| snapshot.parent(id))?
            || !resolve::is_under(new, root, lookup, &|id| snapshot.parent(id))?
        {
            return Err(VfsError::Inval);
        }
        let mut released = Vec::new();
        {
            let mut tree = self.tree.lock();
            if tree.generation != snapshot.generation {
                return Err(VfsError::Again);
            }
            // The destination must have been resolved to its topmost mount.
            if tree.children.contains_key(&(put_old.mnt.id, put_old.inode.ino())) {
                return Err(VfsError::Busy);
            }
            let new_parent = tree.mounts.get_mut(&new.mnt.id).unwrap().parent.take().unwrap();
            tree.children.remove(&(new_parent.0, new_parent.1.ino()));
            released.push(new_parent);
            let old_parent = tree.mounts.get_mut(&root.mnt.id).unwrap().parent.take();
            if let Some((parent, inode)) = &old_parent {
                tree.children.insert((*parent, inode.ino()), new.mnt.id);
            } else {
                tree.root = Some(new.mnt.id);
            }
            tree.mounts.get_mut(&new.mnt.id).unwrap().parent = old_parent;
            tree.mounts.get_mut(&root.mnt.id).unwrap().parent = Some((put_old.mnt.id, put_old.inode.clone()));
            tree.children.insert((put_old.mnt.id, put_old.inode.ino()), root.mnt.id);
            tree.generation += 1;
        }
        drop(released);
        Ok((root.clone(), new.clone()))
    }
}
