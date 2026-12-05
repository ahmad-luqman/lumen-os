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
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::mount::{MountPolicy, MountWriter};
use crate::{FileSystem, Ino, InodeType, LockFamily, VfsError, VfsInode, VfsLock};

pub mod resolve;

static NEXT_MOUNT: AtomicU64 = AtomicU64::new(1);

fn unique_id(next: &AtomicU64) -> Result<u64, VfsError> {
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1)).map_err(|_| VfsError::Overflow)
}

static RENAME_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static RENAME_VERSION: AtomicU64 = AtomicU64::new(0);

/// Bracket every filesystem rename, including raw kernel callers. Concurrent
/// renames are allowed; ancestry validation refuses any overlapping mutation.
pub struct RenameGuard(());
impl RenameGuard {
    pub fn begin() -> Self {
        RENAME_ACTIVE.fetch_add(1, Ordering::SeqCst);
        RENAME_VERSION.fetch_add(1, Ordering::SeqCst);
        Self(())
    }
}
impl Drop for RenameGuard {
    fn drop(&mut self) {
        // Advance at completion too: a validator which sampled during a
        // rename must never accept that sample after the mutation finishes.
        RENAME_VERSION.fetch_add(1, Ordering::SeqCst);
        RENAME_ACTIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Atomic-only validation, callable under the mount-tree lock. Begin/end
/// versions detect renames in every filesystem, not just the source mount.
pub fn rename_version() -> Result<u64, VfsError> {
    if RENAME_ACTIVE.load(Ordering::SeqCst) != 0 {
        return Err(VfsError::Again);
    }
    let version = RENAME_VERSION.load(Ordering::SeqCst);
    // Keep the conservative sandwich: reject a rename which began between
    // the first active load and the version load, without traversing ancestry.
    // The end bump also protects such a sample at the later commit check.
    if RENAME_ACTIVE.load(Ordering::SeqCst) != 0 {
        return Err(VfsError::Again);
    }
    Ok(version)
}

/// Namespace mutation retry used by Linux mount/pivot_root. Generation
/// conflicts are internal; persistent contention answers EBUSY, never EAGAIN.
pub fn retry_mount_change<T>(
    mut wait: impl FnMut(),
    mut change: impl FnMut() -> Result<T, VfsError>,
) -> Result<T, VfsError> {
    let mut conflicts = 0;
    while conflicts < 16 {
        while RENAME_ACTIVE.load(Ordering::SeqCst) != 0 {
            wait();
        }
        match change() {
            Err(VfsError::Again) => {
                // An in-flight rename is a wait, not a failed validation attempt.
                if RENAME_ACTIVE.load(Ordering::SeqCst) == 0 {
                    conflicts += 1;
                }
            }
            result => return result,
        }
    }
    Err(VfsError::Busy)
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
    fn root(&self) -> Result<Path, VfsError>;
    fn parent(&self, id: MountId) -> Option<Path>;
    fn child(&self, id: MountId, ino: Ino) -> Option<Path>;
}

/// One filesystem view. Its root may be a bound subtree, and its flags and
/// writer count belong only to this mount. Parent links belong to MountTree.
/// A last mount reference takes the dentry then inode cache locks: it must not
/// drop under a SpinLock, a cache/tree lock, or with blocking disabled.
pub struct Mount {
    id: MountId,
    fs: Arc<dyn FileSystem>,
    root: crate::OpenGuard,
    fs_root: Ino,
    policy: Arc<MountPolicy>,
    ns: Weak<dyn MountOwner>,
    on_drop: fn(crate::DevId),
    users: AtomicUsize,
}

impl Mount {
    fn new<F: LockFamily>(
        fs: Arc<dyn FileSystem>,
        root: Arc<dyn VfsInode>,
        fs_root: Ino,
        flags: u64,
        ns: Weak<dyn MountOwner>,
    ) -> Result<Arc<Self>, VfsError> {
        let policy = Arc::new(MountPolicy::default());
        policy.set_flags(flags)?;
        let root = crate::OpenGuard::try_new(root)?;
        let id = MountId(unique_id(&NEXT_MOUNT)?);
        F::mount_created(fs.dev_id());
        Ok(Arc::new(Self { id, fs, root, fs_root, policy, ns, on_drop: F::mount_dropped, users: AtomicUsize::new(0) }))
    }

    /// Copy policy and root into a new namespace, retaining the filesystem.
    fn copy_into<F: LockFamily>(&self, owner: Weak<dyn MountOwner>) -> Result<Arc<Self>, VfsError> {
        Self::new::<F>(self.fs.clone(), self.root.inode().clone(), self.fs_root, self.flags(), owner)
    }

    /// A real mount holder. Topology snapshots and pathname temporaries do
    /// not charge this count (Linux fs/namespace.c:mnt_get_count).
    pub fn pin(self: &Arc<Self>) -> MountUse {
        self.users.fetch_add(1, Ordering::AcqRel);
        MountUse(self.clone())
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

    pub fn noexec(&self) -> bool {
        self.flags() & MountPolicy::NOEXEC != 0
    }

    /// Includes a filesystem's errors=remount-ro state; call outside tree locks.
    pub fn readonly(&self) -> bool {
        self.flags() & MountPolicy::RDONLY != 0 || self.fs.read_only()
    }

    /// Pins this mount as well as its writable policy until the description or
    /// writable mapping releases it (Linux v6.12 fs/namespace.c:mnt_want_write).
    #[cfg(test)]
    pub fn writer(self: &Arc<Self>) -> Result<MountWriteGuard, VfsError> {
        self.root_path().want_write(false)?.ok_or(VfsError::Perm)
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

impl Drop for Mount {
    fn drop(&mut self) {
        (self.on_drop)(self.fs.dev_id());
    }
}

/// A counted mount user, distinct from an uncounted topology snapshot.
/// A last mount reference must not drop under a SpinLock, a cache/tree lock,
/// or with blocking disabled: it takes the dentry then inode cache locks.
pub struct MountUse(Arc<Mount>);
impl MountUse {
    pub fn mount(&self) -> &Arc<Mount> {
        &self.0
    }
}
impl Clone for MountUse {
    fn clone(&self) -> Self {
        self.0.pin()
    }
}
impl Drop for MountUse {
    fn drop(&mut self) {
        self.0.users.fetch_sub(1, Ordering::Release);
    }
}

/// A write reference keeps a detached mount alive and excludes read-only remounts.
#[derive(Clone)]
pub struct MountWriteGuard {
    _mount: Option<MountUse>,
    _writer: MountWriter,
}
impl MountWriteGuard {
    /// Legacy inode-only fixtures have policy but no namespace mount.
    pub(crate) fn from_policy(writer: MountWriter) -> Self {
        Self { _mount: None, _writer: writer }
    }
}

/// A mount and an inode resolved beneath its root. Fields are private so an
/// inode from another mount cannot silently acquire this mount's policy.
/// A later rename can disconnect a bind path; follow_dotdot rechecks ancestry.
/// A last mount reference must not drop under a SpinLock, a cache/tree lock,
/// or with blocking disabled: mount retirement takes the cache locks.
#[derive(Clone)]
pub struct Path {
    pub(crate) mnt: Arc<Mount>,
    pub(crate) inode: Arc<dyn VfsInode>,
}
impl Path {
    /// The root of this path's own namespace, including foreign magic-link targets.
    pub fn namespace_root(&self) -> Result<Path, VfsError> {
        self.mnt.ns.upgrade().ok_or(VfsError::NoEnt)?.root()
    }

    pub fn mount(&self) -> &Arc<Mount> {
        &self.mnt
    }

    /// The attachment point in this mount's own namespace, if still attached.
    pub fn mountpoint(&self) -> Option<Path> {
        self.mnt.ns.upgrade().and_then(|ns| ns.parent(self.mnt.id))
    }

    pub fn inode(&self) -> &Arc<dyn VfsInode> {
        &self.inode
    }

    pub fn want_write(&self, allow_special: bool) -> Result<Option<MountWriteGuard>, VfsError> {
        if !crate::resolve::write_gate(self.inode.as_ref(), self.mnt.readonly(), allow_special)? {
            return Ok(None);
        }
        Ok(Some(MountWriteGuard { _mount: Some(self.mnt.pin()), _writer: self.mnt.policy.writer()? }))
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
#[derive(Clone, Default)]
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
    fn root(&self) -> Result<Path, VfsError> {
        MntNamespace::root(self)
    }
    fn parent(&self, id: MountId) -> Option<Path> {
        self.tree.lock().parent(id)
    }
    fn child(&self, id: MountId, ino: Ino) -> Option<Path> {
        self.tree.lock().child(id, ino)
    }
}

/// Pre-allocated scratch storage for [`MntNamespace::detach_stale_mounts_with`]
/// so detaching stale mounts after a live `undo` commit point allocates nothing
/// and retains retired mount references until the caller drops the scratch
/// strictly outside Lock 9 and after the post-commit window (M11 N2, #658).
pub struct StaleDetachScratch {
    roots: Vec<MountId>,
    ids: Vec<MountId>,
    removed: Vec<MountEntry>,
}

impl StaleDetachScratch {
    /// Fallibly reserve room for detaching up to `max_mounts` mounts in a
    /// single namespace (and retaining up to `max_mounts` removed mounts).
    pub fn try_with_capacity(max_mounts: usize) -> Result<Self, VfsError> {
        Self::try_with_capacities(max_mounts, max_mounts)
    }

    /// Fallibly reserve room for `max_per_ns` mounts per namespace and
    /// `total_removed` retired mounts accumulated across all namespaces until
    /// this scratch is dropped after step 8.
    pub fn try_with_capacities(max_per_ns: usize, total_removed: usize) -> Result<Self, VfsError> {
        let mut roots = Vec::new();
        let mut ids = Vec::new();
        let mut removed = Vec::new();
        roots.try_reserve_exact(max_per_ns).map_err(|_| VfsError::NoMem)?;
        ids.try_reserve_exact(max_per_ns).map_err(|_| VfsError::NoMem)?;
        removed.try_reserve_exact(total_removed).map_err(|_| VfsError::NoMem)?;
        Ok(Self { roots, ids, removed })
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
        Ok(Arc::new(Self { id: crate::procfs::allocate_ns_ino()?, tree: F::Lock::new(MountTree::default()) }))
    }

    fn owner(self: &Arc<Self>) -> Weak<dyn MountOwner> {
        let owner: Arc<dyn MountOwner> = self.clone();
        Arc::downgrade(&owner)
    }

    pub fn new(fs: Arc<dyn FileSystem>, flags: u64) -> Result<Arc<Self>, VfsError> {
        Self::with_root(fs, flags, Self::empty()?)
    }

    /// The kernel calls this once for its boot namespace, whose nsfs ID is fixed.
    pub fn new_initial(fs: Arc<dyn FileSystem>, flags: u64) -> Result<Arc<Self>, VfsError> {
        Self::with_root(
            fs,
            flags,
            Arc::new(Self { id: crate::procfs::INO_INIT_MNT_NS, tree: F::Lock::new(MountTree::default()) }),
        )
    }

    fn with_root(fs: Arc<dyn FileSystem>, flags: u64, ns: Arc<Self>) -> Result<Arc<Self>, VfsError> {
        let root = fs.root_inode();
        let ino = root.ino();
        let mount = Mount::new::<F>(fs, root, ino, flags, ns.owner())?;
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
    /// after this returns. Snapshots never contribute to the mount user count.
    pub fn mounts(&self) -> Vec<(Path, Option<Path>)> {
        let tree = self.tree.lock();
        tree.mounts.values().map(|entry| (entry.mount.root_path(), tree.parent(entry.mount.id))).collect()
    }

    /// Number of currently attached mounts in this namespace.
    pub fn mount_count(&self) -> usize {
        self.tree.lock().mounts.len()
    }

    /// Topology generation counter, incremented whenever a mount is attached or detached.
    pub fn generation(&self) -> u64 {
        self.tree.lock().generation
    }

    /// Detach every non-root mount in this namespace whose mountpoint or bind
    /// root is stale (`VfsInode::is_stale`), together with all of its
    /// descendant mounts, as `MNT_DETACH` would (M11 N2, #658).
    ///
    /// A stale namespace root is never detached (matching Linux, which refuses
    /// to detach a root); it stays mounted and its inode answers `ESTALE`.
    ///
    /// Never reallocates `scratch` under Lock 9: if concurrent mounts in
    /// unrelated filesystems pushed a stale subtree past `scratch`'s capacity,
    /// that subtree is left attached (its inodes still answer `ESTALE`) and
    /// counted in the returned `overflow` count. Retired mount references are
    /// kept in `scratch` (never dropped inside this call) so dropping a
    /// filesystem's last mount — which evicts its caches — happens only when
    /// the caller drops `scratch` after step 8 once the gate has reopened.
    ///
    /// Returns `(detached, overflow)`.
    pub fn detach_stale_mounts_with(&self, scratch: &mut StaleDetachScratch) -> (usize, usize) {
        scratch.roots.clear();
        scratch.ids.clear();
        let (detached, overflow) = {
            let mut tree = self.tree.lock();
            let mut overflow = 0usize;
            for (&id, entry) in &tree.mounts {
                // Never detach the namespace root (Linux refuses to detach a root).
                if tree.root == Some(id) {
                    continue;
                }
                let root_stale = entry.mount.root.inode().is_stale();
                let mp_stale = entry.parent.as_ref().is_some_and(|(_, mp)| mp.is_stale());
                if root_stale || mp_stale {
                    if scratch.roots.len() < scratch.roots.capacity() {
                        scratch.roots.push(id);
                    } else {
                        overflow += 1;
                    }
                }
            }
            if scratch.roots.is_empty() {
                (0, overflow)
            } else {
                let rem_cap = scratch.removed.capacity().saturating_sub(scratch.removed.len());
                let max_detach = scratch.ids.capacity().min(rem_cap);
                for i in 0..scratch.roots.len() {
                    let root_id = scratch.roots[i];
                    let sub_count = tree
                        .mounts
                        .keys()
                        .filter(|&&id| tree.descendant(id, root_id) && !scratch.ids.contains(&id))
                        .count();
                    if scratch.ids.len().saturating_add(sub_count) > max_detach {
                        overflow = overflow.saturating_add(sub_count.max(1));
                        continue;
                    }
                    for &id in tree.mounts.keys() {
                        if tree.descendant(id, root_id) && !scratch.ids.contains(&id) {
                            scratch.ids.push(id);
                        }
                    }
                }
                if scratch.ids.is_empty() {
                    (0, overflow)
                } else {
                    let mut detached_here = 0usize;
                    for &id in &scratch.ids {
                        if let Some(entry) = tree.mounts.remove(&id) {
                            if let Some((parent, inode)) = &entry.parent {
                                tree.children.remove(&(*parent, inode.ino()));
                            }
                            scratch.removed.push(entry);
                            detached_here += 1;
                        }
                    }
                    tree.generation += 1;
                    (detached_here, overflow)
                }
            }
        };
        scratch.ids.clear();
        scratch.roots.clear();
        (detached, overflow)
    }

    /// Attach a fresh filesystem instance, stacking on the topmost mount at
    /// target. FileSystem callbacks happen before taking the tree lock.
    pub fn mount(self: &Arc<Self>, target: &Path, fs: Arc<dyn FileSystem>, flags: u64) -> Result<Path, VfsError> {
        if target.inode.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        let root = fs.root_inode();
        let ino = root.ino();
        let mount = Mount::new::<F>(fs, root, ino, flags, self.owner())?;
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
    /// A global rename version validates ancestry across filesystem boundaries;
    /// the source filesystem's rename lock still serializes local lookups.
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
        let rename_version = lookup.rename_version()?;
        let snapshot = self.tree.lock().clone();
        if !snapshot.contains(source) || !snapshot.contains(target) {
            return Err(VfsError::Inval);
        }
        let mount = Mount::new::<F>(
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
                    copies.insert(id, entry.mount.copy_into::<F>(self.owner())?);
                }
            }
        }
        {
            let mut tree = self.tree.lock();
            if tree.generation != snapshot.generation || lookup.rename_version()? != rename_version {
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
        let snapshot = self.tree.lock().clone();
        let ns = Self::empty()?;
        let mut copies = BTreeMap::new();
        for (&id, entry) in &snapshot.mounts {
            copies.insert(id, entry.mount.copy_into::<F>(ns.owner())?);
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

    /// Only real users and submounts make a plain umount busy; transient
    /// Paths and tree snapshots do not count. MNT_FORCE
    /// adds no behavior for these filesystems; EXPIRE/unknown bits are refused.
    /// UMOUNT_NOFOLLOW must also be applied by the caller during resolution.
    pub fn umount(&self, target: &Path, flags: u32) -> Result<(), VfsError> {
        self.umount_checked(target, flags, true)
    }

    /// Kernel boot-table teardown permits live opens but refuses child mounts
    /// in the same tree hold that removes the mount.
    pub fn unmount_leaf(&self, target: &Path) -> Result<(), VfsError> {
        self.umount_checked(target, 0, false)
    }

    fn umount_checked(&self, target: &Path, flags: u32, check_users: bool) -> Result<(), VfsError> {
        use crate::mount::{MNT_DETACH as DETACH, MNT_FORCE as FORCE, UMOUNT_NOFOLLOW as NOFOLLOW};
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
            // A pin racing a lazy umount may retain the detached mount, as on Linux.
            if flags & DETACH == 0 && (ids.len() != 1 || check_users && target.mnt.users.load(Ordering::Acquire) != 0) {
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
    /// mount snapshot returns the internal Again conflict without mutation; kernel
    /// callers use retry_mount_change to bound retries and return EBUSY.
    /// The caller updates matching fs roots/cwds after this returns, outside Lock 9.
    pub fn pivot_root(
        &self,
        root: &Path,
        new: &Path,
        put_old: &Path,
        lookup: &dyn resolve::PathLookup,
    ) -> Result<(), VfsError> {
        let rename_version = lookup.rename_version()?;
        let snapshot = self.tree.lock().clone();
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
            if tree.generation != snapshot.generation || lookup.rename_version()? != rename_version {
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
        Ok(())
    }
}
