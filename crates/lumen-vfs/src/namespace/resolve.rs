//! Mount-aware path walking, following Linux v6.12 fs/namei.c's root and
//! bind-subtree rules. All inode/cache/permission callbacks run outside Lock 9.

use alloc::sync::Arc;
use alloc::vec::Vec;

use super::{MountId, Path};
use crate::{InodeType, MAX_SYMLINK_DEPTH, NAME_MAX, PATH_MAX, ResolveFlags, VfsError, VfsInode};

/// Adapter for cached inode lookup, directory search permission, and procfs
/// magic paths. A magic path must keep the target's mount, not the caller's.
/// An inode-only magic target must never be silently placed on the link's mount.
///
/// Parent lookup includes removed-directory fallback. Callers of ancestry
/// checks used to authorize mutations must serialize filesystem renames through
/// the entire check and mutation; this interface never acquires a tree lock
/// across a filesystem callback. Lookup must return an inode in dir's filesystem.
pub trait PathLookup {
    /// Atomic-only ancestry validation. Called under the tree lock as well as
    /// before walking; no filesystem, cache or permission locks may be taken.
    fn rename_version(&self) -> Result<u64, VfsError> {
        Ok(0)
    }

    fn removed_name(&self, _path: &Path) -> Option<crate::cache::InodeName> {
        None
    }
    fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError>;
    fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError>;
    fn search(&self, dir: &Path) -> Result<(), VfsError>;
    fn magic_link(&self, link: &Path) -> Option<Result<Path, VfsError>>;
}

/// Cached lookup over the VFS's shared per-filesystem caches. Mount crossings
/// are deliberately left to this module, never inferred from a device number.
pub struct CachedLookup<'a> {
    pub caches: &'a dyn crate::VfsCacheOps,
    pub real_access: bool,
}
impl PathLookup for CachedLookup<'_> {
    fn removed_name(&self, path: &Path) -> Option<crate::cache::InodeName> {
        self.caches.inode_removed_name(path.inode())
    }

    fn rename_version(&self) -> Result<u64, VfsError> {
        self.caches.rename_version()
    }

    fn lookup(&self, dir: &Path, name: &[u8]) -> Result<Arc<dyn VfsInode>, VfsError> {
        crate::resolve::lookup_component(self.caches, dir.inode(), name)
    }
    fn parent(&self, dir: &Path) -> Result<Arc<dyn VfsInode>, VfsError> {
        crate::resolve::lookup_dotdot(self.caches, dir.inode())
    }
    fn search(&self, dir: &Path) -> Result<(), VfsError> {
        use crate::mount::Permission;
        let permission = if self.real_access { Permission::AccessReal(1) } else { Permission::Access(1) };
        self.caches.permission(dir.inode().as_ref(), permission)
    }
    fn magic_link(&self, link: &Path) -> Option<Result<Path, VfsError>> {
        link.inode().resolve_magic_path()
    }
}

pub(crate) fn within_mount(path: &Path, inode: Arc<dyn VfsInode>) -> Result<Path, VfsError> {
    if inode.dev_id() != path.mnt.fs.dev_id() {
        return Err(VfsError::Inval);
    }
    Ok(Path { mnt: path.mnt.clone(), inode })
}

/// Cross mounts in the namespace of the current path, including paths retained
/// across setns. A detached mount has neither children nor a parent.
pub fn follow_mounts(path: &Path) -> Path {
    let mut path = path.clone();
    loop {
        let next = path.mnt.ns.upgrade().and_then(|ns| ns.child(path.mnt.id, path.inode.ino()));
        match next {
            Some(next) => path = next,
            None => return path,
        }
    }
}

/// Linux v6.12 fs/namei.c:path_connected: a bind's parent must remain under
/// the bound root. Filesystem-root mounts have no bind-subtree restriction.
pub fn path_connected(path: &Path, lookup: &dyn PathLookup) -> Result<bool, VfsError> {
    if path.mnt.root_ino() == path.mnt.fs_root {
        return Ok(true);
    }
    let mut cur = path.clone();
    for _ in 0..PATH_MAX {
        if cur.is_mount_root() {
            return Ok(true);
        }
        let parent = within_mount(&cur, lookup.parent(&cur)?)?;
        if parent == cur {
            return Ok(false);
        }
        cur = parent;
    }
    Err(VfsError::Loop)
}

/// Linux v6.12 fs/namei.c:follow_dotdot: first clamp at the caller's root,
/// then climb mountpoints (including stacks), then take one directory parent.
/// Detached mount roots stay put, and a renamed-out bind parent yields ENOENT.
pub fn follow_dotdot(path: &Path, root: &Path, lookup: &dyn PathLookup) -> Result<Path, VfsError> {
    let mut cur = path.clone();
    loop {
        if cur == *root {
            return Ok(path.clone());
        }
        if !cur.is_mount_root() {
            break;
        }
        let parent = cur.mountpoint();
        match parent {
            Some(parent) => cur = parent,
            None => return Ok(path.clone()),
        }
    }
    let parent = within_mount(&cur, lookup.parent(&cur)?)?;
    if !path_connected(&parent, lookup)? {
        return Err(VfsError::NoEnt);
    }
    Ok(follow_mounts(&parent))
}

/// Ancestry in a single topology snapshot, without following down into mounts.
/// Mount root transitions check their mountpoint before taking its parent.
pub(super) fn is_under(
    path: &Path,
    ancestor: &Path,
    lookup: &dyn PathLookup,
    parent_mount: &dyn Fn(MountId) -> Option<Path>,
) -> Result<bool, VfsError> {
    let mut cur = path.clone();
    for _ in 0..PATH_MAX {
        if cur == *ancestor {
            return Ok(true);
        }
        if cur.is_mount_root() {
            let Some(parent) = parent_mount(cur.mnt.id) else { return Ok(false) };
            cur = parent;
        } else {
            let parent = within_mount(&cur, lookup.parent(&cur)?)?;
            if parent == cur || !path_connected(&parent, lookup)? {
                return Ok(false);
            }
            cur = parent;
        }
    }
    Err(VfsError::Loop)
}

/// Resolve components physically; absolute names and absolute symlink targets
/// restart at root (Linux v6.12 fs/namei.c:nd_jump_root). The caller supplies
/// cwd or a directory descriptor as start, including an outside retained fd.
/// No lexical dot-dot simplification is performed.
pub fn resolve_path(
    lookup: &dyn PathLookup,
    root: &Path,
    start: &Path,
    path: &[u8],
    flags: ResolveFlags,
) -> Result<Path, VfsError> {
    resolve_with_depth(lookup, root, start, path, flags, &mut 0).map(|result| result.path)
}

/// A resolved location and its final named parent for inode notifications.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub path: Path,
    pub parent: Option<(Path, Vec<u8>)>,
    pub has_trailing_slash: bool,
    pub(crate) named: Option<(Path, Vec<u8>)>,
    pub(crate) magic: Option<(Path, Result<Vec<u8>, VfsError>)>,
}

/// Resolve with a shared symlink budget, including the final O_CREAT symlink
/// chain. Parent names disappear at mount crossings and magic-link jumps.
pub fn resolve_with_depth(
    lookup: &dyn PathLookup,
    root: &Path,
    start: &Path,
    path: &[u8],
    flags: ResolveFlags,
    links: &mut usize,
) -> Result<Resolved, VfsError> {
    if path.len() >= PATH_MAX {
        return Err(VfsError::NameTooLong);
    }
    if path.contains(&0) {
        return Err(VfsError::Inval);
    }
    if path.is_empty() {
        if !flags.empty_path {
            return Err(VfsError::NoEnt);
        }
        if flags.require_dir && start.inode.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        return Ok(Resolved { path: start.clone(), parent: None, has_trailing_slash: false, named: None, magic: None });
    }
    let mut cur = if path.starts_with(b"/") { root.clone() } else { start.clone() };
    let mut remaining = path.to_vec();
    let mut cursor = 0;
    let mut parent_entry = None;
    let mut named = None;
    let mut magic = None;
    let mut trailing_slash = path.ends_with(b"/");
    let mut require_dir = flags.require_dir || path.ends_with(b"/");
    loop {
        while cursor < remaining.len() && remaining[cursor] == b'/' {
            cursor += 1;
        }
        if cursor == remaining.len() {
            break;
        }
        if cur.inode.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        lookup.search(&cur)?;
        let end = remaining[cursor..].iter().position(|b| *b == b'/').map_or(remaining.len(), |n| cursor + n);
        let component = &remaining[cursor..end];
        if component.len() > NAME_MAX {
            return Err(VfsError::NameTooLong);
        }
        if component == b"." {
            cursor = end;
            continue;
        }
        if component == b".." {
            cur = follow_dotdot(&cur, root, lookup)?;
            parent_entry = None;
            named = None;
            magic = None;
            cursor = end;
            continue;
        }
        let child = within_mount(&cur, lookup.lookup(&cur, component)?)?;
        let tail = &remaining[end..];
        let last = tail.iter().all(|b| *b == b'/');
        if child.inode.inode_type() == InodeType::Symlink && (!last || flags.follow_final || !tail.is_empty()) {
            *links += 1;
            if *links > MAX_SYMLINK_DEPTH {
                return Err(VfsError::Loop);
            }
            if let Some(target) = lookup.magic_link(&child) {
                magic = if last { Some((cur.clone(), child.inode().readlink())) } else { None };
                named = None;
                cur = follow_mounts(&target?);
                parent_entry = None;
                cursor = end;
                continue;
            }
            let target = child.inode.readlink()?;
            if target.is_empty() {
                return Err(VfsError::NoEnt);
            }
            if target.contains(&0) {
                return Err(VfsError::Inval);
            }
            let len = target.len().checked_add(tail.len()).ok_or(VfsError::NameTooLong)?;
            if len >= PATH_MAX {
                return Err(VfsError::NameTooLong);
            }
            let mut next = Vec::with_capacity(len);
            next.extend_from_slice(&target);
            next.extend_from_slice(tail);
            trailing_slash = next.ends_with(b"/");
            require_dir = flags.require_dir || trailing_slash;
            parent_entry = None;
            if target.starts_with(b"/") {
                cur = root.clone();
            }
            remaining = next;
            cursor = 0;
        } else {
            let crossed = follow_mounts(&child);
            named = if last { Some((cur.clone(), component.to_vec())) } else { None };
            magic = None;
            parent_entry =
                if last && crossed.mount().id() == cur.mount().id() { Some((cur, component.to_vec())) } else { None };
            cur = crossed;
            cursor = end;
        }
    }
    if require_dir && cur.inode.inode_type() != InodeType::Dir {
        return Err(VfsError::NotDir);
    }
    Ok(Resolved { path: cur, parent: parent_entry, has_trailing_slash: trailing_slash, named, magic })
}

/// Reconstruct a directory's name beneath the caller's root, crossing mount
/// roots through their own namespace. Outside or detached roots are ENOENT.
/// As with Linux getcwd, removed directories have no absolute pathname.
pub fn compute_cwd_path(lookup: &dyn PathLookup, root: &Path, cwd: &Path) -> Result<Vec<u8>, VfsError> {
    if cwd.inode().inode_type() != InodeType::Dir {
        return Err(VfsError::NotDir);
    }
    compute_name(lookup, root, cwd, false)
}

fn compute_name(
    lookup: &dyn PathLookup,
    root: &Path,
    path: &Path,
    namespace_fallback: bool,
) -> Result<Vec<u8>, VfsError> {
    if path.inode().is_stale() {
        return Err(VfsError::NoEnt);
    }
    let directory = path.inode().inode_type() == InodeType::Dir;
    for _ in 0..=64 {
        if directory && (path.inode().is_stale() || path.inode().is_detached() || path.inode().stat()?.nlink == 0) {
            return Err(VfsError::NoEnt);
        }
        match path_name_once(lookup, root, path, namespace_fallback) {
            Err(VfsError::NoEnt) if directory => continue,
            result => return result,
        }
    }
    Err(VfsError::NoEnt)
}

pub(crate) fn join_components(components: &[Vec<u8>], len: usize) -> Result<Vec<u8>, VfsError> {
    if len >= PATH_MAX {
        return Err(VfsError::NameTooLong);
    }
    let mut result = Vec::new();
    result.try_reserve_exact(len.max(1)).map_err(|_| VfsError::NoMem)?;
    if components.is_empty() {
        result.push(b'/');
    }
    for name in components.iter().rev() {
        result.push(b'/');
        result.extend_from_slice(name);
    }
    Ok(result)
}

/// Append one component with exactly one separator and bounded allocation.
pub(crate) fn append_component(mut path: Vec<u8>, name: &[u8]) -> Result<Vec<u8>, VfsError> {
    let separator = usize::from(!path.ends_with(b"/"));
    if path.len() + separator + name.len() >= PATH_MAX {
        return Err(VfsError::NameTooLong);
    }
    path.try_reserve_exact(separator + name.len()).map_err(|_| VfsError::NoMem)?;
    if separator != 0 {
        path.push(b'/');
    }
    path.extend_from_slice(name);
    Ok(path)
}

// Linux v6.12 fs/d_path.c:prepend_path checks the complete Path at every
// upward step, before crossing a mount root. File parents must be recovered
// from directory entries because VfsInode has no live dentry backpointer.
fn path_name_once(
    lookup: &dyn PathLookup,
    root: &Path,
    path: &Path,
    namespace_fallback: bool,
) -> Result<Vec<u8>, VfsError> {
    let mut cur = path.clone();
    let mut components: Vec<Vec<u8>> = Vec::new();
    let mut len = 0;
    for _ in 0..PATH_MAX {
        if cur == *root {
            return join_components(&components, len);
        }
        if cur.is_mount_root() {
            if let Some(parent) = cur.mountpoint() {
                cur = parent;
                continue;
            }
            // Only reaching the namespace root permits the d_path fallback.
            // Disconnected paths and getcwd never gain a namespace prefix.
            return if namespace_fallback && cur.namespace_root()? == cur {
                join_components(&components, len)
            } else {
                Err(VfsError::NoEnt)
            };
        }
        let (parent, name) = if cur.inode().is_stale() {
            return Err(VfsError::NoEnt);
        } else if cur.inode().inode_type() == InodeType::Dir {
            let parent = lookup.parent(&cur)?;
            let name = crate::resolve::find_child_name_in_dir(&parent, cur.inode().ino())?;
            if cur.inode().is_stale() || cur.inode().is_detached() || cur.inode().stat()?.nlink == 0 {
                return Err(VfsError::NoEnt);
            }
            (parent, name)
        } else if cur.inode().is_detached() || cur.inode().stat()?.nlink == 0 {
            let (parent, name) = lookup.removed_name(&cur).ok_or(VfsError::NoEnt)?;
            let mut name = name.to_vec();
            name.extend_from_slice(crate::DELETED_SUFFIX);
            (parent, name)
        } else {
            file_parent_name(cur.mnt.root.inode(), cur.inode())?
        };
        let parent = within_mount(&cur, parent)?;
        if parent == cur || !path_connected(&parent, lookup)? {
            return Err(VfsError::NoEnt);
        }
        len += 1 + name.len();
        if len >= PATH_MAX {
            return Err(VfsError::NameTooLong);
        }
        components.push(name);
        cur = parent;
    }
    Err(VfsError::NameTooLong)
}

/// A filesystem-relative name, without following mounts or symlinks. Directory
/// parents are authoritative; file names are found by walking directory entries
/// because VfsInode has no dentry backpointer. A hard-linked file may have more
/// than one valid name. Used for procfs's bind-subtree field, not authorization.
pub fn filesystem_name(root: &Arc<dyn VfsInode>, inode: &Arc<dyn VfsInode>) -> Result<Vec<u8>, VfsError> {
    if root.dev_id() != inode.dev_id() {
        return Err(VfsError::NoEnt);
    }
    if root.ino() == inode.ino() {
        return Ok(alloc::vec![b'/']);
    }
    if inode.inode_type() == InodeType::Dir {
        let mut current = inode.clone();
        let mut names = Vec::new();
        let mut len = 0;
        while current.ino() != root.ino() {
            let parent = current.lookup(b"..")?;
            if parent.ino() == current.ino() {
                return Err(VfsError::NoEnt);
            }
            let name = crate::resolve::find_child_name_in_dir(&parent, current.ino())?;
            len += name.len() + 1;
            if len >= PATH_MAX {
                return Err(VfsError::NameTooLong);
            }
            names.push(name);
            current = parent;
        }
        return join_components(&names, len);
    }
    let (parent, name) = file_parent_name(root, inode)?;
    append_component(filesystem_name(root, &parent)?, &name)
}

fn file_parent_name(
    root: &Arc<dyn VfsInode>,
    inode: &Arc<dyn VfsInode>,
) -> Result<(Arc<dyn VfsInode>, Vec<u8>), VfsError> {
    let mut pending = alloc::vec![root.clone()];
    let mut visited = alloc::collections::BTreeSet::new();
    while let Some(dir) = pending.pop() {
        if !visited.insert(dir.ino()) {
            continue;
        }
        let mut cursor = 0;
        loop {
            let mut entries = Vec::new();
            dir.readdir(cursor, &mut entries, 64)?;
            if entries.is_empty() {
                break;
            }
            let previous = cursor;
            for entry in entries {
                cursor = entry.next_cursor;
                if entry.name == b"." || entry.name == b".." {
                    continue;
                }
                if entry.ino == inode.ino() {
                    return Ok((dir, entry.name));
                }
                if entry.inode_type == InodeType::Dir {
                    match dir.lookup(&entry.name) {
                        Ok(child) => pending.push(child),
                        Err(VfsError::NoEnt) => (),
                        Err(error) => return Err(error),
                    }
                }
            }
            if cursor == previous {
                return Err(VfsError::Io);
            }
        }
    }
    Err(VfsError::NoEnt)
}

/// Name a retained location as Linux v6.12 fs/d_path.c:prepend_path does:
/// stop at the reader's exact root Path, or name from the path's namespace
/// root if reached first. File binds use their mountpoint, including stacks.
/// Disconnected paths are ENOENT; removed files retain their deleted name.
pub fn compute_path_name(lookup: &dyn PathLookup, root: &Path, path: &Path) -> Result<Vec<u8>, VfsError> {
    compute_name(lookup, root, path, true)
}

/// Mount listings omit paths outside their target root, as seq_path_root does.
pub(crate) fn compute_path_name_beneath(
    lookup: &dyn PathLookup,
    root: &Path,
    path: &Path,
) -> Result<Vec<u8>, VfsError> {
    compute_name(lookup, root, path, false)
}
