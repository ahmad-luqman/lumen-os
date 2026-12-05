//! Physical component-by-component path & symlink resolution, `cwd` path
//! reconstruction, and `access(2)` permission checks.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use crate::error::VfsError;
use crate::fs::VfsInode;
use crate::mount::VfsCacheOps;
use crate::types::{Escaped, InodeType, WritePolicy};
use crate::{MAX_SYMLINK_DEPTH, NAME_MAX, PATH_MAX};

/// Upper bound on bounded `InodeCache` race retries.
pub(crate) const MAX_INODE_RACE_RETRIES: usize = 64;

/// Upper bound on bounded `compute_cwd_path` retries across concurrent `rename` races.
const MAX_CWD_RENAME_RETRIES: usize = 64;

/// Options controlling [`resolve_path`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolveFlags {
    /// Follow a symbolic link if it is the final component (note: a trailing
    /// `/` always forces following the symlink even when `follow_final == false`).
    pub follow_final: bool,
    /// Allow empty `path == b""` to resolve directly to `start_dir` (`AT_EMPTY_PATH`).
    pub empty_path: bool,
    /// Require the resolved target to be a directory (`-ENOTDIR` otherwise).
    pub require_dir: bool,
}

/// A pathname's explicit root and starting location. Legacy inode starts are
/// retained for filesystem fixtures; Linux callers supply both Paths.
#[derive(Clone, Copy)]
pub enum LookupStart<'a> {
    Inode(Option<&'a Arc<dyn VfsInode>>),
    Path { root: &'a crate::Path, start: &'a crate::Path },
}
impl<'a> From<Option<&'a Arc<dyn VfsInode>>> for LookupStart<'a> {
    fn from(inode: Option<&'a Arc<dyn VfsInode>>) -> Self {
        Self::Inode(inode)
    }
}
impl<'a> LookupStart<'a> {
    pub(crate) fn at<'b>(&'b self, inode: &'b Arc<dyn VfsInode>, location: Option<&'b crate::Path>) -> LookupStart<'b> {
        match (self, location) {
            (Self::Path { root, .. }, Some(start)) => LookupStart::Path { root, start },
            _ => LookupStart::Inode(Some(inode)),
        }
    }
}

/// Output of [`resolve_path`].
#[derive(Clone)]
pub struct ResolvedPath {
    pub location: Option<crate::Path>,
    pub inode: Arc<dyn VfsInode>,
    pub has_trailing_slash: bool,
    /// Parent directory and child entry name of the final component on the
    /// same mount (none for `/`, mountpoint roots, `..`, `AT_EMPTY_PATH`, or
    /// magic symlinks).
    pub parent: Option<(Arc<dyn VfsInode>, Vec<u8>)>,
}

impl fmt::Debug for ResolvedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedPath")
            .field("dev", &self.inode.dev_id())
            .field("ino", &self.inode.ino())
            .field("type", &self.inode.inode_type())
            .field("has_trailing_slash", &self.has_trailing_slash)
            .finish()
    }
}

/// Output of [`resolve_parent`]: the directory a namespace operation works
/// in and the path's last component, borrowed from the path and handed out
/// as a [`Final`] by [`ParentTarget::final_component`] (#309).
#[derive(Clone)]
pub struct ParentTarget<'a> {
    pub location: Option<crate::Path>,
    pub parent: Arc<dyn VfsInode>,
    /// Private, so a `ParentTarget` comes only from [`resolve_parent`],
    /// which classifies the component, and a name's bytes come only out of
    /// a pattern on [`ParentTarget::final_component`]'s [`Final`].
    last: Final<'a>,
    pub has_trailing_slash: bool,
}

/// A path's last component, as [`ParentTarget::final_component`] gives it.
///
/// Only [`Final::Name`] is an entry a filesystem can create, remove or
/// rename; for the other three each namespace operation has its own errno
/// (`mkdirat`'s `-EEXIST`; `rmdir`'s `-EBUSY`, `-EINVAL` and `-ENOTEMPTY`;
/// ...). A name's bytes come only out of a pattern on it, so the other
/// three always get some answer. `ops.rs` reads it only by a `match` on
/// `final_component()`, which doesn't compile if it leaves a case out; the
/// comment at the top of `ops.rs` says what keeps it to that form (clippy
/// lints forbidden there and the host test
/// `ops_reads_final_only_through_a_direct_match`) and what they miss. Code
/// outside `ops.rs` is held to it by convention only.
///
/// Stable rustdoc doesn't check a `compile_fail` example's error code, so
/// each one is followed by a twin that is the same but for the part meant
/// to fail, and compiles: it fails for that reason, not another.
///
/// ```compile_fail
/// use lumen_vfs::resolve::{Final, ParentTarget};
///
/// fn name<'a>(target: &ParentTarget<'a>) -> Option<&'a [u8]> {
///     match target.final_component() {
///         Final::Root | Final::Dot => None,
///         Final::Name(name) => Some(name),
///     }
/// }
/// ```
///
/// ```
/// use lumen_vfs::resolve::{Final, ParentTarget};
///
/// fn name<'a>(target: &ParentTarget<'a>) -> Option<&'a [u8]> {
///     match target.final_component() {
///         Final::Root | Final::Dot | Final::DotDot => None,
///         Final::Name(name) => Some(name),
///     }
/// }
/// ```
///
/// Nor is there a field to take it from instead: the component's own is
/// private (this would compile were it `pub`)...
///
/// ```compile_fail
/// use lumen_vfs::resolve::{Final, ParentTarget};
///
/// fn last<'a>(target: &ParentTarget<'a>) -> Final<'a> {
///     target.last
/// }
/// ```
///
/// ```
/// use lumen_vfs::resolve::{Final, ParentTarget};
///
/// fn last<'a>(target: &ParentTarget<'a>) -> Final<'a> {
///     target.final_component()
/// }
/// ```
///
/// ...and the name's bytes have none (this would compile were they a
/// public `name: Vec<u8>` or `&[u8]` again):
///
/// ```compile_fail
/// fn is_empty(target: &lumen_vfs::resolve::ParentTarget<'_>) -> bool {
///     target.name.is_empty()
/// }
/// ```
///
/// ```
/// fn is_empty(target: &lumen_vfs::resolve::ParentTarget<'_>) -> bool {
///     !target.has_trailing_slash
/// }
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Final<'a> {
    /// The path was only slashes (`/`, `//`): the parent is the global root.
    Root,
    /// `.`
    Dot,
    /// `..`
    DotDot,
    /// A name in the parent. As [`resolve_parent`] makes it (the variant
    /// itself checks nothing): never empty, `.` or `..`, at most
    /// `NAME_MAX` bytes, and holding neither `/` nor NUL; any other bytes,
    /// UTF-8 or not (#268).
    Name(&'a [u8]),
}

impl fmt::Debug for Final<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Final::Root => f.write_str("Root"),
            Final::Dot => f.write_str("Dot"),
            Final::DotDot => f.write_str("DotDot"),
            Final::Name(name) => f.debug_tuple("Name").field(&Escaped(name)).finish(),
        }
    }
}

impl<'a> ParentTarget<'a> {
    /// The path's last component.
    pub fn final_component(&self) -> Final<'a> {
        self.last
    }
}

impl fmt::Debug for ParentTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParentTarget")
            .field("parent_dev", &self.parent.dev_id())
            .field("parent_ino", &self.parent.ino())
            .field("final", &self.last)
            .field("has_trailing_slash", &self.has_trailing_slash)
            .finish()
    }
}

/// Cross downward through any stacked mounts at `cur` without holding Lock 9
/// across `FileSystem::root_inode()` or leaking unmounted root inodes.
pub(crate) fn cross_mounts_down(env: &dyn VfsCacheOps, mut cur: Arc<dyn VfsInode>) -> Arc<dyn VfsInode> {
    for _ in 0..MAX_INODE_RACE_RETRIES {
        let Some((fs, mount_id)) = env.mount_at_with_id(cur.dev_id(), cur.ino()) else {
            break;
        };
        let raw_root = fs.root_inode();
        let Some(next) = env.inode_get_or_insert_if_mounted(cur.dev_id(), cur.ino(), mount_id, raw_root) else {
            continue;
        };
        if next.dev_id() == cur.dev_id() && next.ino() == cur.ino() {
            break;
        }
        cur = next;
    }
    cur
}

/// Resolve the global root `/`, unify it in `InodeCache` if fresh, and cross
/// any mounts stacked directly on `/`.
pub(crate) fn resolve_global_root(env: &dyn VfsCacheOps) -> Result<Arc<dyn VfsInode>, VfsError> {
    let mut first_root: Option<Arc<dyn VfsInode>> = None;
    for _ in 0..=MAX_INODE_RACE_RETRIES {
        let (_, since_gen) = env.cache_gens();
        let root = env.root_inode()?;
        match env.inode_get_or_insert_if_fresh(root, since_gen) {
            Ok(unified) => return Ok(cross_mounts_down(env, unified)),
            Err(stale) => {
                if first_root.is_none() {
                    first_root = Some(stale);
                }
            }
        }
    }
    Ok(cross_mounts_down(env, first_root.expect("loop ran at least once")))
}

/// Resolve a magic symlink on `link_inode`, capturing `cache_gens()` before
/// `resolve_magic_link()` so concurrent unlinks/`ino` reuse are detected, and
/// unify a cacheable live target in `InodeCache` with bounded retries.
///
/// A detached or `!cacheable()` target (e.g. an unmounted `nsfs`/`pipefs`/
/// `sockfs`/`anon_inodefs` inode) is returned as is without consulting
/// `InodeCache`. On the first attempt (`attempt == 0`), `Some(Err(e))` stops
/// resolution immediately with `Err(e)` without falling back to textual
/// `readlink()`; on a retry (`attempt > 0`), it returns `first_target` so a
/// concurrent unlink/reap after a fresh target was already observed keeps that
/// target.
pub(crate) fn resolve_and_unify_magic_target(
    env: &dyn VfsCacheOps,
    link_inode: &Arc<dyn VfsInode>,
) -> Result<Option<Arc<dyn VfsInode>>, VfsError> {
    let mut first_target: Option<Arc<dyn VfsInode>> = None;
    for attempt in 0..=MAX_INODE_RACE_RETRIES {
        let (_, since_gen) = env.cache_gens();
        let magic_target = match link_inode.resolve_magic_link() {
            None => return Ok(if attempt > 0 { first_target } else { None }),
            Some(Err(e)) => return if attempt > 0 { Ok(first_target) } else { Err(e) },
            Some(Ok(target)) => target,
        };
        if magic_target.is_detached() || !magic_target.cacheable() {
            return Ok(Some(first_target.unwrap_or(magic_target)));
        }
        match env.inode_get_or_insert_if_fresh(magic_target, since_gen) {
            Ok(unified) => return Ok(Some(unified)),
            Err(stale) => {
                if stale.is_detached() {
                    return Ok(Some(first_target.unwrap_or(stale)));
                }
                if first_target.is_none() {
                    first_target = Some(stale);
                }
            }
        }
    }
    Ok(first_target)
}

/// The parent a removed directory `dir` was removed from, as Linux's
/// `d_parent` of a deleted dentry (#318): the one `rmdir` or a `rename` over
/// it recorded (`VfsCacheOps::inode_record_removed_dir`), live or removed
/// in turn but held open (detached, under a number of its own). One freed
/// by its removal is `ENOENT`: its number may be another inode's by now,
/// which the dentry cache and the mount table, both keyed by numbers, would
/// take it for (Linux, whose dentries aren't, still finds it). `stat` is
/// read before `is_detached` (the order, and why, as in
/// `OpenGuard::try_new`).
///
/// Handed back without unifying it in `InodeCache` (`lookup_dotdot` unifies
/// the filesystem's answer, not this one): while live it is the one `Arc`
/// its filesystem has for it (ext4 and tmpfs keep one per live inode, and
/// `ops` recorded the resolved parent), detached it has a number of its
/// own, and freed it is refused.
fn removed_dir_parent(env: &dyn VfsCacheOps, dir: &Arc<dyn VfsInode>) -> Result<Arc<dyn VfsInode>, VfsError> {
    let parent = env.inode_removed_dir_parent(dir).ok_or(VfsError::NoEnt)?;
    if parent.stat()?.nlink == 0 && !parent.is_detached() {
        return Err(VfsError::NoEnt);
    }
    Ok(parent)
}

/// Look up `".."` on `cur` and unify it in `InodeCache` when fresh, with
/// bounded retries so concurrent unlinks/`ino` reuse never alias a wrong inode.
/// A removed directory, which its filesystem no longer gives a `..`
/// (`ENOENT`), has the parent it was removed from ([`removed_dir_parent`]),
/// handed back as it is.
pub(crate) fn lookup_dotdot(env: &dyn VfsCacheOps, cur: &Arc<dyn VfsInode>) -> Result<Arc<dyn VfsInode>, VfsError> {
    let mut first_parent: Option<Arc<dyn VfsInode>> = None;
    for attempt in 0..=MAX_INODE_RACE_RETRIES {
        let (_, since_gen) = env.cache_gens();
        let parent = match cur.lookup(b"..") {
            Ok(p) => p,
            Err(VfsError::NoEnt) if attempt > 0 => {
                return Ok(first_parent.expect("first_parent set before retry"));
            }
            Err(VfsError::NoEnt) => return removed_dir_parent(env, cur),
            Err(e) => return Err(e),
        };
        match env.inode_get_or_insert_if_fresh(parent, since_gen) {
            Ok(unified) => return Ok(unified),
            Err(stale) => {
                if first_parent.is_none() {
                    first_parent = Some(stale);
                }
            }
        }
    }
    Ok(first_parent.expect("loop ran at least once"))
}

/// Cross upward across stacked mount roots before `..` lookup.
fn cross_mounts_up(env: &dyn VfsCacheOps, mut cur: Arc<dyn VfsInode>) -> Arc<dyn VfsInode> {
    while let Some(mp) = env.parent_mount_if_root(cur.dev_id(), cur.ino()) {
        if mp.dev_id() == cur.dev_id() && mp.ino() == cur.ino() {
            break;
        }
        cur = mp;
    }
    cur
}

/// Resolve one normal component using atomic Lock-9 probes (`DentryCache ->
/// InodeCache`) followed by Lock-4 `VfsInode::lookup` only on cache miss, with
/// bounded retry and `first_child` fallback on concurrent invalidation races.
pub(crate) fn lookup_component(
    env: &dyn VfsCacheOps,
    dir: &Arc<dyn VfsInode>,
    name: &[u8],
) -> Result<Arc<dyn VfsInode>, VfsError> {
    let pdev = dir.dev_id();
    let pino = dir.ino();
    let mut first_child: Option<Arc<dyn VfsInode>> = None;

    for attempt in 0..=MAX_INODE_RACE_RETRIES {
        let (cached_inode, dentry_gen, inode_gen) = env.dentry_lookup_inode(pdev, pino, name);
        if let Some(inode) = cached_inode {
            return Ok(inode);
        }

        let child = match dir.lookup(name) {
            Ok(c) => c,
            Err(VfsError::NoEnt) if attempt > 0 => {
                return Ok(first_child.expect("first_child set before retry"));
            }
            Err(e) => return Err(e),
        };
        // A cached child of a non-cacheable directory would leave a dentry
        // keyed by its parent that outlives the parent (`VfsInode::cacheable`).
        debug_assert!(
            dir.cacheable() || !child.cacheable(),
            "{:?}: a cacheable child of a non-cacheable directory",
            Escaped(name)
        );

        let child_ino = child.ino();
        match env.publish_lookup_inode(pdev, pino, name, Arc::clone(&child), dentry_gen, inode_gen) {
            Ok(unified) => {
                if !Arc::ptr_eq(&unified, &child)
                    && (unified.is_detached()
                        || unified.ino() != child_ino
                        || matches!(unified.stat(), Ok(m) if m.nlink == 0)
                        || matches!(unified.stat(), Err(VfsError::NoEnt)))
                {
                    env.dentry_invalidate(pdev, pino, name);
                    let _ = env.inode_remove_if_same(unified.dev_id(), child_ino, &unified);
                    if first_child.is_none() {
                        first_child = Some(child);
                    }
                    continue;
                }
                return Ok(unified);
            }
            Err(stale) => {
                if first_child.is_none() {
                    first_child = Some(stale);
                }
            }
        }
    }

    Ok(first_child.expect("loop ran at least once"))
}

/// Resolve `path` relative to `start_dir` (or global root when `start_dir` is `None`).
///
/// Enforces:
/// - `PATH_MAX = 4096`, `NAME_MAX = 255` (`-ENAMETOOLONG`)
/// - empty path `-ENOENT` unless `flags.empty_path`
/// - physical component-by-component `.` and `..` traversal (no lexical collapse)
/// - `MAX_SYMLINK_DEPTH = 40` (`-ELOOP`)
/// - relative symlinks resolved relative to the symlink's parent directory
/// - trailing `/` forcing symlink traversal and requiring a directory (`-ENOTDIR`)
/// - magic symlinks via [`VfsInode::resolve_magic_link`]
pub fn resolve_path<'s>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &[u8],
    flags: ResolveFlags,
) -> Result<ResolvedPath, VfsError> {
    let mut symlink_depth = 0usize;
    resolve_path_with_depth(env, start_dir, path, flags, &mut symlink_depth)
}

/// Resolve using access(2)'s real-id search permissions on every directory.
pub fn resolve_path_real_access<'s>(
    env: &dyn VfsCacheOps,
    start: impl Into<LookupStart<'s>>,
    path: &[u8],
    flags: ResolveFlags,
) -> Result<ResolvedPath, VfsError> {
    resolve_path_inner(env, start, path, flags, &mut 0, None, true)
}

/// Resolve an executable's inode and absolute identity. Ordinary links and
/// dot components are followed; the final name is joined to its physical parent.
/// A magic file link's textual identity is followed with the same symlink budget,
/// and must still name the inode it returned (otherwise ENOENT). A detached
/// file retains its absolute, deleted description if that name no longer exists.
/// Directory identities use the same mount-aware reconstruction as getcwd.
/// Naming failures never discard an inode that resolved successfully.
#[derive(Debug)]
pub struct NamedPath {
    pub resolved: ResolvedPath,
    pub identity: Result<Vec<u8>, VfsError>,
}

/// Resolve the inode first, with best-effort canonical naming kept separate.
pub fn resolve_named_path<'s>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &[u8],
    flags: ResolveFlags,
) -> Result<NamedPath, VfsError> {
    let start_dir = start_dir.into();
    if let LookupStart::Path { root, start } = start_dir {
        let lookup = crate::namespace::resolve::CachedLookup { caches: env, real_access: false };
        let mut depth = 0;
        let result = crate::namespace::resolve::resolve_with_depth(&lookup, root, start, path, flags, &mut depth)?;
        let identity = (|| {
            let mut next = result.clone();
            loop {
                if let Some((parent, name)) = &next.named {
                    return crate::namespace::resolve::compute_cwd_path(&lookup, root, parent).map(|mut path| {
                        if !path.ends_with(b"/") {
                            path.push(b'/');
                        }
                        path.extend_from_slice(name);
                        path
                    });
                }
                if let Some((parent, text)) = next.magic.take() {
                    let text = text?;
                    next = match crate::namespace::resolve::resolve_with_depth(
                        &lookup, root, &parent, &text, flags, &mut depth,
                    ) {
                        Ok(next) => next,
                        Err(VfsError::NoEnt)
                            if result.path.inode().is_detached()
                                && text.starts_with(b"/")
                                && text.ends_with(crate::DELETED_SUFFIX) =>
                        {
                            let parent = resolve_parent_with_depth(
                                env,
                                LookupStart::Path { root, start: &parent },
                                &text,
                                &mut depth,
                            )?;
                            let location = parent.location.as_ref().ok_or(VfsError::NoEnt)?;
                            if location.mount().id() != result.path.mount().id() {
                                return Err(VfsError::NoEnt);
                            }
                            let Final::Name(name) = parent.final_component() else {
                                return Err(VfsError::NoEnt);
                            };
                            let mut path = crate::namespace::resolve::compute_cwd_path(&lookup, root, location)?;
                            if !path.ends_with(b"/") {
                                path.push(b'/');
                            }
                            path.extend_from_slice(name);
                            return Ok(path);
                        }
                        Err(error) => return Err(error),
                    };
                    if next.path != result.path {
                        return Err(VfsError::NoEnt);
                    }
                } else {
                    return crate::namespace::resolve::compute_cwd_path(&lookup, root, &next.path);
                }
            }
        })();
        let identity = identity.or_else(|error| {
            if result.magic.is_some()
                && matches!(error, VfsError::NoEnt | VfsError::NotDir)
                && !result.path.inode().is_detached()
            {
                // A proc fd's recorded text can go stale after rename or name
                // reuse. The retained Path still identifies the executable:
                // recover its current name, as Linux v6.12 d_path does, without
                // substituting a different inode or mount from that old text.
                crate::namespace::resolve::compute_path_name(&lookup, root, &result.path)
            } else {
                Err(error)
            }
        });
        return Ok(NamedPath { resolved: from_location(result), identity });
    }
    let mut depth = 0;
    let mut location = None;
    let first = resolve_path_inner(env, start_dir, path, flags, &mut depth, Some(&mut location), false)?;
    let identity = (|| {
        loop {
            match location.take() {
                Some(PathIdentity::Named(path)) => return path,
                Some(PathIdentity::Magic { parent, path }) => {
                    let path = path?;
                    let next = match resolve_path_inner(
                        env,
                        Some(&parent),
                        &path,
                        flags,
                        &mut depth,
                        Some(&mut location),
                        false,
                    ) {
                        Ok(next) => next,
                        Err(VfsError::NoEnt)
                            if first.inode.is_detached()
                                && path.starts_with(b"/")
                                && path.ends_with(crate::DELETED_SUFFIX) =>
                        {
                            let parent = resolve_parent_with_depth(env, Some(&parent), &path, &mut depth)?;
                            if parent.parent.dev_id() != first.inode.dev_id() {
                                return Err(VfsError::NoEnt);
                            }
                            let name = match parent.final_component() {
                                Final::Name(name) => name,
                                _ => return Err(VfsError::NoEnt),
                            };
                            let path = named_child_path(env, &parent.parent, name)?;
                            return Ok(path);
                        }
                        Err(error) => return Err(error),
                    };
                    if next.inode.dev_id() != first.inode.dev_id() || next.inode.ino() != first.inode.ino() {
                        return Err(VfsError::NoEnt);
                    }
                }
                None => {
                    let path = compute_cwd_path(env, &first.inode)?;
                    return Ok(path);
                }
            }
        }
    })();
    Ok(NamedPath { resolved: first, identity })
}

enum PathIdentity {
    Named(Result<Vec<u8>, VfsError>),
    Magic { parent: Arc<dyn VfsInode>, path: Result<Vec<u8>, VfsError> },
}

pub(crate) fn resolve_path_with_depth<'s>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &[u8],
    flags: ResolveFlags,
    symlink_depth: &mut usize,
) -> Result<ResolvedPath, VfsError> {
    resolve_path_inner(env, start_dir, path, flags, symlink_depth, None, false)
}

#[allow(clippy::too_many_arguments)]
fn resolve_path_inner<'s>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &[u8],
    flags: ResolveFlags,
    symlink_depth: &mut usize,
    mut identity: Option<&mut Option<PathIdentity>>,
    real_access: bool,
) -> Result<ResolvedPath, VfsError> {
    let start_dir = match start_dir.into() {
        LookupStart::Path { root, start } => {
            let lookup = crate::namespace::resolve::CachedLookup { caches: env, real_access };
            return crate::namespace::resolve::resolve_with_depth(&lookup, root, start, path, flags, symlink_depth)
                .map(from_location);
        }
        LookupStart::Inode(start) => start,
    };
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
        let target = match start_dir {
            Some(d) => Arc::clone(d),
            None => resolve_global_root(env)?,
        };
        if flags.require_dir && target.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        return Ok(ResolvedPath { location: None, inode: target, has_trailing_slash: false, parent: None });
    }

    let mut has_trailing_slash = path.ends_with(b"/");
    let mut cur = if path.starts_with(b"/") {
        resolve_global_root(env)?
    } else {
        match start_dir {
            Some(d) => Arc::clone(d),
            None => resolve_global_root(env)?,
        }
    };
    let mut parent_entry: Option<(Arc<dyn VfsInode>, Vec<u8>)> = None;

    let mut rest_buf: Vec<u8> = path.to_vec();
    let mut cursor = 0usize;

    loop {
        while cursor < rest_buf.len() && rest_buf[cursor] == b'/' {
            cursor += 1;
        }
        if cursor >= rest_buf.len() {
            break;
        }

        if cur.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }

        env.permission(
            &*cur,
            if real_access { crate::mount::Permission::AccessReal(1) } else { crate::mount::Permission::Access(1) },
        )?;
        let rem = &rest_buf[cursor..];
        let (comp_len, tail_start) = match rem.iter().position(|&b| b == b'/') {
            Some(pos) => (pos, cursor + pos),
            None => (rem.len(), rest_buf.len()),
        };

        let comp = &rest_buf[cursor..cursor + comp_len];
        if comp.len() > NAME_MAX {
            return Err(VfsError::NameTooLong);
        }

        let tail = &rest_buf[tail_start..];
        let is_last = tail.iter().all(|&b| b == b'/');
        let trailing_after_comp = !tail.is_empty();

        if comp == b"." {
            cursor = tail_start;
            continue;
        }

        if comp == b".." {
            cur = cross_mounts_up(env, cur);
            if !env.is_global_root(cur.dev_id(), cur.ino()) {
                cur = lookup_dotdot(env, &cur)?;
            }
            cur = cross_mounts_down(env, cur);
            parent_entry = None;
            cursor = tail_start;
            continue;
        }

        let child = lookup_component(env, &cur, comp)?;

        let should_follow =
            child.inode_type() == InodeType::Symlink && (!is_last || flags.follow_final || trailing_after_comp);

        if should_follow {
            *symlink_depth += 1;
            if *symlink_depth > MAX_SYMLINK_DEPTH {
                return Err(VfsError::Loop);
            }

            if let Some(magic_target) = resolve_and_unify_magic_target(env, &child)? {
                if is_last
                    && magic_target.inode_type() != InodeType::Dir
                    && let Some(identity) = identity.as_deref_mut()
                {
                    *identity = Some(PathIdentity::Magic { parent: Arc::clone(&cur), path: child.readlink() });
                }
                cur = cross_mounts_down(env, magic_target);
                parent_entry = None;
                cursor = tail_start;
                continue;
            }

            let target = child.readlink()?;
            if target.is_empty() {
                return Err(VfsError::NoEnt);
            }
            if target.contains(&0) {
                return Err(VfsError::Inval);
            }
            let total_len = target.len().checked_add(tail.len()).ok_or(VfsError::NameTooLong)?;
            if total_len >= PATH_MAX {
                return Err(VfsError::NameTooLong);
            }

            let mut next_buf = Vec::with_capacity(total_len);
            next_buf.extend_from_slice(&target);
            next_buf.extend_from_slice(tail);
            has_trailing_slash = next_buf.ends_with(b"/");

            if target.starts_with(b"/") {
                cur = resolve_global_root(env)?;
            }
            parent_entry = None;
            rest_buf = next_buf;
            cursor = 0;
            continue;
        }

        if is_last
            && child.inode_type() != InodeType::Dir
            && let Some(identity) = identity.as_deref_mut()
        {
            *identity = Some(PathIdentity::Named(named_child_path(env, &cur, comp)));
        }
        if is_last {
            let crossed = cross_mounts_down(env, Arc::clone(&child));
            parent_entry = if Arc::ptr_eq(&crossed, &child) { Some((cur, comp.to_vec())) } else { None };
            cur = crossed;
        } else {
            parent_entry = None;
            cur = cross_mounts_down(env, child);
        }
        if trailing_after_comp && is_last && cur.inode_type() != InodeType::Dir {
            return Err(VfsError::NotDir);
        }
        cursor = tail_start;
    }

    if (has_trailing_slash || flags.require_dir) && cur.inode_type() != InodeType::Dir {
        return Err(VfsError::NotDir);
    }

    Ok(ResolvedPath { location: None, inode: cur, has_trailing_slash, parent: parent_entry })
}

fn named_child_path(env: &dyn VfsCacheOps, parent: &Arc<dyn VfsInode>, name: &[u8]) -> Result<Vec<u8>, VfsError> {
    let mut path = compute_cwd_path(env, parent)?;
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

/// Resolve the parent directory and final component for namespace-mutating
/// operations (`open(O_CREAT)`, `mkdir`, `unlink`, `rmdir`, `link`, `symlink`, `rename`).
/// A [`Final::Name`] borrows its bytes from `path`, UTF-8 or not (#268); a
/// path of only slashes is [`Final::Root`], with `has_trailing_slash` set.
pub fn resolve_parent<'a, 's>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &'a [u8],
) -> Result<ParentTarget<'a>, VfsError> {
    let mut symlink_depth = 0usize;
    resolve_parent_with_depth(env, start_dir, path, &mut symlink_depth)
}

pub(crate) fn resolve_parent_with_depth<'a, 's>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &'a [u8],
    symlink_depth: &mut usize,
) -> Result<ParentTarget<'a>, VfsError> {
    resolve_parent_checked(env, start_dir, path, symlink_depth, false)
}

/// Parent lookup with real-id search checks, for access-style callers.
pub fn resolve_parent_real_access<'a, 's>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &'a [u8],
) -> Result<ParentTarget<'a>, VfsError> {
    resolve_parent_checked(env, start_dir, path, &mut 0, true)
}

fn resolve_parent_checked<'a, 's>(
    env: &dyn VfsCacheOps,
    start_dir: impl Into<LookupStart<'s>>,
    path: &'a [u8],
    symlink_depth: &mut usize,
    real_access: bool,
) -> Result<ParentTarget<'a>, VfsError> {
    let start_dir = start_dir.into();
    if let LookupStart::Path { root, start } = start_dir {
        if path.len() >= PATH_MAX {
            return Err(VfsError::NameTooLong);
        }
        if path.contains(&0) {
            return Err(VfsError::Inval);
        }
        if path.is_empty() {
            return Err(VfsError::NoEnt);
        }
        let end = path.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1);
        let trimmed = &path[..end];
        let (dir, last) = if end == 0 {
            (b"/".as_slice(), Final::Root)
        } else {
            let (dir, name) = match trimmed.iter().rposition(|b| *b == b'/') {
                Some(0) => (b"/".as_slice(), &trimmed[1..]),
                Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
                None => (b"".as_slice(), trimmed),
            };
            // Linux resolves the parent before rejecting an overlong final name.
            (
                dir,
                match name {
                    b"." => Final::Dot,
                    b".." => Final::DotDot,
                    name => Final::Name(name),
                },
            )
        };
        let resolved = resolve_path_inner(
            env,
            LookupStart::Path { root, start },
            dir,
            ResolveFlags { follow_final: true, empty_path: true, require_dir: true },
            symlink_depth,
            None,
            real_access,
        )?;
        if let Final::Name(name) = last
            && name.len() > NAME_MAX
        {
            return Err(VfsError::NameTooLong);
        }
        env.permission(
            &*resolved.inode,
            if real_access { crate::mount::Permission::AccessReal(1) } else { crate::mount::Permission::Access(1) },
        )?;
        return Ok(ParentTarget {
            parent: resolved.inode,
            location: resolved.location,
            last,
            has_trailing_slash: path.ends_with(b"/"),
        });
    }
    let LookupStart::Inode(start_dir) = start_dir else { unreachable!() };
    let search =
        if real_access { crate::mount::Permission::AccessReal(1) } else { crate::mount::Permission::Access(1) };
    if path.len() >= PATH_MAX {
        return Err(VfsError::NameTooLong);
    }
    if path.contains(&0) {
        return Err(VfsError::Inval);
    }
    if path.is_empty() {
        return Err(VfsError::NoEnt);
    }

    let has_trailing_slash = path.ends_with(b"/");
    let mut trimmed_end = path.len();
    while trimmed_end > 0 && path[trimmed_end - 1] == b'/' {
        trimmed_end -= 1;
    }
    if trimmed_end == 0 {
        let root = resolve_global_root(env)?;
        env.permission(&*root, search)?;
        return Ok(ParentTarget { location: None, parent: root, last: Final::Root, has_trailing_slash: true });
    }

    let trimmed = &path[..trimmed_end];
    let (parent, name_bytes) = match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let dir_part = if pos == 0 { b"/" as &[u8] } else { &trimmed[..pos] };
            let resolved = resolve_path_inner(
                env,
                start_dir,
                dir_part,
                ResolveFlags { follow_final: true, empty_path: false, require_dir: true },
                symlink_depth,
                None,
                real_access,
            )?;
            (resolved.inode, &trimmed[pos + 1..])
        }
        None => {
            let dir = match start_dir {
                Some(d) => Arc::clone(d),
                None => resolve_global_root(env)?,
            };
            if dir.inode_type() != InodeType::Dir {
                return Err(VfsError::NotDir);
            }
            (dir, trimmed)
        }
    };

    if name_bytes.len() > NAME_MAX {
        return Err(VfsError::NameTooLong);
    }
    let last = match name_bytes {
        b"." => Final::Dot,
        b".." => Final::DotDot,
        name => Final::Name(name),
    };
    env.permission(&*parent, search)?;
    Ok(ParentTarget { location: None, parent, last, has_trailing_slash })
}

/// Reconstruct the canonical path of `cwd` by walking `".."` and crossing
/// mountpoints up to the global root `/`.
///
/// Retries from `cwd` up to [`MAX_CWD_RENAME_RETRIES`] times if a concurrent
/// `rename` moves `cwd` or an ancestor between `".."` lookup and parent
/// `readdir`, or an ancestor is removed during the walk, provided `cwd`
/// itself remains live (`!is_detached() && nlink > 0`).
///
/// Returns `Err(NoEnt)` if `cwd` was unlinked (`st_nlink == 0` or detached).
/// The path is bytes, each component the name `readdir` lists (#268).
pub fn compute_cwd_path(env: &dyn VfsCacheOps, cwd: &Arc<dyn VfsInode>) -> Result<Vec<u8>, VfsError> {
    if cwd.inode_type() != InodeType::Dir {
        return Err(VfsError::NotDir);
    }
    if is_unlinked(cwd)? {
        return Err(VfsError::NoEnt);
    }

    let mut components: Vec<Vec<u8>> = Vec::new();
    for attempt in 0..=MAX_CWD_RENAME_RETRIES {
        match compute_cwd_path_once(env, cwd, &mut components) {
            Ok(path) => return Ok(path),
            Err(VfsError::NoEnt) => {
                if is_unlinked(cwd)? {
                    return Err(VfsError::NoEnt);
                }
                if attempt == MAX_CWD_RENAME_RETRIES {
                    return Err(VfsError::NoEnt);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(VfsError::NoEnt)
}

fn compute_cwd_path_once(
    env: &dyn VfsCacheOps,
    cwd: &Arc<dyn VfsInode>,
    components: &mut Vec<Vec<u8>>,
) -> Result<Vec<u8>, VfsError> {
    components.clear();
    let mut cur = Arc::clone(cwd);

    for _ in 0..PATH_MAX {
        if env.is_global_root(cur.dev_id(), cur.ino()) {
            break;
        }
        cur = cross_mounts_up(env, cur);
        if env.is_global_root(cur.dev_id(), cur.ino()) {
            break;
        }

        let cur_dev = cur.dev_id();
        let cur_ino = cur.ino();
        let parent = lookup_dotdot(env, &cur)?;
        if parent.dev_id() == cur_dev && parent.ino() == cur_ino {
            return Err(VfsError::NoEnt);
        }

        let found_name = find_child_name_in_dir(&parent, cur_ino)?;
        // Still linked once named (#318): a directory removed during the
        // walk (the cwd, or an ancestor the cwd moved out of first) can have
        // had its number taken by a new entry in the parent just read, which
        // would have been named instead. `ENOENT` makes the caller give up
        // if the cwd is the one gone, or retry if it lives.
        if is_unlinked(&cur)? {
            return Err(VfsError::NoEnt);
        }
        components.push(found_name);
        cur = parent;
    }

    if !env.is_global_root(cur.dev_id(), cur.ino()) {
        return Err(VfsError::NameTooLong);
    }

    if components.is_empty() {
        return Ok(b"/".to_vec());
    }

    let mut out = Vec::new();
    for comp in components.iter().rev() {
        out.push(b'/');
        out.extend_from_slice(comp);
    }
    if out.len() >= PATH_MAX {
        return Err(VfsError::NameTooLong);
    }
    Ok(out)
}

/// Whether `dir` is no longer linked: detached, or `nlink == 0`.
fn is_unlinked(dir: &Arc<dyn VfsInode>) -> Result<bool, VfsError> {
    Ok(dir.is_detached() || dir.stat()?.nlink == 0)
}

pub(crate) fn find_child_name_in_dir(parent: &Arc<dyn VfsInode>, target_ino: u64) -> Result<Vec<u8>, VfsError> {
    let mut cursor = 0u64;
    let mut entries = Vec::new();
    loop {
        entries.clear();
        parent.readdir(cursor, &mut entries, 64)?;
        if entries.is_empty() {
            return Err(VfsError::NoEnt);
        }
        let mut next_cursor = cursor;
        for entry in &entries {
            next_cursor = entry.next_cursor;
            if entry.name != b"." && entry.name != b".." && entry.ino == target_ino {
                return Ok(entry.name.clone());
            }
        }
        if next_cursor == cursor {
            return Err(VfsError::NoEnt);
        }
        cursor = next_cursor;
    }
}

/// Shared write-policy check for `open_once`, `faccessat`, and metadata
/// mutations (`chmod`, `chown`, `utimensat`, `truncate`):
/// - When `allow_special_on_ro` is `true` (`open` / `access(..., W_OK)`),
///   special files (`InodeType::is_special`) skip the read-only mount `RoFs`
///   check, matching Linux's `sb_permission` (which checks a read-only
///   superblock only for non-special files). When `false` (metadata mutations),
///   special files on a read-only mount still fail `RoFs` (`mnt_want_write`).
/// - [`WritePolicy::SkipRoMount`] skips the read-only mount check so virtual
///   control files on `/proc` (`uid_map`/`gid_map`) reach their own hooks.
/// - [`WritePolicy::Immutable`] fails with `Perm` after the read-only mount
///   check (Linux checks read-only superblock/mount before `IS_IMMUTABLE`, and
///   `IS_IMMUTABLE` applies to special files too; no immutable special file
///   exists in Lumen today).
pub fn check_write_policy(
    env: &dyn VfsCacheOps,
    inode: &dyn VfsInode,
    allow_special_on_ro: bool,
) -> Result<(), VfsError> {
    let policy = inode.write_policy();
    let skip_ro = policy == WritePolicy::SkipRoMount || (allow_special_on_ro && inode.inode_type().is_special());
    if !skip_ro && (crate::mount::Path { inode, mounts: env }).readonly() {
        return Err(VfsError::RoFs);
    }
    if policy == WritePolicy::Immutable {
        return Err(VfsError::Perm);
    }
    Ok(())
}

fn from_location(result: crate::namespace::resolve::Resolved) -> ResolvedPath {
    ResolvedPath {
        inode: result.path.inode().clone(),
        location: Some(result.path),
        has_trailing_slash: result.has_trailing_slash,
        parent: result.parent.map(|(p, n)| (p.inode().clone(), n)),
    }
}
