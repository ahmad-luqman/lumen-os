//! Filesystem notification event primitives for VFS namespace operations
//! (`ops.rs` and `mount.rs`; M10 C1, #601).
//!
//! Keeps `lumen-vfs` independent of `lumen-inotify` while defining the exact
//! Linux `<sys/inotify.h>` event mask bits and post-lock notification payloads
//! that `VfsCacheOps::emit_fsnotify` hands to the kernel inotify subsystem.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::fs::VfsInode;
use crate::types::{DevId, InodeType};

/// Monotonic rename epoch incremented by `rename_at2` under `with_rename_lock`.
/// Stamped onto each [`WatchParent`] at open time so rename tracking matches
/// only open descriptions created before a rename (a new fd opened later
/// through a hard link at the old name gets a higher epoch and keeps its own
/// name).
static RENAME_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Advance and return the next rename epoch (called by `rename_at2`).
#[inline]
pub fn bump_rename_epoch() -> u64 {
    RENAME_EPOCH.fetch_add(1, Ordering::AcqRel) + 1
}

/// Weak reference to a parent directory (plus its stable `lock_id`), the child
/// entry's name at open time, and the rename epoch observed at open time.
/// Storing `parent_key` lets rename tracking match the original `(parent, name)`
/// even after the original parent directory is removed.
#[derive(Clone)]
pub struct WatchParent {
    pub parent_key: u64,
    pub parent: Weak<dyn VfsInode>,
    pub name: Arc<[u8]>,
    pub open_epoch: u64,
}

impl WatchParent {
    /// Capture a weak reference to `parent`, its child `name`, and the current
    /// rename epoch.
    pub fn new(parent: &Arc<dyn VfsInode>, name: &[u8]) -> Self {
        Self {
            parent_key: parent.lock_id(),
            parent: Arc::downgrade(parent),
            name: Arc::from(name),
            open_epoch: RENAME_EPOCH.load(Ordering::Acquire),
        }
    }
}

/// Strong parent directory and child entry name returned by path resolution.
pub type ResolvedParent = (Arc<dyn VfsInode>, Vec<u8>);

/// File was accessed (`IN_ACCESS`).
pub const ACCESS: u32 = 0x0000_0001;
/// File was modified (`IN_MODIFY`).
pub const MODIFY: u32 = 0x0000_0002;
/// Metadata changed (`IN_ATTRIB`).
pub const ATTRIB: u32 = 0x0000_0004;
/// Writable file was closed (`IN_CLOSE_WRITE`).
pub const CLOSE_WRITE: u32 = 0x0000_0008;
/// Non-writable file was closed (`IN_CLOSE_NOWRITE`).
pub const CLOSE_NOWRITE: u32 = 0x0000_0010;
/// File was opened (`IN_OPEN`).
pub const OPEN: u32 = 0x0000_0020;
/// File was moved from X (`IN_MOVED_FROM`).
pub const MOVED_FROM: u32 = 0x0000_0040;
/// File was moved to Y (`IN_MOVED_TO`).
pub const MOVED_TO: u32 = 0x0000_0080;
/// Subfile was created (`IN_CREATE`).
pub const CREATE: u32 = 0x0000_0100;
/// Subfile was deleted (`IN_DELETE`).
pub const DELETE: u32 = 0x0000_0200;
/// Self was deleted (`IN_DELETE_SELF`).
pub const DELETE_SELF: u32 = 0x0000_0400;
/// Self was moved (`IN_MOVE_SELF`).
pub const MOVE_SELF: u32 = 0x0000_0800;
/// Event occurred against a directory (`IN_ISDIR`).
pub const ISDIR: u32 = 0x4000_0000;

/// Return [`ISDIR`] when `inode` is a directory, else `0`.
#[inline]
pub fn isdir_bit(inode: &dyn VfsInode) -> u32 {
    if inode.inode_type() == InodeType::Dir { ISDIR } else { 0 }
}

/// One filesystem notification emitted with no Lock 1–9b held.
pub enum FsEvent<'a> {
    /// Deliver `mask` (with optional `cookie` and child `name`) to watchers of
    /// `target`.
    Watch { target: &'a Arc<dyn VfsInode>, mask: u32, cookie: u32, name: Option<&'a [u8]> },
    /// An open inode was moved from `(old_parent, old_name)` to
    /// `(new_parent, new_name)` at `epoch` by `renameat2(2)`, so open
    /// descriptions opened before `epoch` keep delivering parent-directory
    /// events to the current directory and name.
    Renamed {
        inode: &'a Arc<dyn VfsInode>,
        old_parent: &'a Arc<dyn VfsInode>,
        old_name: &'a [u8],
        new_parent: &'a Arc<dyn VfsInode>,
        new_name: &'a [u8],
        epoch: u64,
    },
    /// Check deletion (`IN_DELETE_SELF` + `IN_IGNORED`) on `inode` after an
    /// unlink, rename-overwrite, or early open-guard release drops Locks 1–9b.
    CheckDelete { inode: &'a Arc<dyn VfsInode> },
    /// Filesystem `dev` was unmounted: deliver `IN_UNMOUNT` + `IN_IGNORED` and
    /// detach all watches on `dev`.
    Unmount { dev: DevId },
}

impl<'a> FsEvent<'a> {
    /// Event on `target` itself (nameless, cookie 0).
    #[inline]
    pub const fn on_self(target: &'a Arc<dyn VfsInode>, mask: u32) -> Self {
        Self::Watch { target, mask, cookie: 0, name: None }
    }

    /// Event on parent directory `target` naming child `name`.
    #[inline]
    pub const fn on_child(target: &'a Arc<dyn VfsInode>, mask: u32, cookie: u32, name: &'a [u8]) -> Self {
        Self::Watch { target, mask, cookie, name: Some(name) }
    }
}

/// Callback hooks installed on [`crate::VfsTables`] so `ops.rs` and `umount`
/// deliver notifications with no Lock 1–9b held.
#[derive(Clone, Copy)]
pub struct FsNotifyHooks {
    /// Allocate a nonzero rename cookie shared across all inotify instances.
    pub next_cookie: fn() -> u32,
    /// Deliver one post-lock notification.
    pub emit: fn(FsEvent<'_>),
}
