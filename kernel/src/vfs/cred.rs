//! Linux v6.12 DAC and inode privilege hooks (`fs/namei.c`, `fs/inode.c`).
use alloc::sync::Arc;
use lumen_cred::{Access, Creds, File};
use lumen_vfs::mount::Permission;
use lumen_vfs::{InodeType, Metadata, VfsError, VfsInode};

pub(crate) fn current() -> Arc<Creds> {
    crate::linux::process::try_current_thread()
        .map(|t| t.process().creds())
        .unwrap_or_else(crate::linux::process::initial_creds)
}
pub(crate) fn file(m: &Metadata) -> File {
    File { uid: m.uid, gid: m.gid, mode: m.mode, directory: m.inode_type == InodeType::Dir }
}
pub(crate) fn access(inode: &dyn VfsInode, access: Access) -> Result<(), VfsError> {
    super::procfs::check_access(inode)?;
    let creds = current();
    // A held, removed directory still permits fchdir. Its fs may refuse stat,
    // but either search capability is sufficient independently of its mode.
    if inode.inode_type() == InodeType::Dir
        && access == Access::EXECUTE
        && (creds.capable(lumen_cred::CAP_DAC_OVERRIDE) || creds.capable(lumen_cred::CAP_DAC_READ_SEARCH))
    {
        return Ok(());
    }
    if creds.may_access(file(&inode.stat()?), access) { Ok(()) } else { Err(VfsError::Acces) }
}
pub(crate) fn permission(inode: &dyn VfsInode, operation: Permission<'_>) -> Result<(), VfsError> {
    let c = current();
    match operation {
        Permission::Access(mask) => access(inode, Access::new(mask & 4 != 0, mask & 2 != 0, mask & 1 != 0)),
        Permission::AccessReal(mask) => {
            if c.may_access_real(file(&inode.stat()?), Access::new(mask & 4 != 0, mask & 2 != 0, mask & 1 != 0)) {
                Ok(())
            } else {
                Err(VfsError::Acces)
            }
        }
        Permission::Created(parent) => {
            let parent = parent.stat()?;
            let mode = inode.stat()?.mode;
            inode
                .set_owner(Some(c.uids().fs), Some(if parent.mode & 0o2000 != 0 { parent.gid } else { c.gids().fs }))?;
            if inode.inode_type() == InodeType::Symlink {
                return Ok(());
            }
            inode.set_mode(
                mode | if inode.inode_type() == InodeType::Dir && parent.mode & 0o2000 != 0 { 0o2000 } else { 0 },
            )
        }
        Permission::Delete(parent) => {
            access(parent, Access::new(false, true, true))?;
            if c.may_delete_sticky(file(&parent.stat()?), inode.stat()?.uid) { Ok(()) } else { Err(VfsError::Perm) }
        }
        Permission::Write => remove_privs(inode),
    }
}
/// Must complete before data changes, including the first shared write fault.
/// `CAP_FSETID` preserves both bits (`fs/inode.c:should_remove_suid`).
pub(crate) fn remove_privs(inode: &dyn VfsInode) -> Result<(), VfsError> {
    if inode.inode_type() != InodeType::File {
        return Ok(());
    }
    let c = current();
    if c.capable(lumen_cred::CAP_FSETID) {
        return Ok(());
    }
    let m = inode.stat()?;
    let mode = c.mode_after_write(m.mode);
    if mode != m.mode {
        inode.set_mode(mode)?;
    }
    Ok(())
}

/// The mount containing a path; all four restrictions use this identity.
pub(crate) fn path(inode: &dyn VfsInode) -> lumen_vfs::mount::Path<'_> {
    lumen_vfs::mount::Path { inode, mounts: super::tables() }
}
