//! Linux v6.12 DAC and inode privilege hooks (`fs/namei.c`, `fs/inode.c`).
use alloc::sync::Arc;
use lumen_cred::{Access, Creds, File};
use lumen_vfs::mount::Permission;
use lumen_vfs::{InodeType, Metadata, VfsError, VfsInode};

/// Authority snapshot. Kernel workers and the loader before Linux registration
/// use initial credentials; a registered user thread must always use its process.
pub(crate) fn current() -> Arc<Creds> {
    if let Some(thread) = crate::linux::process::try_current_thread() {
        return thread.process().creds();
    }
    debug_assert!(crate::sched::current_user_thread().is_none(), "user thread reached kernel credential fallback");
    crate::linux::process::initial_creds()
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
        Permission::Access(mask) => access(inode, Access::from_mask(mask)),
        Permission::AccessReal(mask) => {
            if c.may_access_real(file(&inode.stat()?), Access::from_mask(mask)) {
                Ok(())
            } else {
                Err(VfsError::Acces)
            }
        }

        Permission::Delete(parent) => {
            access(parent, Access::new(false, true, true))?;
            if c.may_delete_sticky(file(&parent.stat()?), inode.stat()?.uid) { Ok(()) } else { Err(VfsError::Perm) }
        }
        Permission::Write => remove_privs(inode),
    }
}
/// Must complete before data changes, including the first shared write fault.
/// `CAP_FSETID` preserves both bits (`fs/attr.c:setattr_should_drop_suidgid`).
pub(crate) fn remove_privs(inode: &dyn VfsInode) -> Result<(), VfsError> {
    if inode.inode_type() != InodeType::File {
        return Ok(());
    }
    let c = current();
    let m = inode.stat()?;
    let mode = c.mode_after_write(file(&m));
    if mode != m.mode {
        inode.set_mode(mode)?;
    }
    Ok(())
}

/// The mount containing a path; all four restrictions use this identity.
pub(crate) fn path(inode: &dyn VfsInode) -> lumen_vfs::mount::Path<'_> {
    lumen_vfs::mount::Path { inode, mounts: super::tables() }
}

/// Apply the pure creation decision before publishing the inode.
pub(crate) fn init_owner(inode: &dyn VfsInode, parent: File) -> Result<(), VfsError> {
    let (uid, gid, mode) = current().init_owner(parent, inode.stat()?.mode, inode.inode_type() == InodeType::Dir);
    inode.set_owner(Some(uid), Some(gid))?;
    if inode.inode_type() != InodeType::Symlink {
        inode.set_mode(mode)?;
    }
    Ok(())
}

crate::ktest!(
    fn credentials_create_sgid_parent_search_and_memfd_owner() {
        use crate::{kassert_eq, linux::process};
        use lumen_vfs::{OpenFlags, ops};
        process::in_test_process(|_| {
            let path = b"/tmp/cred-create-parent";
            let parent = ops::mkdir_at(super::tables(), None, path, 0o777, 0).map_err(|_| "mkdir")?;
            parent.set_owner(Some(0), Some(42)).map_err(|_| "group")?;
            parent.set_mode(0o2777).map_err(|_| "sgid parent")?;
            let p = process::current_process();
            p.update_creds(|_| Ok((Creds::sandbox(1000, 1000, 0).unwrap(), ()))).map_err(|_| "credentials")?;
            let opened = process::open_kernel_file(b"/tmp/cred-create-parent/x", OpenFlags::O_CREAT, 0o2755)
                .map_err(|_| "create")?;
            let metadata = opened.inode().stat().map_err(|_| "stat")?;
            kassert_eq!((metadata.uid, metadata.gid, metadata.mode & 0o7777), (1000, 42, 0o755));
            parent.set_mode(0o2700).map_err(|_| "deny search")?;
            kassert_eq!(
                process::open_kernel_file(b"/tmp/cred-create-parent/x", OpenFlags::O_CREAT, 0o644).err(),
                Some(VfsError::Acces)
            );
            kassert_eq!(lumen_vfs::resolve_parent(super::tables(), Some(&parent), b"x").err(), Some(VfsError::Acces));
            kassert_eq!(
                ops::mkdir_at(super::tables(), None, b"/tmp/cred-create-parent/x", 0o755, 0).err(),
                Some(VfsError::Acces)
            );
            // Anonymous creation uses the same pure ownership rule.
            let memfd = super::tmpfs::new_memfd(b"cred-owner", super::tmpfs::MemfdSealing::AllowSealing)
                .map_err(|_| "memfd")?;
            init_owner(&*memfd, File { uid: 0, gid: 0, mode: 0, directory: true }).map_err(|_| "memfd owner")?;
            kassert_eq!(memfd.stat().map_err(|_| "memfd stat")?.uid, 1000);
            kassert_eq!(current().chmod(file(&memfd.stat().unwrap()), 0o600), Ok(0o600));
            p.update_creds(|_| Ok((Creds::root(), ()))).map_err(|_| "restore")?;
            drop(opened);
            ops::unlink_at(super::tables(), None, b"/tmp/cred-create-parent/x", false).map_err(|_| "unlink")?;
            ops::unlink_at(super::tables(), None, path, true).map_err(|_| "rmdir")?;
            Ok(())
        })?
    }
);

pub(crate) fn created(inode: &dyn VfsInode, parent: &dyn VfsInode) -> Result<(), VfsError> {
    init_owner(inode, file(&parent.stat()?))
}
