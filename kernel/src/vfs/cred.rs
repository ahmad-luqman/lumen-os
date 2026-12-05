//! Linux v6.12 DAC and inode privilege hooks (`fs/namei.c`, `fs/inode.c`).
use alloc::sync::Arc;
use lumen_cred::{Access, Creds, File};
use lumen_vfs::mount::Permission;
use lumen_vfs::{InodeType, Metadata, VfsError, VfsInode};

/// Authority snapshot. Kernel workers and the loader before Linux registration
/// use initial credentials; kernel VM workers may temporarily install a user mm.
/// Registered Linux threads always use their process snapshot.
pub(crate) fn current() -> Arc<Creds> {
    if let Some(thread) = crate::linux::process::try_current_thread() {
        return thread.process().creds();
    }
    crate::linux::process::initial_creds()
}
pub(crate) fn file(m: &Metadata) -> File {
    File { uid: m.uid, gid: m.gid, mode: m.mode, directory: m.inode_type == InodeType::Dir }
}
pub(crate) fn access(inode: &dyn VfsInode, access: Access) -> Result<(), VfsError> {
    access_as(inode, access, &current(), false)
}
fn access_as(inode: &dyn VfsInode, access: Access, creds: &Creds, real: bool) -> Result<(), VfsError> {
    super::procfs::check_access(inode)?;
    // A held, removed directory still permits fchdir. Its fs may refuse stat,
    // but either search capability is sufficient independently of its mode.
    if !real
        && inode.inode_type() == InodeType::Dir
        && access == Access::EXECUTE
        && (creds.capable(lumen_cred::CAP_DAC_OVERRIDE) || creds.capable(lumen_cred::CAP_DAC_READ_SEARCH))
    {
        return Ok(());
    }
    let metadata = file(&inode.stat()?);
    let allowed = if real { creds.may_access_real(metadata, access) } else { creds.may_access(metadata, access) };
    if allowed || super::procfs::own_fd(inode) { Ok(()) } else { Err(VfsError::Acces) }
}
pub(crate) fn permission(inode: &dyn VfsInode, operation: Permission<'_>) -> Result<(), VfsError> {
    let c = current();
    match operation {
        Permission::Access(mask) => access_as(inode, Access::from_mask(mask), &c, false),
        Permission::AccessReal(mask) => access_as(inode, Access::from_mask(mask), &c, true),
        Permission::Delete(parent) => {
            access_as(parent, Access::from_mask(3), &c, false)?;
            if c.may_delete_sticky(file(&parent.stat()?), inode.stat()?.uid) { Ok(()) } else { Err(VfsError::Perm) }
        }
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
#[cfg(feature = "ktest")]
pub(crate) fn path(inode: &dyn VfsInode) -> lumen_vfs::mount::InodeMountView<'_> {
    lumen_vfs::mount::InodeMountView { inode, mounts: super::tables() }
}

/// Apply ownership under the rename lock before publishing the dentry.
/// A dcache miss can still see the filesystem's temporary default ownership.
pub(crate) fn init_owner(inode: &dyn VfsInode, parent: Option<File>) -> Result<(), VfsError> {
    let lumen_cred::Owner { uid, gid, mode } =
        current().init_owner(parent, inode.stat()?.mode, inode.inode_type() == InodeType::Dir);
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
            let root = process::current_fs_paths().0;
            let parent_path = lumen_vfs::VfsCacheOps::inode_path(super::tables(), &parent)
                .map_err(|_| "parent path")?
                .ok_or("missing mount")?;
            kassert_eq!(
                lumen_vfs::resolve_parent(
                    super::tables(),
                    lumen_vfs::resolve::LookupStart::Path { root: &root, start: &parent_path },
                    b"x"
                )
                .err(),
                Some(VfsError::Acces)
            );
            kassert_eq!(
                ops::mkdir_at(super::tables(), None, b"/tmp/cred-create-parent/x", 0o755, 0).err(),
                Some(VfsError::Acces)
            );
            // Anonymous creation uses the same pure ownership rule.
            let memfd = super::tmpfs::new_memfd(b"cred-owner", super::tmpfs::MemfdSealing::AllowSealing)
                .map_err(|_| "memfd")?;
            init_owner(&*memfd, None).map_err(|_| "memfd owner")?;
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
    init_owner(inode, Some(file(&parent.stat()?)))
}
