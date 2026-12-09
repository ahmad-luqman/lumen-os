//! Private mount namespaces, following Linux v6.12 fs/namespace.c:path_mount,
//! can_umount/pivot_root and fs/open.c:chroot. User copies and filesystem work
//! run outside namespace-tree and process leaf locks.
use super::at::{UserPath, UserPtr};
use crate::linux::{errno, process};
use crate::vfs;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use lumen_vfs::namespace::resolve::resolve_path;
use lumen_vfs::{DevId, FileSystem, Path, ResolveFlags, VfsError};

use lumen_vfs::mount::{
    MNT_DETACH, MNT_FORCE, MS_BIND, MS_MOVE as MOVE, MS_NOATIME as NOATIME, MS_NODIRATIME, MS_PRIVATE as PRIVATE,
    MS_PROPAGATION as PROPAGATION, MS_RDONLY as RDONLY, MS_REC as REC, MS_RELATIME, MS_REMOUNT as REMOUNT,
    MS_STRICTATIME, UMOUNT_NOFOLLOW, normalize_mount_flags, policy_flags,
};

#[cfg(feature = "ktest")]
use lumen_vfs::mount::{MS_NODEV as NODEV, MS_NOEXEC as NOEXEC, MS_NOSUID as NOSUID};

fn admin() -> Result<(), u32> {
    if vfs::cred::current().capable(lumen_cred::CAP_SYS_ADMIN) { Ok(()) } else { Err(errno::EPERM) }
}
/// Resolve with an explicit root/start pair, shared with privileged sandbox setup.
pub(crate) fn resolve_from(root: &Path, start: &Path, name: &[u8], flags: ResolveFlags) -> Result<Path, VfsError> {
    resolve_path(&vfs::lookup(), root, start, name, flags)
}
fn path(ptr: UserPtr, follow: bool, directory: bool) -> Result<Path, u32> {
    let name = UserPath::copy_in(ptr, false)?;
    let (root, cwd) = process::current_fs_paths();
    resolve_from(
        &root,
        &cwd,
        name.as_bytes(),
        ResolveFlags { follow_final: follow, empty_path: false, require_dir: directory },
    )
    .map_err(VfsError::to_errno)
}
fn optional(ptr: UserPtr) -> Result<alloc::vec::Vec<u8>, u32> {
    if ptr.is_null() { Ok(alloc::vec::Vec::new()) } else { Ok(UserPath::copy_in(ptr, true)?.as_bytes().to_vec()) }
}

pub(super) fn sys_mount(source: UserPtr, target: UserPtr, kind: UserPtr, flags: u64, data: UserPtr) -> u64 {
    super::finish((|| {
        // Linux copies strings before path_mount's capability check.
        let kind = optional(kind)?;
        let source = optional(source)?;
        let data = optional(data)?;
        let target = path(target, true, false)?;
        admin()?;
        mount_at(&source, &target, &kind, flags, &data).map_err(VfsError::to_errno)?;
        Ok(0)
    })())
}

/// Mount setup shared by Linux and the sandbox launcher. The caller has already
/// checked CAP_SYS_ADMIN; every source and destination must pass check_mnt.
pub(crate) fn mount_at(source: &[u8], target: &Path, kind: &[u8], flags: u64, data: &[u8]) -> Result<(), VfsError> {
    let flags = normalize_mount_flags(flags)?;
    let namespace = process::current_process().mount_namespace();
    if flags & REMOUNT != 0 {
        if flags & MS_BIND == 0 && !(flags & RDONLY != 0 && *target == namespace.root()?) {
            return Err(VfsError::Inval);
        }
        return namespace.remount_bind(
            target,
            policy_flags(flags),
            flags & (NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME) != 0,
        );
    }
    if flags & MS_BIND != 0 {
        let (root, cwd) = process::current_fs_paths();
        let source = resolve_from(&root, &cwd, source, ResolveFlags { follow_final: true, ..ResolveFlags::default() })?;
        return bind_paths(&source, target, flags & REC != 0);
    }
    if flags & PROPAGATION != 0 {
        if flags & !(PRIVATE | REC) != 0 {
            return Err(VfsError::Inval);
        }
        return namespace.make_private(target);
    }
    if flags & MOVE != 0 {
        return Err(VfsError::Inval);
    }
    let fs = new_filesystem(kind, data)?;
    namespace.mount(target, fs, policy_flags(flags))?;
    Ok(())
}

/// Bind exactly the paths already checked by the caller, without a second
/// pathname walk that could follow a changed destination or a different cwd.
pub(crate) fn bind_paths(source: &Path, target: &Path, recursive: bool) -> Result<(), VfsError> {
    let namespace = process::current_process().mount_namespace();
    namespace.check_mnt(source)?;
    namespace.check_mnt(target)?;
    lumen_vfs::namespace::retry_mount_change(wait_for_rename, || {
        source
            .mount()
            .filesystem()
            .with_rename_lock(&mut || namespace.bind(source, target, recursive, &vfs::lookup()).map(drop))
    })
}

#[cfg(feature = "ktest")]
static RENAME_WAITED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
fn wait_for_rename() {
    #[cfg(feature = "ktest")]
    RENAME_WAITED.store(true, Ordering::SeqCst);
    crate::sched::yield_now();
}

fn new_filesystem(kind: &[u8], data: &[u8]) -> Result<Arc<dyn FileSystem>, VfsError> {
    static NEXT: AtomicU32 = AtomicU32::new(0x10_0000);
    let minor =
        NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1)).map_err(|_| VfsError::Overflow)?;
    let dev = DevId::makedev(0, minor);
    match kind {
        b"tmpfs" => {
            let mut size = 64usize * 1024 * 1024;
            let mut mode = 0o1777;
            for option in data.split(|b| *b == b',').filter(|s| !s.is_empty()) {
                if let Some(value) = option.strip_prefix(b"size=") {
                    size = parse_size(value)?;
                } else if let Some(value) = option.strip_prefix(b"mode=") {
                    mode = u16::from_str_radix(core::str::from_utf8(value).map_err(|_| VfsError::Inval)?, 8)
                        .map_err(|_| VfsError::Inval)?
                        & 0o7777;
                } else {
                    return Err(VfsError::Inval);
                }
            }
            let fs = vfs::tmpfs::Tmpfs::new(dev, size);
            fs.root_inode().set_mode(mode)?;
            Ok(fs)
        }
        b"proc" | b"procfs" => Ok(vfs::procfs::Procfs::new(dev)),
        b"devfs" | b"devtmpfs" => vfs::devfs::Devfs::with_nodes(dev, data).map(|fs| fs as Arc<dyn FileSystem>),
        // One global PTY registry: each mount is another view of the same
        // boot filesystem, never a new filesystem with a duplicate DevId.
        b"devpts" => vfs::namespace::initial()?
            .mounts()
            .into_iter()
            .find(|(path, _)| path.mount().filesystem().dev_id() == DevId::DEVPTS)
            .map(|(path, _)| path.mount().filesystem().clone())
            .ok_or(VfsError::NoDev),
        b"ext4" => Err(VfsError::Inval),
        _ => Err(VfsError::NoDev),
    }
}
fn parse_size(value: &[u8]) -> Result<usize, VfsError> {
    let (number, shift) = match value.last() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 10),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 20),
        Some(b'g' | b'G') => (&value[..value.len() - 1], 30),
        _ => (value, 0),
    };
    let number: usize =
        core::str::from_utf8(number).map_err(|_| VfsError::Inval)?.parse().map_err(|_| VfsError::Inval)?;
    number.checked_mul(1 << shift).ok_or(VfsError::Inval)
}

pub(super) fn sys_umount2(target: UserPtr, flags: u32) -> u64 {
    super::finish((|| {
        if flags & !(MNT_FORCE | MNT_DETACH | UMOUNT_NOFOLLOW) != 0 {
            return Err(errno::EINVAL);
        }
        let target = {
            let resolved = path(target, flags & UMOUNT_NOFOLLOW == 0, false)?;
            // Linux LOOKUP_MOUNTPOINT follows the final mount even for ".".
            lumen_vfs::namespace::resolve::follow_mounts(&resolved)
        };
        admin()?;
        process::current_process().mount_namespace().umount(&target, flags).map_err(VfsError::to_errno)?;
        Ok(0)
    })())
}

pub(super) fn sys_pivot_root(new: UserPtr, old: UserPtr) -> u64 {
    super::finish((|| {
        admin()?;
        let new = path(new, true, true)?;
        let old = path(old, true, true)?;
        pivot(&new, &old).map_err(VfsError::to_errno)?;
        Ok(0)
    })())
}
pub(crate) fn pivot(new: &Path, old: &Path) -> Result<(), VfsError> {
    let namespace = process::current_process().mount_namespace();
    let root = process::current_fs_paths().0;
    // Pin before mutation: a rename/rmdir through another namespace may unlink
    // new after the tree lock is released. Cloning this guard cannot fail.
    let guard = lumen_vfs::OpenGuard::try_from_path(new)?;
    lumen_vfs::namespace::retry_mount_change(wait_for_rename, || {
        new.mount().filesystem().with_rename_lock(&mut || namespace.pivot_root(&root, new, old, &vfs::lookup()))
    })?;
    process::pivot_fs_refs(&namespace, &root, new, &guard);
    Ok(())
}

pub(super) fn sys_chroot(target: UserPtr) -> u64 {
    super::finish((|| {
        let target = path(target, true, true)?;
        vfs::cred::access(target.inode().as_ref(), lumen_cred::Access::EXECUTE).map_err(VfsError::to_errno)?;
        if !vfs::cred::current().capable(lumen_cred::CAP_SYS_CHROOT) {
            return Err(errno::EPERM);
        }
        process::current_process().change_root(target).map_err(VfsError::to_errno)?;
        Ok(0)
    })())
}

crate::ktest!(
    fn mount_namespace_syscalls_bind_remount_detach_and_foreign_paths() {
        use super::at::{Dirfd, reg};
        use super::fd::{ktest_open, ktest_user_path};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFlags as O, resolve::LookupStart};
        process::in_test_process(|_| {
            let original = process::current_process().mount_namespace();
            let original_root = original.root().map_err(|_| "root")?;
            let outside = ktest_open(8, b"/", O::O_PATH | O::O_DIRECTORY).map_err(|_| "outside fd")?;
            kassert_eq!(super::cred::sys_unshare(crate::linux::general::CLONE_NEWNS), 0);
            let namespace = process::current_process().mount_namespace();
            kassert!(!Arc::ptr_eq(&namespace, &original));
            let (root, cwd) = process::current_fs_paths();
            kassert!(root.mount().id() != original_root.mount().id());
            let start = LookupStart::Path { root: &root, start: &cwd };
            for name in [b"/tmp/s2-src".as_slice(), b"/tmp/s2-bind", b"/tmp/s2-tmp"] {
                lumen_vfs::mkdir_at(vfs::tables(), start, name, 0o755, 0).map_err(|_| "mkdir")?;
            }
            let src = ktest_user_path(0, b"/tmp/s2-src")?;
            let dst = ktest_user_path(1, b"/tmp/s2-bind")?;
            kassert_eq!(sys_mount(src, dst, reg(0), MS_BIND, reg(0)), 0);
            let name = ktest_user_path(2, b"/tmp/s2-bind/file")?;
            kassert_eq!(super::fd::sys_openat(Dirfd::Cwd, name, O(O::O_CREAT | O::O_RDWR), reg(0o600)), 4);
            kassert_eq!(
                sys_mount(reg(0), dst, reg(0), REMOUNT | MS_BIND | RDONLY, reg(0)),
                super::neg_errno(errno::EBUSY)
            );
            let directory_fd = ktest_open(9, b"/tmp/s2-bind", O::O_PATH | O::O_DIRECTORY).map_err(|_| "dirfd")?;
            let relative = ktest_user_path(10, b"file")?;
            let opened = super::fd::sys_openat(Dirfd::Fd(directory_fd), relative, O(0), reg(0));
            kassert_eq!(opened, 6);
            kassert_eq!(super::fd::sys_close(reg(opened)), 0);
            kassert_eq!(super::dir::sys_fchdir(directory_fd), 0);
            let buffer = process::KTEST_USER_VA + 3072;
            kassert_eq!(super::dir::sys_getcwd(reg(buffer), 64), 13);
            let mut display = [0; 13];
            crate::user::copy_from_user(&mut display, buffer).map_err(|_| "getcwd buffer")?;
            kassert_eq!(&display, b"/tmp/s2-bind\0");
            let home = ktest_user_path(11, b"/")?;
            kassert_eq!(super::dir::sys_chdir(home), 0);
            kassert_eq!(super::fd::sys_close(directory_fd), 0);
            kassert_eq!(super::fd::sys_close(reg(4)), 0);
            kassert_eq!(sys_mount(reg(0), dst, reg(0), REMOUNT | MS_BIND | RDONLY | NOSUID, reg(0)), 0);
            kassert_eq!(super::fd::sys_openat(Dirfd::Cwd, name, O(O::O_RDWR), reg(0)), super::neg_errno(errno::EROFS));
            let other = ktest_user_path(3, b"/tmp/s2-src/link")?;
            kassert_eq!(super::ns::sys_link(name, other), super::neg_errno(errno::EXDEV));
            kassert_eq!(super::ns::sys_rename(name, other), super::neg_errno(errno::EXDEV));
            // Foreign roots retained on an fd cannot become mount targets.
            let foreign = ktest_user_path(4, alloc::format!("/proc/self/fd/{}", outside.raw()).as_bytes())?;
            kassert_eq!(sys_mount(src, foreign, reg(0), MS_BIND, reg(0)), super::neg_errno(errno::EINVAL));
            kassert_eq!(sys_umount2(dst, lumen_vfs::mount::MNT_EXPIRE), super::neg_errno(errno::EINVAL));
            kassert_eq!(sys_mount(reg(0), dst, reg(0), PRIVATE | REC, reg(0)), 0);
            kassert_eq!(
                sys_mount(reg(0), dst, reg(0), lumen_vfs::mount::MS_SHARED, reg(0)),
                super::neg_errno(errno::EINVAL)
            );
            lumen_vfs::symlink_at(vfs::tables(), b"/tmp/s2-bind", start, b"/tmp/s2-mount-link")
                .map_err(|_| "mount symlink")?;
            let link = ktest_user_path(12, b"/tmp/s2-mount-link")?;
            kassert_eq!(sys_umount2(link, 8), super::neg_errno(errno::EINVAL));
            kassert_eq!(sys_mount(reg(0), dst, reg(0), PRIVATE, reg(0)), 0);
            kassert_eq!(sys_umount2(link, 2), 0);
            // New tmpfs storage is independent of its covered directory.
            let tmp = ktest_user_path(5, b"/tmp/s2-tmp")?;
            let kind = ktest_user_path(6, b"tmpfs")?;
            let data = ktest_user_path(7, b"size=1M,mode=0700")?;
            kassert_eq!(sys_mount(reg(0), tmp, kind, NOSUID | NODEV | NOEXEC | NOATIME, data), 0);
            let stat = process::KTEST_USER_VA + 4096;
            kassert_eq!(super::sys::sys_statfs(tmp, reg(stat)), 0);
            let mut flags = [0; 8];
            crate::user::copy_from_user(&mut flags, stat + 80).map_err(|_| "statfs flags")?;
            kassert_eq!(u64::from_ne_bytes(flags), 0x20 | NOSUID | NODEV | NOEXEC | NOATIME);
            let mounted = path(tmp, true, true).map_err(|_| "tmp path")?;
            kassert_eq!(mounted.inode().stat().map_err(|_| "mode")?.mode & 0o7777, 0o700);
            let held = lumen_vfs::OpenGuard::try_from_path(&mounted).map_err(|_| "mount user")?;
            kassert_eq!(sys_umount2(tmp, 0), super::neg_errno(errno::EBUSY));
            drop(held);
            drop(mounted);
            kassert_eq!(sys_umount2(tmp, 1), 0);
            kassert_eq!(super::fd::sys_close(outside), 0);
            for (name, directory) in [
                (b"/tmp/s2-mount-link".as_slice(), false),
                (b"/tmp/s2-src/file", false),
                (b"/tmp/s2-src", true),
                (b"/tmp/s2-bind", true),
                (b"/tmp/s2-tmp", true),
            ] {
                lumen_vfs::unlink_at(vfs::tables(), start, name, directory).map_err(|_| "cleanup")?;
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_chroot_preserves_cwd_and_clamps_absolute_paths() {
        use super::at::reg;
        use super::fd::ktest_user_path;
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let (old_root, old_cwd) = process::current_fs_paths();
            let start = lumen_vfs::resolve::LookupStart::Path { root: &old_root, start: &old_cwd };
            lumen_vfs::mkdir_at(vfs::tables(), start, b"/tmp/s2-chroot", 0o755, 0).map_err(|_| "mkdir")?;
            let dir = ktest_user_path(0, b"/tmp/s2-chroot")?;
            kassert_eq!(sys_chroot(dir), 0);
            let (root, cwd) = process::current_fs_paths();
            kassert_eq!(cwd, old_cwd);
            kassert!(root != old_root);
            let absolute = ktest_user_path(1, b"/../../../")?;
            kassert_eq!(path(absolute, true, true).map_err(|_| "root clamp")?, root);
            // An outside cwd still walks outside, matching Linux's chroot escape.
            let relative = ktest_user_path(2, b".")?;
            kassert_eq!(path(relative, true, true).map_err(|_| "outside cwd")?, old_cwd);
            process::current_process().change_root(old_root.clone()).map_err(|_| "restore root")?;
            lumen_vfs::unlink_at(vfs::tables(), start, b"/tmp/s2-chroot", true).map_err(|_| "cleanup")?;
            kassert_eq!(sys_umount2(reg(0), 0x8000), super::neg_errno(errno::EINVAL));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_proc_root_check_mnt_and_nsfd_setns() {
        use super::at::reg;
        use super::fd::{ktest_open, ktest_user_path};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let parent = process::current_process();
            let original = parent.mount_namespace();
            let pid = parent.pid();
            process::in_test_child_with(
                crate::linux::general::CLONE_NEWNS | crate::linux::general::SIGCHLD,
                move |_| {
                    let root = ktest_user_path(0, alloc::format!("/proc/{pid}/root").as_bytes())?;
                    let target = path(root, true, true).map_err(|_| "proc root")?;
                    kassert_eq!(
                        path(root, false, false)
                            .map_err(|_| "root link")?
                            .inode()
                            .readlink()
                            .map_err(|_| "readlink root")?,
                        b"/"
                    );
                    kassert_eq!(original.check_mnt(&target), Ok(()));
                    kassert_eq!(sys_mount(reg(0), root, reg(0), PRIVATE, reg(0)), super::neg_errno(errno::EINVAL));
                    kassert_eq!(sys_umount2(root, 2), super::neg_errno(errno::EINVAL));
                    let nsfd =
                        ktest_open(1, alloc::format!("/proc/{pid}/ns/mnt").as_bytes(), 0).map_err(|_| "ns open")?;
                    kassert_eq!(
                        super::cred::sys_setns(nsfd, crate::linux::general::CLONE_NEWUSER),
                        super::neg_errno(errno::EINVAL)
                    );
                    kassert_eq!(super::cred::sys_setns(nsfd, crate::linux::general::CLONE_NEWNS), 0);
                    kassert!(Arc::ptr_eq(&process::current_process().mount_namespace(), &original));
                    kassert_eq!(super::fd::sys_close(nsfd), 0);
                    Ok(())
                },
            )?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_pivot_root_rehomes_fs_and_detaches_old_tree() {
        use super::at::reg;
        use super::fd::ktest_user_path;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::resolve::LookupStart;
        process::in_test_process(|_| {
            let original = process::current_process().mount_namespace();
            let (boot_root, boot_cwd) = process::current_fs_paths();
            let boot = LookupStart::Path { root: &boot_root, start: &boot_cwd };
            lumen_vfs::mkdir_at(vfs::tables(), boot, b"/tmp/s2-pivot", 0o755, 0).map_err(|_| "mountpoint")?;
            kassert_eq!(super::cred::sys_unshare(crate::linux::general::CLONE_NEWNS), 0);
            let new = ktest_user_path(0, b"/tmp/s2-pivot")?;
            let kind = ktest_user_path(1, b"tmpfs")?;
            kassert_eq!(sys_mount(reg(0), new, kind, 0, reg(0)), 0);
            let root = path(new, true, true).map_err(|_| "new root")?;
            root.inode().mkdir(b"old", lumen_vfs::NewInode::root(0o755)).map_err(|_| "old dir")?;
            root.inode().create(b"marker", lumen_vfs::NewInode::root(0o644)).map_err(|_| "marker")?;
            let old = ktest_user_path(2, b"/tmp/s2-pivot/old")?;
            kassert_eq!(sys_pivot_root(new, old), 0);
            kassert_eq!(process::current_fs_paths(), (root.clone(), root.clone()));
            let marker = ktest_user_path(3, b"/marker")?;
            kassert!(path(marker, true, false).is_ok());
            let old = ktest_user_path(4, b"/old")?;
            kassert_eq!(sys_umount2(old, 2), 0);
            kassert_eq!(process::current_process().mount_namespace().mounts().len(), 1);
            let climb = ktest_user_path(5, b"/../../")?;
            kassert_eq!(path(climb, true, true).map_err(|_| "clamp")?, root);
            process::current_process().join_mount_namespace(original).map_err(|_| "restore")?;
            lumen_vfs::unlink_at(vfs::tables(), boot, b"/tmp/s2-pivot", true).map_err(|_| "cleanup")?;
            Ok(())
        })?
    }
);

/// Two binds of one tmpfs inode, each with independently mutable mount flags.
#[cfg(feature = "ktest")]
fn with_vm_mounts(
    check: impl FnOnce(UserPtr, UserPtr) -> Result<(), &'static str> + Send + 'static,
) -> Result<(), &'static str> {
    use super::at::reg;
    use super::fd::{ktest_open, ktest_user_path};
    use crate::kassert_eq;
    use lumen_vfs::{OpenFlags as O, resolve::LookupStart};
    process::in_test_process(move |_| {
        kassert_eq!(super::cred::sys_unshare(crate::linux::general::CLONE_NEWNS), 0);
        let (root, cwd) = process::current_fs_paths();
        let start = LookupStart::Path { root: &root, start: &cwd };
        for name in [b"/tmp/s2-vm-src".as_slice(), b"/tmp/s2-vm-a", b"/tmp/s2-vm-b"] {
            lumen_vfs::mkdir_at(vfs::tables(), start, name, 0o755, 0).map_err(|_| "mkdir")?;
        }
        let fd = ktest_open(0, b"/tmp/s2-vm-src/file", O::O_CREAT | O::O_RDWR)?;
        kassert_eq!(super::meta::sys_ftruncate(fd, 16 * 4096), 0);
        kassert_eq!(super::fd::sys_close(fd), 0);
        let src = ktest_user_path(0, b"/tmp/s2-vm-src")?;
        let a = ktest_user_path(1, b"/tmp/s2-vm-a")?;
        let b = ktest_user_path(2, b"/tmp/s2-vm-b")?;
        kassert_eq!(sys_mount(src, a, reg(0), MS_BIND, reg(0)), 0);
        kassert_eq!(sys_mount(src, b, reg(0), MS_BIND, reg(0)), 0);
        check(a, b)?;
        kassert_eq!(sys_umount2(a, 2), 0);
        kassert_eq!(sys_umount2(b, 2), 0);
        for (name, directory) in [
            (b"/tmp/s2-vm-src/file".as_slice(), false),
            (b"/tmp/s2-vm-src", true),
            (b"/tmp/s2-vm-a", true),
            (b"/tmp/s2-vm-b", true),
        ] {
            lumen_vfs::unlink_at(vfs::tables(), start, name, directory).map_err(|_| "cleanup")?;
        }
        Ok(())
    })?
}

crate::ktest!(
    fn mount_namespace_mmap_noexec_is_per_open_mount() {
        use super::at::reg;
        use super::fd::{ktest_open, ktest_user_path};
        use super::mem::{sys_mmap, sys_mprotect, sys_munmap};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::OpenFlags as O;
        with_vm_mounts(|a, b| {
            kassert_eq!(sys_mount(reg(0), a, reg(0), REMOUNT | MS_BIND | NOEXEC, reg(0)), 0);
            // nosuid does not prohibit executable mappings.
            kassert_eq!(sys_mount(reg(0), b, reg(0), REMOUNT | MS_BIND | NOSUID, reg(0)), 0);
            let denied = ktest_open(3, b"/tmp/s2-vm-a/file", O::O_RDONLY)?;
            let allowed = ktest_open(4, b"/tmp/s2-vm-b/file", O::O_RDONLY)?;
            kassert_eq!(sys_mmap(0, 4096, 5, 2, denied.raw() as u64, 0), super::neg_errno(errno::EPERM));
            let read = sys_mmap(0, 4096, 1, 2, denied.raw() as u64, 0);
            let exec = sys_mmap(0, 4096, 5, 2, allowed.raw() as u64, 0);
            kassert!((read as i64) > 0 && (exec as i64) > 0);
            kassert_eq!(super::fd::sys_close(denied), 0);
            kassert_eq!(super::fd::sys_close(allowed), 0);
            kassert_eq!(sys_mprotect(read, 4096, 5), super::neg_errno(errno::EACCES));
            kassert_eq!(sys_mprotect(exec, 4096, 1), 0);
            kassert_eq!(sys_mprotect(exec, 4096, 5), 0);
            // VM_MAYEXEC stays cleared even after the mount permits execution.
            kassert_eq!(sys_mount(reg(0), a, reg(0), REMOUNT | MS_BIND, reg(0)), 0);
            kassert_eq!(sys_mprotect(read, 4096, 5), super::neg_errno(errno::EACCES));
            kassert_eq!(sys_munmap(read, 4096), 0);
            kassert_eq!(sys_munmap(exec, 4096), 0);
            // /dev/zero's anonymous backing must retain the file's VM_MAYEXEC ceiling.
            let dev = ktest_user_path(5, b"/dev")?;
            kassert_eq!(sys_mount(dev, a, reg(0), MS_BIND, reg(0)), 0);
            kassert_eq!(sys_mount(reg(0), a, reg(0), REMOUNT | MS_BIND | NOEXEC, reg(0)), 0);
            let zero = ktest_open(6, b"/tmp/s2-vm-a/zero", O::O_RDONLY)?;
            for sharing in [1, 2] {
                kassert_eq!(sys_mmap(0, 4096, 5, sharing, zero.raw() as u64, 0), super::neg_errno(errno::EPERM));
                let read = sys_mmap(0, 4096, 1, sharing, zero.raw() as u64, 0);
                kassert!((read as i64) > 0);
                kassert_eq!(sys_mprotect(read, 4096, 5), super::neg_errno(errno::EACCES));
                kassert_eq!(sys_munmap(read, 4096), 0);
            }
            kassert_eq!(super::fd::sys_close(zero), 0);
            kassert_eq!(sys_umount2(a, 2), 0);
            Ok(())
        })
    }
);

crate::ktest!(
    fn mount_namespace_mmap_writers_follow_each_bind_through_unmap_and_fork() {
        use super::at::reg;
        use super::fd::ktest_open;
        use super::mem::{sys_madvise, sys_mmap, sys_mprotect, sys_mremap, sys_munmap};
        use crate::{kassert, kassert_eq};
        use lumen_vfs::OpenFlags as O;
        with_vm_mounts(|a, b| {
            let ro = ktest_open(3, b"/tmp/s2-vm-a/file", O::O_RDONLY)?;
            let reader = sys_mmap(0, 4096, 1, 2, ro.raw() as u64, 0);
            let fa = ktest_open(4, b"/tmp/s2-vm-a/file", O::O_RDWR)?;
            let fb = ktest_open(5, b"/tmp/s2-vm-b/file", O::O_RDWR)?;
            // Adjacent offsets would merge without the open-description identity.
            let ma = sys_mmap(0x5000_0000, 3 * 4096, 3, 0x100001, fa.raw() as u64, 0);
            let mb = sys_mmap(ma + 3 * 4096, 4096, 3, 1, fb.raw() as u64, 3 * 4096);
            kassert!((reader as i64) > 0 && (ma as i64) > 0);
            kassert_eq!(mb, ma + 3 * 4096);
            for fd in [ro, fa, fb] {
                kassert_eq!(super::fd::sys_close(fd), 0);
            }
            for target in [a, b] {
                kassert_eq!(
                    sys_mount(reg(0), target, reg(0), REMOUNT | MS_BIND | RDONLY, reg(0)),
                    super::neg_errno(errno::EBUSY)
                );
            }
            kassert_eq!(sys_mprotect(ma + 4096, 4096, 1), 0);
            kassert_eq!(sys_munmap(ma, 4096), 0);
            kassert_eq!(sys_munmap(ma + 2 * 4096, 4096), 0);
            kassert_eq!(
                sys_mount(reg(0), a, reg(0), REMOUNT | MS_BIND | RDONLY, reg(0)),
                super::neg_errno(errno::EBUSY)
            );
            let moved = sys_mremap(ma + 4096, 4096, 2 * 4096, 1, 0);
            kassert!((moved as i64) > 0);
            kassert_eq!(sys_madvise(moved, 2 * 4096, 10), 0); // MADV_DONTFORK
            let parent = process::current_process().address_space().ok_or("parent mm")?;
            let child = parent.fork_copy().map_err(|_| "fork")?;
            kassert_eq!(sys_munmap(moved, 2 * 4096), 0);
            // The read-only mapping and the child's other bind must not retain A's writer.
            kassert_eq!(sys_mount(reg(0), a, reg(0), REMOUNT | MS_BIND | RDONLY, reg(0)), 0);
            let ro = ktest_open(6, b"/tmp/s2-vm-a/file", O::O_RDONLY)?;
            kassert_eq!(sys_mmap(0, 4096, 3, 1, ro.raw() as u64, 0), super::neg_errno(errno::EACCES));
            let readonly = sys_mmap(0, 4096, 1, 1, ro.raw() as u64, 0);
            kassert!((readonly as i64) > 0);
            kassert_eq!(sys_mprotect(readonly, 4096, 3), super::neg_errno(errno::EACCES));
            kassert_eq!(super::fd::sys_close(ro), 0);
            // MAP_FIXED retires B's parent reference; the child still owns its own.
            kassert_eq!(sys_mmap(mb, 4096, 3, 0x32, u64::MAX, 0), mb);
            kassert_eq!(
                sys_mount(reg(0), b, reg(0), REMOUNT | MS_BIND | RDONLY, reg(0)),
                super::neg_errno(errno::EBUSY)
            );
            child.teardown();
            kassert_eq!(sys_mount(reg(0), b, reg(0), REMOUNT | MS_BIND | RDONLY, reg(0)), 0);
            for (addr, len) in [(reader, 4096), (readonly, 4096), (mb, 4096)] {
                kassert_eq!(sys_munmap(addr, len), 0);
            }
            Ok(())
        })
    }
);

crate::ktest!(
    fn mount_namespace_pty_keeps_readonly_bind_and_pins_mount() {
        use super::at::reg;
        use super::fd::{ktest_open, ktest_user_path};
        use crate::kassert_eq;
        use lumen_vfs::OpenFlags as O;
        with_vm_mounts(|a, _| {
            let master = ktest_open(3, b"/dev/ptmx", O::O_RDWR | O::O_NOCTTY)?;
            let number = process::KTEST_USER_VA + 3072;
            crate::user::copy_to_user(number, &0u32.to_ne_bytes()).map_err(|_| "unlock buffer")?;
            kassert_eq!(super::fd::sys_ioctl(master, crate::linux::ioctl::TIOCSPTLCK, number), 0);
            kassert_eq!(super::fd::sys_ioctl(master, crate::linux::ioctl::TIOCGPTN, number), 0);
            let mut bytes = [0; 4];
            crate::user::copy_from_user(&mut bytes, number).map_err(|_| "pty number")?;
            let source = ktest_user_path(4, b"/dev/pts")?;
            kassert_eq!(sys_mount(source, a, reg(0), MS_BIND, reg(0)), 0);
            kassert_eq!(sys_mount(reg(0), a, reg(0), MS_BIND | REMOUNT | RDONLY, reg(0)), 0);
            let name = alloc::format!("/tmp/s2-vm-a/{}", u32::from_ne_bytes(bytes));
            let slave = ktest_open(5, name.as_bytes(), O::O_RDWR | O::O_NOCTTY)?;
            kassert_eq!(super::meta::sys_fchmod(slave, reg(0o600)), super::neg_errno(errno::EROFS));
            kassert_eq!(sys_umount2(a, 0), super::neg_errno(errno::EBUSY));
            // A procfd reopen must carry the same read-only bind.
            let link = alloc::format!("/proc/self/fd/{}", slave.raw());
            let reopened = ktest_open(6, link.as_bytes(), O::O_RDWR | O::O_NOCTTY)?;
            kassert_eq!(super::meta::sys_fchmod(reopened, reg(0o600)), super::neg_errno(errno::EROFS));
            kassert_eq!(super::fd::sys_close(reopened), 0);
            kassert_eq!(super::fd::sys_close(slave), 0);
            kassert_eq!(sys_umount2(a, 0), 0);
            kassert_eq!(super::fd::sys_close(master), 0);
            Ok(())
        })
    }
);

crate::ktest!(
    fn mount_namespace_devpts_reuses_boot_filesystem() {
        use super::at::reg;
        use super::fd::ktest_user_path;
        use crate::{kassert, kassert_eq};
        with_vm_mounts(|a, b| {
            let kind = ktest_user_path(7, b"devpts")?;
            kassert_eq!(sys_mount(reg(0), a, kind, NOSUID, reg(0)), 0);
            kassert_eq!(sys_mount(reg(0), b, kind, 0, reg(0)), 0);
            let first = path(a, true, true).map_err(|_| "first pts")?;
            let second = path(b, true, true).map_err(|_| "second pts")?;
            let boot = vfs::namespace::initial()
                .map_err(|_| "initial")?
                .mounts()
                .into_iter()
                .find(|(path, _)| path.mount().filesystem().dev_id() == DevId::DEVPTS)
                .ok_or("boot pts")?
                .0;
            kassert!(Arc::ptr_eq(first.mount().filesystem(), boot.mount().filesystem()));
            kassert!(Arc::ptr_eq(second.mount().filesystem(), boot.mount().filesystem()));
            kassert!(first.mount().id() != second.mount().id());
            kassert_eq!(sys_umount2(a, MNT_DETACH), 0);
            kassert_eq!(sys_umount2(b, MNT_DETACH), 0);
            Ok(())
        })
    }
);

crate::ktest!(
    fn mount_namespace_nodev_bind_refuses_device_open() {
        use super::at::{Dirfd, reg};
        use super::fd::ktest_user_path;
        use crate::kassert_eq;
        with_vm_mounts(|a, _| {
            let dev = ktest_user_path(7, b"/dev")?;
            kassert_eq!(sys_mount(dev, a, reg(0), MS_BIND, reg(0)), 0);
            kassert_eq!(sys_mount(reg(0), a, reg(0), REMOUNT | MS_BIND | NODEV, reg(0)), 0);
            let null = ktest_user_path(8, b"/tmp/s2-vm-a/null")?;
            kassert_eq!(
                super::fd::sys_openat(Dirfd::Cwd, null, lumen_vfs::OpenFlags(0), reg(0)),
                super::neg_errno(errno::EACCES)
            );
            kassert_eq!(sys_umount2(a, MNT_DETACH), 0);
            Ok(())
        })
    }
);

crate::ktest!(
    fn mount_namespace_remount_type_and_privilege_errnos() {
        use super::at::reg;
        use super::fd::{ktest_open, ktest_user_path};
        use crate::kassert_eq;
        with_vm_mounts(|a, _| {
            let root = ktest_user_path(7, b"/")?;
            kassert_eq!(sys_mount(reg(0), a, reg(0), REMOUNT, reg(0)), super::neg_errno(errno::EINVAL));
            kassert_eq!(sys_mount(reg(0), root, reg(0), REMOUNT | RDONLY, reg(0)), 0);
            kassert_eq!(sys_mount(reg(0), root, reg(0), REMOUNT | MS_BIND, reg(0)), 0);
            let ext4 = ktest_user_path(8, b"ext4")?;
            let unknown = ktest_user_path(9, b"unknown-filesystem")?;
            kassert_eq!(sys_mount(reg(0), a, ext4, 0, reg(0)), super::neg_errno(errno::EINVAL));
            kassert_eq!(sys_mount(reg(0), a, reg(0), MOVE, reg(0)), super::neg_errno(errno::EINVAL));
            kassert_eq!(sys_mount(reg(0), a, unknown, 0, reg(0)), super::neg_errno(errno::ENODEV));
            let nsfd = ktest_open(10, b"/proc/self/ns/mnt", 0)?;
            let process = process::current_process();
            let saved = process.creds();
            process
                .update_creds(|creds| {
                    let bits = creds.caps().effective & !(1 << lumen_cred::CAP_SYS_CHROOT);
                    Ok((creds.capset(bits, creds.caps().permitted, 0).unwrap(), ()))
                })
                .map_err(|_| "remove chroot cap")?;
            kassert_eq!(
                super::cred::sys_setns(nsfd, crate::linux::general::CLONE_NEWNS),
                super::neg_errno(errno::EPERM)
            );
            process.update_creds(|_| Ok(((*saved).clone(), ()))).map_err(|_| "restore creds")?;
            kassert_eq!(super::fd::sys_close(nsfd), 0);
            let directory = path(a, true, true).map_err(|_| "directory")?;
            directory.inode().set_mode(0).map_err(|_| "deny search")?;
            process
                .update_creds(|_| Ok((lumen_cred::Creds::sandbox(1000, 1000, 0).unwrap(), ())))
                .map_err(|_| "unprivileged")?;
            let result = sys_chroot(a);
            process.update_creds(|_| Ok(((*saved).clone(), ()))).map_err(|_| "restore creds")?;
            directory.inode().set_mode(0o755).map_err(|_| "restore mode")?;
            kassert_eq!(result, super::neg_errno(errno::EACCES));
            Ok(())
        })
    }
);

crate::ktest!(
    fn mount_namespace_bind_waits_for_active_rename() {
        use super::at::reg;
        use super::fd::ktest_user_path;
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicBool;
        process::in_test_process(|_| {
            kassert_eq!(super::cred::sys_unshare(crate::linux::general::CLONE_NEWNS), 0);
            let source = ktest_user_path(0, b"/tmp")?;
            let ready = Arc::new(AtomicBool::new(false));
            let done = Arc::new(AtomicBool::new(false));
            let worker_ready = ready.clone();
            let worker_done = done.clone();
            RENAME_WAITED.store(false, Ordering::SeqCst);
            let worker = process::spawn_test_thread(move |_| {
                let _rename = lumen_vfs::namespace::RenameGuard::begin();
                worker_ready.store(true, Ordering::SeqCst);
                while !RENAME_WAITED.load(Ordering::SeqCst) && !worker_done.load(Ordering::SeqCst) {
                    crate::sched::yield_now();
                }
            })?;
            while !ready.load(Ordering::SeqCst) {
                crate::sched::yield_now();
            }
            let result = sys_mount(source, source, reg(0), MS_BIND, reg(0));
            done.store(true, Ordering::SeqCst);
            worker.join()?;
            kassert!(RENAME_WAITED.load(Ordering::SeqCst));
            kassert_eq!(result, 0);
            Ok(())
        })?
    }
);
crate::ktest!(
    fn mount_namespace_pivot_dot_detaches_old_root_and_keeps_marker() {
        use super::at::reg;
        use super::fd::ktest_user_path;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::resolve::LookupStart;
        process::in_test_process(|_| {
            let original = process::current_process().mount_namespace();
            let (boot_root, boot_cwd) = process::current_fs_paths();
            let boot = LookupStart::Path { root: &boot_root, start: &boot_cwd };
            lumen_vfs::mkdir_at(vfs::tables(), boot, b"/tmp/s2-pivot-dot", 0o755, 0).map_err(|_| "mountpoint")?;
            kassert_eq!(super::cred::sys_unshare(crate::linux::general::CLONE_NEWNS), 0);
            let new = ktest_user_path(0, b"/tmp/s2-pivot-dot")?;
            let kind = ktest_user_path(1, b"tmpfs")?;
            kassert_eq!(sys_mount(reg(0), new, kind, 0, reg(0)), 0);
            let root = path(new, true, true).map_err(|_| "new root")?;
            root.inode().create(b"marker", lumen_vfs::NewInode::root(0o644)).map_err(|_| "marker")?;
            kassert_eq!(super::dir::sys_chdir(new), 0);
            let dot = ktest_user_path(2, b".")?;
            kassert_eq!(sys_pivot_root(dot, dot), 0);
            kassert_eq!(process::current_fs_paths(), (root.clone(), root.clone()));
            let marker = ktest_user_path(3, b"/marker")?;
            kassert!(path(marker, true, false).is_ok());
            kassert_eq!(sys_umount2(dot, MNT_DETACH), 0);
            kassert_eq!(process::current_process().mount_namespace().root().map_err(|_| "namespace root")?, root);
            kassert!(path(marker, true, false).is_ok());
            kassert_eq!(process::current_process().mount_namespace().mounts().len(), 1);
            let climb = ktest_user_path(5, b"/../../")?;
            kassert_eq!(path(climb, true, true).map_err(|_| "clamp")?, root);
            process::current_process().join_mount_namespace(original).map_err(|_| "restore")?;
            lumen_vfs::unlink_at(vfs::tables(), boot, b"/tmp/s2-pivot-dot", true).map_err(|_| "cleanup")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_errno_order_preserves_source_and_shared_fs_errors() {
        use crate::kassert_eq;
        use crate::linux::general;
        process::in_test_process(|_| {
            let parent = process::current_process();
            let original = parent.mount_namespace();
            let foreign = original.root().map_err(|_| "root")?;
            let join = original.clone();
            process::in_test_child_with(general::CLONE_FS | general::SIGCHLD, move |_| {
                let child = process::current_process();
                child
                    .update_creds(|_| Ok((lumen_cred::Creds::sandbox(1656, 1656, 0).unwrap(), ())))
                    .map_err(|_| "drop caps")?;
                kassert_eq!(child.join_mount_namespace(join), Err(VfsError::Inval));
                Ok(())
            })?;
            let (ns, fs) = parent.prepare_mount_namespace().map_err(|_| "copy")?;
            parent.install_mount_namespace(ns, fs);
            kassert_eq!(mount_at(b"/missing-s2-source", &foreign, b"", MS_BIND, b""), Err(VfsError::NoEnt));
            kassert_eq!(mount_at(b"", &foreign, b"missing-fs", 0, b""), Err(VfsError::NoDev));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn mount_namespace_chroot_plain_directory_names_exe_cwd_and_root() {
        use super::at::reg;
        use super::fd::ktest_user_path;
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{OpenFlags, resolve::LookupStart};
        process::in_test_process(|_| {
            let process = process::current_process();
            let original = process.mount_namespace();
            kassert_eq!(super::cred::sys_unshare(crate::linux::general::CLONE_NEWNS), 0);
            let (root, cwd) = process::current_fs_paths();
            let start = LookupStart::Path { root: &root, start: &cwd };
            for name in [b"/tmp/jail".as_slice(), b"/tmp/jail/bin", b"/tmp/jail/proc"] {
                lumen_vfs::mkdir_at(vfs::tables(), start, name, 0o755, 0).map_err(|_| "mkdir jail")?;
            }
            let file = process::open_kernel_file(b"/tmp/jail/bin/app", OpenFlags::O_CREAT | OpenFlags::O_RDWR, 0o700)
                .map_err(|_| "exe file")?;
            process::set_exe_location(file.open_guard().path());
            let checked = (|| {
                let proc = ktest_user_path(0, b"/proc")?;
                let proc_target = ktest_user_path(1, b"/tmp/jail/proc")?;
                kassert_eq!(sys_mount(proc, proc_target, reg(0), MS_BIND, reg(0)), 0);
                let jail = ktest_user_path(2, b"/tmp/jail")?;
                kassert!(!path(jail, true, true).map_err(|_| "jail path")?.is_mount_root());
                kassert_eq!(sys_chroot(jail), 0);
                let buffer = process::KTEST_USER_VA + 3072;
                // chroot preserves the outside cwd, which getcwd must reject.
                kassert_eq!(super::dir::sys_getcwd(reg(buffer), 64), super::neg_errno(errno::ENOENT));
                let bin = ktest_user_path(3, b"/bin")?;
                kassert_eq!(super::dir::sys_chdir(bin), 0);
                let (reader_root, reader_cwd) = process::current_fs_paths();
                let start = LookupStart::Path { root: &reader_root, start: &reader_cwd };
                for (link, expected) in [
                    (b"/proc/self/exe".as_slice(), b"/bin/app".as_slice()),
                    (b"/proc/self/cwd", b"/bin"),
                    (b"/proc/self/root", b"/"),
                ] {
                    kassert_eq!(lumen_vfs::readlink_at(vfs::tables(), start, link).map_err(|_| "readlink")?, expected);
                }
                kassert_eq!(super::dir::sys_getcwd(reg(buffer), 64), 5);
                let mut display = [0; 5];
                crate::user::copy_from_user(&mut display, buffer).map_err(|_| "getcwd buffer")?;
                kassert_eq!(&display, b"/bin\0");
                // A deleted file still starts its upward name walk inside jail.
                lumen_vfs::unlink_at(vfs::tables(), start, b"/bin/app", false).map_err(|_| "unlink exe")?;
                kassert_eq!(
                    lumen_vfs::readlink_at(vfs::tables(), start, b"/proc/self/exe").map_err(|_| "deleted exe")?,
                    b"/bin/app (deleted)"
                );
                Ok(())
            })();
            process.join_mount_namespace(original).map_err(|_| "restore namespace")?;
            process::set_exe_location(None);
            drop(file);
            let (root, cwd) = process::current_fs_paths();
            let start = LookupStart::Path { root: &root, start: &cwd };
            let _ = lumen_vfs::unlink_at(vfs::tables(), start, b"/tmp/jail/bin/app", false);
            for name in [b"/tmp/jail/proc".as_slice(), b"/tmp/jail/bin", b"/tmp/jail"] {
                lumen_vfs::unlink_at(vfs::tables(), start, name, true).map_err(|_| "cleanup jail")?;
            }
            checked
        })?
    }
);
