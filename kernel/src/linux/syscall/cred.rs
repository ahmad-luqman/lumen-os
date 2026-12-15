//! Credential ABI adapters. Decisions follow Linux v6.12 `kernel/sys.c`,
//! `kernel/capability.c` and `security/commoncap.c` in `lumen-cred`.
use super::{finish, neg_errno};
use crate::linux::{errno, general, process};
use core::sync::atomic::Ordering;
use lumen_cred::{Ambient, Creds, Error, SECBIT_KEEP_CAPS};

pub(super) fn error(error: Error) -> u32 {
    match error {
        Error::Invalid => errno::EINVAL,
        Error::Permission => errno::EPERM,
        Error::Access => errno::EACCES,
    }
}

pub(super) fn change(f: impl Fn(&Creds) -> Result<Creds, Error>) -> u64 {
    finish(process::current_process().update_creds(|old| f(old).map(|new| (new, 0)).map_err(error)))
}

pub(super) fn sys_getuid() -> u64 {
    let c = crate::vfs::cred::current();
    u64::from(c.visible_id(c.uids().real))
}
pub(super) fn sys_geteuid() -> u64 {
    let c = crate::vfs::cred::current();
    u64::from(c.visible_id(c.uids().effective))
}
pub(super) fn sys_getgid() -> u64 {
    let c = crate::vfs::cred::current();
    u64::from(c.visible_id(c.gids().real))
}
pub(super) fn sys_getegid() -> u64 {
    let c = crate::vfs::cred::current();
    u64::from(c.visible_id(c.gids().effective))
}
pub(super) fn sys_setuid(a: u32) -> u64 {
    change(|c| c.setuid(a))
}
pub(super) fn sys_setgid(a: u32) -> u64 {
    change(|c| c.setgid(a))
}
pub(super) fn sys_setreuid(a: u32, b: u32) -> u64 {
    change(|c| c.setreuid(a, b))
}
pub(super) fn sys_setregid(a: u32, b: u32) -> u64 {
    change(|c| c.setregid(a, b))
}
pub(super) fn sys_setresuid(a: u32, b: u32, d: u32) -> u64 {
    change(|c| c.setresuid(a, b, d))
}
pub(super) fn sys_setresgid(a: u32, b: u32, d: u32) -> u64 {
    change(|c| c.setresgid(a, b, d))
}

/// Returns None for options implemented by the task/name prctl adapter.
pub(super) fn prctl(option: u32, a: u64, b: u64, c: u64, d: u64) -> Option<u64> {
    let p = process::current_process();
    let caps = crate::vfs::cred::current();
    let value = u32::try_from(a).unwrap_or(u32::MAX);
    Some(match option {
        3 => u64::from(p.dumpable.load(Ordering::Acquire)), // GET_DUMPABLE
        4 => {
            if a > 1 {
                return Some(neg_errno(errno::EINVAL));
            }
            p.dumpable.store(a as u8, Ordering::Release);
            0
        }
        7 => u64::from(caps.securebits() & SECBIT_KEEP_CAPS != 0),
        8 => change(|old| old.set_keepcaps(value)),
        23 => finish(caps.read_bounding(value).map(u64::from).map_err(error)),
        24 => change(|old| old.drop_bounding(value)),
        27 => u64::from(caps.securebits()),
        28 => change(|old| old.set_securebits(value)),
        38 => {
            if a != 1 || b != 0 || c != 0 || d != 0 {
                return Some(neg_errno(errno::EINVAL));
            }
            p.no_new_privs.store(true, Ordering::Release);
            0
        }
        39 => {
            if a != 0 || b != 0 || c != 0 || d != 0 {
                return Some(neg_errno(errno::EINVAL));
            }
            u64::from(p.no_new_privs.load(Ordering::Acquire))
        }
        47 => {
            // PR_CAP_AMBIENT
            if c != 0 || d != 0 || (a == 4 && b != 0) {
                return Some(neg_errno(errno::EINVAL));
            }
            if a == 4 {
                return Some(change(|old| old.ambient(Ambient::Clear)));
            }
            let cap = u32::try_from(b).unwrap_or(u32::MAX);
            match a {
                1 => finish(caps.ambient_is_set(cap).map(u64::from).map_err(error)),
                2 => change(|old| old.ambient(Ambient::Raise(cap))),
                3 => change(|old| old.ambient(Ambient::Lower(cap))),
                _ => neg_errno(errno::EINVAL),
            }
        }
        _ => return None,
    })
}

/// Namespace validation order from Linux v6.12 `kernel/nsproxy.c`.
/// Child user namespace capabilities intentionally confer no authority.
/// Legacy clone callers must remove CSIGNAL; unshare has no signal byte.
pub(crate) fn namespace_flags(flags: u32) -> Result<(), u32> {
    let other = general::CLONE_NEWNS
        | general::CLONE_NEWNET
        | general::CLONE_NEWCGROUP
        | general::CLONE_NEWPID
        | general::CLONE_NEWUTS
        | general::CLONE_NEWIPC
        | general::CLONE_NEWTIME;
    if flags & other != 0
        && (flags & general::CLONE_NEWUSER != 0 || !crate::vfs::cred::current().capable(lumen_cred::CAP_SYS_ADMIN))
    {
        return Err(errno::EPERM);
    }
    if flags & (other & !(general::CLONE_NEWCGROUP | general::CLONE_NEWNS | general::CLONE_NEWNET)) != 0 {
        return Err(errno::EINVAL);
    }
    Ok(())
}

pub(crate) fn child_namespace(old: &Creds) -> Result<Creds, u32> {
    old.new_user_namespace(lumen_vfs::procfs::allocate_ns_ino().map_err(|_| errno::ENOSPC)?).map_err(error)
}

pub(super) fn sys_unshare(flags: u32) -> u64 {
    finish((|| {
        const NOOPS: u32 = general::CLONE_THREAD | general::CLONE_SIGHAND | general::CLONE_VM | general::CLONE_SYSVSEM;
        const NAMESPACES: u32 = general::CLONE_NEWUSER
            | general::CLONE_NEWCGROUP
            | general::CLONE_NEWNS
            | general::CLONE_NEWNET
            | general::CLONE_NEWUTS
            | general::CLONE_NEWIPC
            | general::CLONE_NEWPID
            | general::CLONE_NEWTIME;
        if flags & !(NAMESPACES | NOOPS | general::CLONE_FILES | general::CLONE_FS) != 0 {
            return Err(errno::EINVAL);
        }
        let p = process::current_process();
        if flags & general::CLONE_NEWUSER != 0 && p.address_space().is_some_and(|mm| mm.has_device_mappings()) {
            return Err(errno::EPERM);
        }
        if flags & ((NOOPS & !general::CLONE_SYSVSEM) | general::CLONE_NEWUSER) != 0 && p.has_extra_threads() {
            return Err(errno::EINVAL);
        }
        if flags & general::CLONE_VM != 0 && p.address_space().is_some_and(|mm| mm.users() > 1) {
            return Err(errno::EINVAL);
        }
        namespace_flags(flags)?;
        let files = if flags & general::CLONE_FILES != 0 { Some(process::prepare_exec_files()?) } else { None };
        let mount = if flags & general::CLONE_NEWNS != 0 {
            Some(p.prepare_mount_namespace().map_err(lumen_vfs::VfsError::to_errno)?)
        } else {
            None
        };
        let net = if flags & general::CLONE_NEWNET != 0 {
            Some(crate::net::namespace::NetNs::new(0, None).map_err(|_| errno::ENOMEM)?)
        } else {
            None
        };
        let fs = if mount.is_none() && flags & (general::CLONE_FS | general::CLONE_NEWUSER) != 0 {
            Some(p.prepare_unshare_fs().map_err(lumen_vfs::VfsError::to_errno)?)
        } else {
            None
        };
        if flags & general::CLONE_NEWUSER != 0 {
            p.update_creds(|old| child_namespace(old).map(|new| (new, ())))?;
        }
        // No fallible operation follows the credential publication.
        if let Some(net) = net {
            p.install_net_namespace(net);
        }
        if let Some(files) = files {
            process::commit_unshare(files);
        }
        if let Some(fs) = fs {
            p.commit_unshare_fs(fs);
        }
        if let Some((namespace, fs)) = mount {
            p.install_mount_namespace(namespace, fs);
        }
        Ok(0)
    })())
}

pub(super) fn sys_setns(fd: super::at::Fd, kind: u32) -> u64 {
    finish((|| {
        let file = fd.file()?;
        let inode = file.inode().as_ref();
        if let Some(namespace) = crate::vfs::procfs::net_namespace(inode) {
            if kind != 0 && kind != general::CLONE_NEWNET {
                return Err(errno::EINVAL);
            }
            namespace_flags(general::CLONE_NEWNET)?;
            process::current_process().install_net_namespace(namespace);
            return Ok(0);
        }
        if let Some(namespace) = crate::vfs::procfs::mount_namespace(inode) {
            if kind != 0 && kind != general::CLONE_NEWNS {
                return Err(errno::EINVAL);
            }
            process::current_process().join_mount_namespace(namespace).map_err(lumen_vfs::VfsError::to_errno)?;
            return Ok(0);
        }
        let Some(ns) = crate::vfs::procfs::user_namespace_id(inode) else {
            let flag = crate::vfs::procfs::namespace_flag(inode).ok_or(errno::EINVAL)?;
            if kind != 0 && kind != flag {
                return Err(errno::EINVAL);
            }
            namespace_flags(flag)?;
            return Err(errno::EINVAL);
        };
        if kind != 0 && kind != general::CLONE_NEWUSER {
            return Err(errno::EINVAL);
        }
        let p = process::current_process();
        if p.address_space().is_some_and(|mm| mm.has_device_mappings()) {
            return Err(errno::EPERM);
        }
        let own = crate::vfs::cred::current().user_ns().id();
        if ns == own || p.has_extra_threads() || p.shared_fs() {
            return Err(errno::EINVAL);
        }
        Err(errno::EPERM)
    })())
}

#[cfg(feature = "ktest")]
mod tests {
    use super::*;
    use crate::{kassert, kassert_eq};
    use alloc::sync::Arc;
    use core::sync::atomic::AtomicU32;
    use lumen_cred::*;

    crate::ktest!(
        fn credentials_anonymous_pipe_and_socket_creator_fsids() {
            use super::super::{at, fd, meta, pipe, socket};
            use crate::linux::net;
            use lumen_vfs::OpenFlags;
            process::in_test_process(|_| {
                let base = process::KTEST_USER_VA;
                // Keep a root-owned listener across both credential changes:
                // accept must use the accepting caller, not the listener owner.
                let listener = socket::sys_socket(net::AF_UNIX as i32, net::SOCK_STREAM as i32, 0);
                kassert!((listener as i64) >= 0);
                let name = b"\x01\x00\x00cred-owner-accept";
                crate::user::copy_to_user(base + 512, name).map_err(|_| "address")?;
                kassert_eq!(socket::sys_bind(at::reg(listener), at::reg(base + 512), name.len() as i32), 0);
                kassert_eq!(socket::sys_listen(at::reg(listener), 2), 0);
                // First exercise an unprivileged owner, then distinguish fs IDs
                // from real/effective IDs and from each other.
                for (creds, uid, gid) in [
                    (Creds::sandbox(1000, 1000, 0).map_err(|_| "sandbox")?, 1000, 1000),
                    (Creds::root().setfsgid(2000).1.setfsuid(1000).1, 1000, 2000),
                ] {
                    kassert_eq!(change(|_| Ok(creds.clone())), 0);
                    let check = |number: u64| -> Result<(), &'static str> {
                        kassert!((number as i64) >= 0);
                        kassert_eq!(fd::sys_fstat(at::reg(number), at::reg(base + 256)), 0);
                        // SAFETY: Linux stat contains only integers with explicit
                        // padding fields; every bit pattern is valid.
                        let st = unsafe { super::super::copy_pod_from_user::<general::stat>(base + 256) }
                            .map_err(|_| "stat")?;
                        kassert_eq!((st.st_uid, st.st_gid), (uid, gid));
                        kassert_eq!(meta::sys_fchmod(at::reg(number), at::reg(0o600)), 0);
                        kassert_eq!(meta::sys_fchown(at::reg(number), uid, gid), 0);
                        Ok(())
                    };
                    kassert_eq!(pipe::sys_pipe2(at::reg(base), OpenFlags::from_bits(0)), 0);
                    // SAFETY: two i32s have no padding and all bit patterns are valid.
                    let ends =
                        unsafe { super::super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "pipe ends")?;
                    for end in ends {
                        check(end as u64)?;
                    }
                    let path = alloc::format!("/proc/self/fd/{}\0", ends[0]);
                    crate::user::copy_to_user(base + 64, path.as_bytes()).map_err(|_| "procfd path")?;
                    let reopened =
                        fd::sys_open(at::reg(base + 64), OpenFlags::from_bits(general::O_RDONLY), at::reg(0));
                    kassert!((reopened as i64) >= 0);
                    kassert_eq!(fd::sys_close(at::reg(reopened)), 0);
                    for end in ends {
                        kassert_eq!(fd::sys_close(at::reg(end as u64)), 0);
                    }
                    let client = socket::sys_socket(net::AF_UNIX as i32, net::SOCK_STREAM as i32, 0);
                    check(client)?;
                    kassert_eq!(socket::sys_connect(at::reg(client), at::reg(base + 512), name.len() as i32), 0);
                    let accepted = socket::sys_accept(at::reg(listener), at::reg(0), at::reg(0));
                    check(accepted)?;
                    kassert_eq!(fd::sys_close(at::reg(accepted)), 0);
                    kassert_eq!(fd::sys_close(at::reg(client)), 0);
                    kassert_eq!(
                        socket::sys_socketpair(net::AF_UNIX as i32, net::SOCK_STREAM as i32, 0, at::reg(base)),
                        0
                    );
                    // SAFETY: two i32s have no padding and all bit patterns are valid.
                    let pair =
                        unsafe { super::super::copy_pod_from_user::<[i32; 2]>(base) }.map_err(|_| "socket pair")?;
                    for end in pair {
                        check(end as u64)?;
                        kassert_eq!(fd::sys_close(at::reg(end as u64)), 0);
                    }
                }
                kassert_eq!(fd::sys_close(at::reg(listener)), 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_linkat_nonempty_path_ignores_empty_path_flag() {
            use super::super::{at, ns};
            process::in_test_process(|_| {
                let base = process::KTEST_USER_VA;
                let source = b"/tmp/cred-link-nonempty-source";
                let dest = b"/tmp/cred-link-nonempty-dest";
                let file = process::open_kernel_file(source, general::O_CREAT, 0o600).map_err(|_| "source")?;
                let ino = file.inode().ino();
                crate::user::copy_to_user(base, b"/tmp/cred-link-nonempty-source\0").map_err(|_| "old path")?;
                crate::user::copy_to_user(base + 64, b"/tmp/cred-link-nonempty-dest\0").map_err(|_| "new path")?;
                kassert_eq!(
                    ns::sys_linkat(
                        at::reg(u64::MAX),
                        at::reg(base),
                        at::reg((-100i64) as u64),
                        at::reg(base + 64),
                        at::reg(u64::from(general::AT_EMPTY_PATH))
                    ),
                    0
                );
                let linked = process::open_kernel_file(dest, general::O_RDONLY, 0).map_err(|_| "dest")?;
                kassert_eq!(linked.inode().ino(), ino);
                kassert_eq!(file.inode().stat().map_err(|_| "nlink")?.nlink, 2);
                drop(linked);
                drop(file);
                for path in [dest.as_slice(), source.as_slice()] {
                    lumen_vfs::ops::unlink_at(crate::vfs::tables(), None, path, false).map_err(|_| "unlink")?;
                }
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_linkat_open_creds_noexec_and_readonly_order() {
            use super::super::{at, meta, ns, stat};
            use lumen_vfs::{VfsCacheOps, mount::MountPolicy};
            process::in_test_process(|_| {
                kassert_eq!(change(|_| Creds::sandbox(1000, 1000, 0)), 0);
                let base = process::KTEST_USER_VA;
                crate::user::copy_to_user(base, b"\0").map_err(|_| "empty")?;
                crate::user::copy_to_user(base + 16, b"/tmp/cred-link-dest\0").map_err(|_| "dest")?;
                crate::user::copy_to_user(base + 80, b"/tmp/cred-link-source\0").map_err(|_| "source")?;
                let file = process::open_kernel_file(b"/tmp/cred-link-source", general::O_CREAT, 0o755)
                    .map_err(|_| "create")?;
                let inode = file.inode().clone();
                let fd = process::install_current_fd(file, false).map_err(|_| "fd")?;
                let link = |fd: i32| {
                    ns::sys_linkat(
                        at::reg(fd as u64),
                        at::reg(base),
                        at::reg((-100i64) as u64),
                        at::reg(base + 16),
                        at::reg(u64::from(general::AT_EMPTY_PATH)),
                    )
                };
                kassert_eq!(link(fd), 0);
                lumen_vfs::ops::unlink_at(crate::vfs::tables(), None, b"/tmp/cred-link-dest", false)
                    .map_err(|_| "unlink dest")?;
                // Equal-valued credentials still have a new identity after commit.
                kassert_eq!(change(|c| c.capset(0, 0, 0)), 0);
                kassert_eq!(link(fd), neg_errno(errno::ENOENT));
                kassert_eq!(link(777), neg_errno(errno::EBADF));
                // Keep cwd and destination on the same mount: EXDEV precedes
                // the directory EPERM that this cwd-branch test exercises.
                let cwd = lumen_vfs::OpenGuard::try_new(crate::vfs::resolve_path_from_root("/tmp").map_err(|_| "tmp")?)
                    .map_err(|_| "cwd guard")?;
                process::set_current_cwd(process::Cwd::new(cwd, b"/tmp").map_err(|_| "cwd")?);
                kassert_eq!(link(-100), neg_errno(errno::EPERM));
                let policy = crate::vfs::tables().mount_policy(inode.dev_id()).ok_or("mount")?;
                let old = policy.flags();
                let access = || stat::sys_faccessat(at::reg((-100i64) as u64), at::reg(base + 80), at::reg(1));
                let result = (|| {
                    kassert_eq!(access(), 0);
                    policy.set_flags(old | MountPolicy::NOEXEC).map_err(|_| "noexec")?;
                    kassert_eq!(access(), neg_errno(errno::EACCES));
                    inode.set_mode(0o555).map_err(|_| "mode")?;
                    kassert_eq!(meta::sys_chown(at::reg(base + 80), 0, u32::MAX), neg_errno(errno::EPERM));
                    kassert_eq!(meta::sys_truncate(at::reg(base + 80), 0), neg_errno(errno::EACCES));
                    policy.set_flags(old | MountPolicy::RDONLY | MountPolicy::NOEXEC).map_err(|_| "readonly noexec")?;
                    kassert_eq!(
                        stat::sys_faccessat(at::reg((-100i64) as u64), at::reg(base + 80), at::reg(3)),
                        neg_errno(errno::EACCES)
                    );
                    policy.set_flags(old | MountPolicy::RDONLY).map_err(|_| "readonly")?;
                    kassert_eq!(meta::sys_chown(at::reg(base + 80), 0, u32::MAX), neg_errno(errno::EROFS));
                    kassert_eq!(meta::sys_truncate(at::reg(base + 80), 0), neg_errno(errno::EROFS));
                    Ok(())
                })();
                policy.set_flags(old).map_err(|_| "restore mount")?;
                process::close_current_fd(fd).map_err(|_| "close")?;
                lumen_vfs::ops::unlink_at(crate::vfs::tables(), None, b"/tmp/cred-link-source", false)
                    .map_err(|_| "unlink source")?;
                result
            })?
        }
    );

    crate::ktest!(
        fn credentials_memfd_syscall_owner_chmod_chown() {
            process::in_test_process(|_| {
                kassert_eq!(change(|_| Creds::sandbox(1000, 1000, 0)), 0);
                let addr = process::KTEST_USER_VA;
                crate::user::copy_to_user(addr, b"cred-memfd\0").map_err(|_| "name")?;
                let fd = super::super::mem::sys_memfd_create(super::super::at::reg(addr), 0);
                kassert!((fd as i64) >= 0);
                let file = process::current_file(fd as i32).ok_or("memfd")?;
                let meta = file.inode().stat().map_err(|_| "stat")?;
                kassert_eq!((meta.uid, meta.gid), (1000, 1000));
                kassert_eq!(super::super::meta::sys_fchmod(super::super::at::reg(fd), super::super::at::reg(0o600)), 0);
                kassert_eq!(super::super::meta::sys_fchown(super::super::at::reg(fd), 1000, 1000), 0);
                process::close_current_fd(fd as i32).map_err(|_| "close")?;
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_namespace_errno_order_and_single_thread_noops() {
            process::in_test_process(|_| {
                kassert_eq!(change(|_| Creds::sandbox(1000, 1000, 0)), 0);
                kassert_eq!(
                    sys_unshare(
                        general::CLONE_THREAD | general::CLONE_SIGHAND | general::CLONE_VM | general::CLONE_SYSVSEM
                    ),
                    0
                );
                kassert_eq!(sys_unshare(general::CLONE_NEWNS | 1), neg_errno(errno::EINVAL));
                for flags in [general::CLONE_NEWNS | general::CLONE_FS, general::CLONE_NEWUSER | general::CLONE_FS] {
                    kassert_eq!(process::clone_flags(flags | general::SIGCHLD, 0).err(), Some(errno::EINVAL));
                }
                let sibling = process::add_ktest_thread(&process::current_process())?;
                let sem = sys_unshare(general::CLONE_SYSVSEM);
                process::remove_ktest_thread(&sibling);
                kassert_eq!(sem, 0);
                for flags in [general::CLONE_THREAD, general::CLONE_SIGHAND] {
                    kassert_eq!(process::clone_flags(flags | general::CLONE_NEWNET, 0).err(), Some(errno::EINVAL));
                }
                process::in_test_child_with(general::CLONE_VM | general::SIGCHLD, |_| {
                    kassert_eq!(sys_unshare(general::CLONE_VM), neg_errno(errno::EINVAL));
                    Ok(())
                })?;
                kassert_eq!(prctl(24, 99, 0, 0, 0), Some(neg_errno(errno::EPERM)));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_tty_signal_privileged_cross_uid() {
            process::in_test_process(|pid| {
                use lumen_signal::{Blocked, SigSet, Signal};
                process::set_current_blocked(Blocked::new(SigSet::of(&[Signal::WINCH])));
                process::in_test_child(move |_| {
                    process::setpgid(0, 0).map_err(|_| "separate group")?;
                    kassert_eq!(change(|_| Creds::sandbox(1000, 1000, 0)), 0);
                    kassert_eq!(
                        process::send_process_checked(
                            -(pid as i32),
                            Ok(None),
                            lumen_signal::pending::SenderClass::SiUser
                        ),
                        Err(errno::EPERM)
                    );
                    kassert_eq!(super::super::signal::sys_tkill(pid as i32, 0), neg_errno(errno::EPERM));
                    kassert_eq!(super::super::signal::sys_tgkill(pid as i32, pid as i32, 0), neg_errno(errno::EPERM));
                    kassert_eq!(
                        process::send_process_checked(-1, Ok(None), lumen_signal::pending::SenderClass::SiUser),
                        Ok(())
                    );
                    process::tty_signal(-(pid as i32), Signal::WINCH);
                    Ok(())
                })?;
                kassert!(process::current_pending().contains(Signal::WINCH));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_commit_dumpable_and_all_pdeath_signals() {
            process::in_test_process(|_| {
                let p = process::current_process();
                let sibling = process::add_ktest_thread(&p)?;
                process::current_thread().set_pdeath_signal(Some(lumen_signal::Signal::TERM));
                sibling.set_pdeath_signal(Some(lumen_signal::Signal::TERM));
                p.dumpable.store(1, Ordering::Release);
                let changed = sys_setresuid(1234, 1234, 1234);
                let snapshot = p.creds();
                let dumpable = p.dumpable.load(Ordering::Acquire);
                let sibling_signal = sibling.pdeath_signal();
                process::remove_ktest_thread(&sibling);
                kassert_eq!(changed, 0);
                kassert_eq!(snapshot.uids(), Ids::all(1234));
                kassert_eq!(dumpable, 0);
                kassert_eq!(process::current_thread().pdeath_signal(), None);
                kassert_eq!(sibling_signal, None);
                kassert_eq!(sys_setuid(0), neg_errno(errno::EPERM));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_compare_and_swap_retries_racing_threads() {
            process::in_test_process(|_| {
                let phase = Arc::new(AtomicU32::new(0));
                let gate = phase.clone();
                let worker = process::spawn_test_thread(move |_| {
                    let mut attempts = 0;
                    process::current_process()
                        .update_creds(|old| {
                            attempts += 1;
                            if attempts == 1 {
                                gate.store(1, Ordering::Release);
                                while gate.load(Ordering::Acquire) != 2 {
                                    crate::sched::yield_now();
                                }
                            }
                            old.setresuid(INVALID_ID, INVALID_ID, 42).map(|new| (new, ())).map_err(error)
                        })
                        .map_err(|_| "setresuid")?;
                    Ok::<_, &'static str>(attempts)
                })?;
                while phase.load(Ordering::Acquire) != 1 {
                    crate::sched::yield_now();
                }
                let bit = 1 << CAP_NET_RAW;
                let ret = change(|c| c.capset(c.caps().effective & !bit, c.caps().permitted & !bit, 0));
                phase.store(2, Ordering::Release);
                let attempts = worker.join()??;
                kassert_eq!(ret, 0);
                kassert!(attempts >= 2);
                let c = crate::vfs::cred::current();
                kassert_eq!(c.uids().saved, 42);
                kassert_eq!(c.caps().permitted & bit, 0);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_child_namespace_ids_caps_and_net_admin() {
            process::in_test_process(|_| {
                kassert_eq!(sys_unshare(general::CLONE_NEWUSER | general::CLONE_NEWNS), neg_errno(errno::EPERM));
                kassert_eq!(sys_unshare(general::CLONE_NEWNS), 0);
                kassert_eq!(sys_unshare(general::CLONE_NEWTIME), neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::SIGCHLD), neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::CLONE_NEWUSER | general::CLONE_NEWTIME), neg_errno(errno::EPERM));
                kassert_eq!(sys_unshare(general::CLONE_NEWCGROUP), 0);
                let sibling = process::add_ktest_thread(&process::current_process())?;
                let refused = sys_unshare(general::CLONE_NEWUSER);
                process::remove_ktest_thread(&sibling);
                kassert_eq!(refused, neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::CLONE_NEWUSER), 0);
                kassert_eq!(sys_getuid(), 65534);
                kassert_eq!(sys_setuid(0), neg_errno(errno::EINVAL));
                kassert_eq!(super::super::sys::sys_setfsuid(0), 65534);
                use super::super::at::reg;
                let header = process::KTEST_USER_VA;
                let data = header + 16;
                let mut bytes = [0u8; 8];
                bytes[..4].copy_from_slice(&general::_LINUX_CAPABILITY_VERSION_3.to_ne_bytes());
                crate::user::copy_to_user(header, &bytes).map_err(|_| "cap header")?;
                kassert_eq!(super::super::sys::sys_capget(reg(header), reg(data)), 0);
                let mut sets = [0; 24];
                crate::user::copy_from_user(&mut sets, data).map_err(|_| "cap data")?;
                kassert_eq!(u32::from_ne_bytes(sets[..4].try_into().unwrap()), u32::MAX);
                kassert_eq!(u32::from_ne_bytes(sets[12..16].try_into().unwrap()), 0x1ff);
                sets[..4].fill(0);
                sets[12..16].fill(0);
                crate::user::copy_to_user(data, &sets).map_err(|_| "capset data")?;
                kassert_eq!(super::super::sys::sys_capset(reg(header), reg(data)), 0);
                kassert_eq!(super::super::proc::sys_setgroups(1, reg(0)), neg_errno(errno::EPERM));

                let p = process::current_process();
                kassert_eq!(p.creds().caps().effective, 0);
                kassert_eq!(p.creds().caps().permitted, CAP_FULL_SET);
                kassert!(!p.creds().capable(CAP_NET_ADMIN));
                let fd = crate::net::sock::sol_socket_ktest_helpers::open(
                    crate::linux::net::AF_INET,
                    crate::linux::net::SOCK_DGRAM,
                )?;
                kassert_eq!(
                    crate::net::sock::sol_socket_ktest_helpers::set_int(
                        fd,
                        crate::linux::net::SO_RCVBUFFORCE as i32,
                        4096
                    )?,
                    neg_errno(errno::EPERM)
                );
                kassert_eq!(sys_unshare(general::CLONE_NEWNS), neg_errno(errno::EPERM));
                kassert_eq!(sys_unshare(general::CLONE_NEWTIME), neg_errno(errno::EPERM));
                kassert_eq!(sys_unshare(general::CLONE_NEWUSER), neg_errno(errno::EPERM));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn credentials_ptrace_thread_group_subset_and_child_root() {
            process::in_test_process(|_| {
                let target = process::current_process();
                target.dumpable.store(0, Ordering::Release);
                kassert_eq!(change(|c| c.capset(0, c.caps().permitted, 0)), 0);
                kassert!(target.ptrace_may_access(&target, PtraceMode::Fs));
                target.dumpable.store(1, Ordering::Release);
                process::in_test_process(move |_| {
                    let caller = process::current_process();
                    kassert!(caller.ptrace_may_access(&target, PtraceMode::Fs));
                    change(|c| c.capset(0, c.caps().permitted, 0));
                    kassert!(!caller.ptrace_may_access(&target, PtraceMode::Fs));
                    kassert!(caller.ptrace_may_access(&target, PtraceMode::Real));
                    kassert_eq!(sys_unshare(general::CLONE_NEWUSER), 0);
                    kassert!(!caller.ptrace_may_access(&target, PtraceMode::Real));
                    Ok(())
                })?
            })?
        }
    );

    crate::ktest!(
        fn credentials_prctl_validates_and_never_raises_ambient() {
            process::in_test_process(|_| {
                kassert_eq!(prctl(38, 1, 1, 0, 0), Some(neg_errno(errno::EINVAL)));
                kassert_eq!(prctl(38, 1, 0, 0, 0), Some(0));
                kassert_eq!(prctl(38, 0, 0, 0, 0), Some(neg_errno(errno::EINVAL)));
                kassert_eq!(prctl(39, 0, 0, 0, 0), Some(1));
                kassert_eq!(prctl(47, 2, CAP_NET_RAW as u64, 0, 0), Some(neg_errno(errno::EPERM)));
                kassert_eq!(prctl(24, CAP_SYS_ADMIN as u64, 0, 0, 0), Some(0));
                kassert_eq!(prctl(23, CAP_SYS_ADMIN as u64, 0, 0, 0), Some(0));
                kassert_eq!(prctl(28, (SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED) as u64, 0, 0, 0), Some(0));
                kassert_eq!(prctl(8, 0, 0, 0, 0), Some(neg_errno(errno::EPERM)));
                Ok(())
            })?
        }
    );
}

crate::ktest!(
    fn network_namespace_unshare_setns_and_nsfs_identity() {
        use super::fd::{ktest_open, sys_close};
        use crate::{kassert, kassert_eq};
        process::in_test_process(|pid| {
            let p = process::current_process();
            let original = p.net_namespace();
            let path = alloc::format!("/proc/{pid}/ns/net");
            let oldfd = ktest_open(0, path.as_bytes(), 0).map_err(|_| "old nsfd")?;
            kassert_eq!(sys_unshare(general::CLONE_NEWNET), 0);
            let private = p.net_namespace();
            kassert!(private.id() != original.id());
            kassert!(private.policy().is_none());
            let nsfd = ktest_open(1, path.as_bytes(), 0).map_err(|_| "nsfd")?;
            let again = ktest_open(2, path.as_bytes(), 0).map_err(|_| "nsfd again")?;
            let first = nsfd.file().map_err(|_| "file")?;
            let second = again.file().map_err(|_| "file again")?;
            kassert!(alloc::sync::Arc::ptr_eq(first.inode(), second.inode()));
            let original_ino = oldfd.file().map_err(|_| "boot fd")?.inode().stat().map_err(|_| "boot stat")?.ino;
            let private_ino = first.inode().stat().map_err(|_| "private stat")?.ino;
            kassert!(original_ino != private_ino);
            kassert!(u32::try_from(private_ino).is_ok());
            kassert!(private_ino != lumen_vfs::procfs::ProcKind::MntNs(p.mount_namespace().id()).ino());
            kassert!(private_ino != lumen_vfs::procfs::ProcKind::UserNs(p.creds().user_ns().id()).ino());
            kassert_eq!(
                p.fd_target(nsfd.raw()).ok_or("fd target")?.1,
                alloc::format!("net:[{private_ino}]").into_bytes()
            );
            kassert_eq!(sys_unshare(general::CLONE_NEWNET), 0);
            let thirdfd = ktest_open(3, path.as_bytes(), 0).map_err(|_| "third nsfd")?;
            let third_ino = thirdfd.file().map_err(|_| "third file")?.inode().stat().map_err(|_| "third stat")?.ino;
            kassert!(third_ino != private_ino && third_ino != original_ino);
            kassert_eq!(
                p.fd_target(thirdfd.raw()).ok_or("third target")?.1,
                alloc::format!("net:[{third_ino}]").into_bytes()
            );
            kassert_eq!(sys_close(thirdfd), 0);
            kassert_eq!(sys_setns(nsfd, general::CLONE_NEWNS), neg_errno(errno::EINVAL));
            kassert_eq!(sys_setns(oldfd, 0), 0);
            kassert_eq!(p.net_namespace().id(), original.id());
            kassert_eq!(sys_setns(nsfd, general::CLONE_NEWNET), 0);
            kassert_eq!(p.net_namespace().id(), private.id());
            kassert_eq!(sys_setns(oldfd, general::CLONE_NEWNET), 0);
            let creds = p.creds();
            p.update_creds(|_| Ok((Creds::sandbox(100000, 100000, 0).map_err(error)?, ())))
                .map_err(|_| "sandbox creds")?;
            kassert_eq!(sys_setns(nsfd, general::CLONE_NEWNET), neg_errno(errno::EPERM));
            kassert_eq!(p.net_namespace().id(), original.id());
            p.update_creds(|_| Ok(((*creds).clone(), ()))).map_err(|_| "restore creds")?;
            kassert_eq!(sys_close(oldfd), 0);
            kassert_eq!(sys_close(nsfd), 0);
            kassert_eq!(sys_close(again), 0);
            Ok(())
        })?
    }
);
