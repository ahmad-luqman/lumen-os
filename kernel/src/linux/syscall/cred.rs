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

pub(super) fn ids(nr: u32, a: u32, b: u32, c: u32) -> u64 {
    match nr {
        general::__NR_setuid => change(|old| old.setuid(a)),
        general::__NR_setgid => change(|old| old.setgid(a)),
        general::__NR_setreuid => change(|old| old.setreuid(a, b)),
        general::__NR_setregid => change(|old| old.setregid(a, b)),
        general::__NR_setresuid => change(|old| old.setresuid(a, b, c)),
        general::__NR_setresgid => change(|old| old.setresgid(a, b, c)),
        _ => neg_errno(errno::EINVAL),
    }
}

pub(super) fn getid(nr: u32) -> u64 {
    let c = process::current_process().creds();
    let id = match nr {
        general::__NR_getuid => c.uids().real,
        general::__NR_geteuid => c.uids().effective,
        general::__NR_getgid => c.gids().real,
        general::__NR_getegid => c.gids().effective,
        _ => unreachable!(),
    };
    u64::from(c.visible_id(id))
}

pub(super) fn sys_getuid() -> u64 {
    getid(general::__NR_getuid)
}
pub(super) fn sys_geteuid() -> u64 {
    getid(general::__NR_geteuid)
}
pub(super) fn sys_getgid() -> u64 {
    getid(general::__NR_getgid)
}
pub(super) fn sys_getegid() -> u64 {
    getid(general::__NR_getegid)
}
pub(super) fn sys_setuid(a: u32) -> u64 {
    ids(general::__NR_setuid, a, 0, 0)
}
pub(super) fn sys_setgid(a: u32) -> u64 {
    ids(general::__NR_setgid, a, 0, 0)
}
pub(super) fn sys_setreuid(a: u32, b: u32) -> u64 {
    ids(general::__NR_setreuid, a, b, 0)
}
pub(super) fn sys_setregid(a: u32, b: u32) -> u64 {
    ids(general::__NR_setregid, a, b, 0)
}
pub(super) fn sys_setresuid(a: u32, b: u32, c: u32) -> u64 {
    ids(general::__NR_setresuid, a, b, c)
}
pub(super) fn sys_setresgid(a: u32, b: u32, c: u32) -> u64 {
    ids(general::__NR_setresgid, a, b, c)
}

/// Returns None for options implemented by the task/name prctl adapter.
pub(super) fn prctl(option: u32, a: u64, b: u64, c: u64, d: u64) -> Option<u64> {
    let p = process::current_process();
    let caps = p.creds();
    let valid_cap = || u32::try_from(a).ok().filter(|&cap| cap <= lumen_cred::CAP_LAST_CAP);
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
        8 => {
            if a > 1 {
                neg_errno(errno::EINVAL)
            } else {
                change(|old| old.set_keepcaps(a as u32))
            }
        }
        23 => match valid_cap() {
            Some(cap) => finish(caps.read_bounding(cap).map(u64::from).map_err(error)),
            None => neg_errno(errno::EINVAL),
        },
        24 => match valid_cap() {
            Some(cap) => change(|old| old.drop_bounding(cap)),
            None => neg_errno(errno::EINVAL),
        },
        27 => u64::from(caps.securebits()),
        28 => {
            if a > u64::from(u32::MAX) {
                neg_errno(errno::EPERM)
            } else {
                change(|old| old.set_securebits(a as u32))
            }
        }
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
            let Ok(cap) = u32::try_from(b) else {
                return Some(neg_errno(errno::EINVAL));
            };
            if cap > lumen_cred::CAP_LAST_CAP {
                return Some(neg_errno(errno::EINVAL));
            }
            match a {
                1 => u64::from(lumen_cred::contains(caps.caps().ambient, cap)),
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
        && (flags & general::CLONE_NEWUSER != 0
            || !process::current_process().creds().capable(lumen_cred::CAP_SYS_ADMIN))
    {
        return Err(errno::EPERM);
    }
    if flags & (other & !general::CLONE_NEWCGROUP) != 0 {
        return Err(errno::EINVAL);
    }
    Ok(())
}

pub(crate) fn child_namespace(old: &Creds) -> Result<Creds, u32> {
    static NEXT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
    old.new_user_namespace(NEXT.fetch_add(1, Ordering::Relaxed), process::current_process().has_extra_threads(), false)
        .map_err(error)
}

pub(super) fn sys_unshare(flags: u32) -> u64 {
    finish((|| {
        namespace_flags(flags)?;
        if flags & !(general::CLONE_NEWUSER | general::CLONE_NEWCGROUP | general::CLONE_FILES | general::CLONE_FS) != 0
        {
            return Err(errno::EINVAL);
        }
        let p = process::current_process();
        let files = if flags & general::CLONE_FILES != 0 { Some(process::prepare_exec_files()?) } else { None };
        let fs = if flags & (general::CLONE_FS | general::CLONE_NEWUSER) != 0 {
            Some(p.prepare_unshare_fs()?)
        } else {
            None
        };
        if flags & general::CLONE_NEWUSER != 0 {
            p.update_creds(|old| child_namespace(old).map(|new| (new, ())))?;
        }
        // No fallible operation follows the credential publication.
        if let Some(files) = files {
            process::commit_unshare(files);
        }
        if let Some(fs) = fs {
            p.commit_unshare_fs(fs);
        }
        Ok(0)
    })())
}

pub(super) fn sys_setns(fd: super::at::Fd, kind: u32) -> u64 {
    finish((|| {
        let file = fd.file()?;
        let inode = file.inode().as_ref();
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
        let own = match p.creds().user_ns() {
            lumen_cred::UserNs::Initial => 0,
            lumen_cred::UserNs::Child { id, .. } => id,
        };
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
        fn credentials_commit_dumpable_and_all_pdeath_signals() {
            process::in_test_process(|_| {
                let p = process::current_process();
                let sibling = process::add_ktest_thread(&p)?;
                process::current_thread().set_pdeath_signal(Some(lumen_signal::Signal::TERM));
                sibling.set_pdeath_signal(Some(lumen_signal::Signal::TERM));
                p.dumpable.store(1, Ordering::Release);
                let changed = ids(general::__NR_setresuid, 1234, 1234, 1234);
                let snapshot = p.creds();
                let dumpable = p.dumpable.load(Ordering::Acquire);
                let sibling_signal = sibling.pdeath_signal();
                process::remove_ktest_thread(&sibling);
                kassert_eq!(changed, 0);
                kassert_eq!(snapshot.uids(), Ids::all(1234));
                kassert_eq!(dumpable, 0);
                kassert_eq!(process::current_thread().pdeath_signal(), None);
                kassert_eq!(sibling_signal, None);
                kassert_eq!(ids(general::__NR_setuid, 0, 0, 0), neg_errno(errno::EPERM));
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
                let c = process::current_process().creds();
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
                kassert_eq!(sys_unshare(general::CLONE_NEWNS), neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::CLONE_NEWTIME), neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::SIGCHLD), neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::CLONE_NEWUSER | general::CLONE_NEWTIME), neg_errno(errno::EPERM));
                kassert_eq!(sys_unshare(general::CLONE_NEWCGROUP), 0);
                let sibling = process::add_ktest_thread(&process::current_process())?;
                let refused = sys_unshare(general::CLONE_NEWUSER);
                process::remove_ktest_thread(&sibling);
                kassert_eq!(refused, neg_errno(errno::EINVAL));
                kassert_eq!(sys_unshare(general::CLONE_NEWUSER), 0);
                kassert_eq!(getid(general::__NR_getuid), 65534);
                kassert_eq!(ids(general::__NR_setuid, 0, 0, 0), neg_errno(errno::EINVAL));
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
                kassert_eq!(super::super::proc::sys_setgroups(1, reg(0)), neg_errno(errno::EINVAL));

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
                kassert!(target.ptrace_may_access(&target, PtraceMode::Fs));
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
