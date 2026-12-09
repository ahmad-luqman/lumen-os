//! Linux x86-64 UAPI constants, syscall dispatcher, process state, boot module
//! loader, and the `linux` shell command (M6–M10).
//!
//! Backed by the pinned `linux-raw-sys` crate (`=0.12.1`, elected license: MIT,
//! zero transitive dependencies; see `docs/ARCHITECTURE.md` sections 2 and 8).
//! Re-exports the UAPI modules so ring-3 syscall and ELF loader modules share
//! one canonical ABI surface.

pub mod epoll;
pub mod evfd;
pub mod exec;
pub mod futex;
mod init;
pub mod modules;
pub mod pipe;
pub mod process;
pub mod sandbox;
pub mod signal;
pub mod syscall;

pub use init::init;
pub use process::timer;

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

#[allow(unused_imports)]
pub use linux_raw_sys::{auxvec, ctypes, errno, general, ioctl, net, prctl, system};

use crate::arch;
use crate::linux::exec::{Exec, ExecError};
use crate::linux::process::ConsoleIo;
use crate::mm::frame;
use crate::shell::Ctx;
use crate::term::Place;
use crate::user::{UserExit, run_elf_process};
use lumen_trace::ThreadName;

/// Linux x86-64 `struct new_utsname` written by `uname(2)` (syscall 63).
pub type Utsname = system::new_utsname;

/// `arch_prctl(2)` code to set the 64-bit base for the `FS` register.
#[allow(unused_imports)]
pub use general::ARCH_SET_FS;

/// `arch_prctl(2)` code to read the 64-bit base for the `FS` register.
///
/// `linux-raw-sys` 0.12.1 exports `ARCH_SET_FS` (`0x1002`) from `<asm/prctl.h>`
/// but omits `ARCH_GET_FS` (`0x1003`), so we define it here beside `ARCH_SET_FS`.
pub const ARCH_GET_FS: u32 = 0x1003;

/// Linux x86-64 `struct ifreq` / `struct ifconf` layout and ARP hardware-type
/// constants (`include/uapi/linux/if.h`, `include/uapi/linux/if_arp.h`).
///
/// Field offsets and `IFCONF_LEN` are pinned directly against `linux-raw-sys`
/// in [`netdev_ioctl_abi_constants_match_spec`]; `IFREQ_LEN` (`40`) is
/// derived as `IFNAMSIZ + sizeof(struct ifmap)` because `linux-raw-sys` 0.12.1
/// substitutes 128-byte `__kernel_sockaddr_storage` for 16-byte `struct
/// sockaddr`, inflating its `net::ifreq` to 144 bytes.
pub mod ifreq {
    /// Interface name buffer size including trailing NUL (`IFNAMSIZ`).
    pub const IFNAMSIZ: usize = 16;
    /// Byte size of Linux x86-64 `struct ifreq`.
    pub const IFREQ_LEN: usize = 40;
    /// Byte offset of `ifreq::ifr_ifrn` (`ifr_name`).
    pub const IFREQ_NAME_OFFSET: usize = 0;
    /// Byte offset of `ifreq::ifr_ifru` (flags, ifindex, mtu, addr, hwaddr).
    pub const IFREQ_DATA_OFFSET: usize = 16;
    /// Byte size of Linux x86-64 `struct ifconf`.
    pub const IFCONF_LEN: usize = 16;
    /// Byte offset of `ifconf::ifc_len` (`c_int`).
    pub const IFCONF_LEN_OFFSET: usize = 0;
    /// Byte offset of `ifconf::ifc_ifcu` (`*mut ifreq` / `*mut c_char`).
    pub const IFCONF_BUF_OFFSET: usize = 8;
    /// Byte size of UAPI `struct sockaddr` / `struct sockaddr_in` inside `ifreq::ifr_ifru`.
    pub const SOCKADDR_LEN: usize = 16;
    /// Byte offset of `sa_family` / `sin_family` within `struct sockaddr` / `sockaddr_in`.
    pub const SOCKADDR_FAMILY_OFFSET: usize = 0;
    /// Byte offset of `sa_data` within `struct sockaddr`.
    pub const SOCKADDR_DATA_OFFSET: usize = 2;
    /// Byte offset of `sin_addr` within `struct sockaddr_in`.
    pub const SOCKADDR_IN_ADDR_OFFSET: usize = 4;
    /// Hardware address family for Ethernet (`include/uapi/linux/if_arp.h`).
    pub const ARPHRD_ETHER: u16 = 1;
    /// Hardware address family for loopback (`include/uapi/linux/if_arp.h`).
    pub const ARPHRD_LOOPBACK: u16 = 772;
}

/// The 30 initial M6 Linux x86-64 syscalls (`docs/ARCHITECTURE.md` section 8).
pub const M6_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_read, "read"),
    (general::__NR_write, "write"),
    (general::__NR_close, "close"),
    (general::__NR_fstat, "fstat"),
    (general::__NR_mmap, "mmap"),
    (general::__NR_mprotect, "mprotect"),
    (general::__NR_munmap, "munmap"),
    (general::__NR_brk, "brk"),
    (general::__NR_rt_sigaction, "rt_sigaction"),
    (general::__NR_rt_sigprocmask, "rt_sigprocmask"),
    (general::__NR_ioctl, "ioctl"),
    (general::__NR_readv, "readv"),
    (general::__NR_writev, "writev"),
    (general::__NR_getpid, "getpid"),
    (general::__NR_exit, "exit"),
    (general::__NR_uname, "uname"),
    (general::__NR_getcwd, "getcwd"),
    (general::__NR_getuid, "getuid"),
    (general::__NR_getgid, "getgid"),
    (general::__NR_geteuid, "geteuid"),
    (general::__NR_getegid, "getegid"),
    (general::__NR_getppid, "getppid"),
    (general::__NR_getpgrp, "getpgrp"),
    (general::__NR_arch_prctl, "arch_prctl"),
    (general::__NR_gettid, "gettid"),
    (general::__NR_set_tid_address, "set_tid_address"),
    (general::__NR_clock_gettime, "clock_gettime"),
    (general::__NR_exit_group, "exit_group"),
    (general::__NR_prlimit64, "prlimit64"),
    (general::__NR_getrandom, "getrandom"),
];

/// The 47 Linux x86-64 syscalls M7 adds (`docs/ARCHITECTURE.md` section 8's
/// M7 table, less `mmap` (9) and `getcwd` (79), which M6 already has and M7
/// extends). Each has its own arm in `syscall::dispatch`.
pub const M7_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_open, "open"),
    (general::__NR_stat, "stat"),
    (general::__NR_lstat, "lstat"),
    (general::__NR_lseek, "lseek"),
    (general::__NR_pread64, "pread64"),
    (general::__NR_pwrite64, "pwrite64"),
    (general::__NR_access, "access"),
    (general::__NR_msync, "msync"),
    (general::__NR_fcntl, "fcntl"),
    (general::__NR_flock, "flock"),
    (general::__NR_fsync, "fsync"),
    (general::__NR_fdatasync, "fdatasync"),
    (general::__NR_truncate, "truncate"),
    (general::__NR_ftruncate, "ftruncate"),
    (general::__NR_chdir, "chdir"),
    (general::__NR_fchdir, "fchdir"),
    (general::__NR_rename, "rename"),
    (general::__NR_mkdir, "mkdir"),
    (general::__NR_rmdir, "rmdir"),
    (general::__NR_link, "link"),
    (general::__NR_unlink, "unlink"),
    (general::__NR_symlink, "symlink"),
    (general::__NR_readlink, "readlink"),
    (general::__NR_chmod, "chmod"),
    (general::__NR_fchmod, "fchmod"),
    (general::__NR_chown, "chown"),
    (general::__NR_fchown, "fchown"),
    (general::__NR_lchown, "lchown"),
    (general::__NR_umask, "umask"),
    (general::__NR_sync, "sync"),
    (general::__NR_getdents64, "getdents64"),
    (general::__NR_openat, "openat"),
    (general::__NR_mkdirat, "mkdirat"),
    (general::__NR_fchownat, "fchownat"),
    (general::__NR_newfstatat, "newfstatat"),
    (general::__NR_unlinkat, "unlinkat"),
    (general::__NR_renameat, "renameat"),
    (general::__NR_linkat, "linkat"),
    (general::__NR_symlinkat, "symlinkat"),
    (general::__NR_readlinkat, "readlinkat"),
    (general::__NR_fchmodat, "fchmodat"),
    (general::__NR_faccessat, "faccessat"),
    (general::__NR_utimensat, "utimensat"),
    (general::__NR_renameat2, "renameat2"),
    (general::__NR_statx, "statx"),
    (general::__NR_faccessat2, "faccessat2"),
    (general::__NR_fchmodat2, "fchmodat2"),
];

/// The 60 Linux x86-64 syscalls M8 adds (`docs/ARCHITECTURE.md` section 8's
/// M8 table, less the rows M6 or M7 already has and the then-refused
/// `sendfile` (40, now in M9) and `membarrier` (324, now in post-M10)). `poll` (7) is one:
/// M6 dispatches it, but M6's table of 30 never listed it. Each has its own
/// arm in `syscall::dispatch`; B0 (#371) made the others stubs returning
/// `-ENOSYS` until the issue the design names for each replaces it.
pub const M8_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_poll, "poll"),
    (general::__NR_rt_sigreturn, "rt_sigreturn"),
    (general::__NR_pipe, "pipe"),
    (general::__NR_select, "select"),
    (general::__NR_sched_yield, "sched_yield"),
    (general::__NR_dup, "dup"),
    (general::__NR_dup2, "dup2"),
    (general::__NR_pause, "pause"),
    (general::__NR_nanosleep, "nanosleep"),
    (general::__NR_getitimer, "getitimer"),
    (general::__NR_alarm, "alarm"),
    (general::__NR_setitimer, "setitimer"),
    (general::__NR_clone, "clone"),
    (general::__NR_fork, "fork"),
    (general::__NR_vfork, "vfork"),
    (general::__NR_execve, "execve"),
    (general::__NR_wait4, "wait4"),
    (general::__NR_kill, "kill"),
    (general::__NR_getrusage, "getrusage"),
    (general::__NR_sysinfo, "sysinfo"),
    (general::__NR_setpgid, "setpgid"),
    (general::__NR_setsid, "setsid"),
    (general::__NR_getpgid, "getpgid"),
    (general::__NR_getsid, "getsid"),
    (general::__NR_rt_sigpending, "rt_sigpending"),
    (general::__NR_rt_sigtimedwait, "rt_sigtimedwait"),
    (general::__NR_rt_sigqueueinfo, "rt_sigqueueinfo"),
    (general::__NR_rt_sigsuspend, "rt_sigsuspend"),
    (general::__NR_sigaltstack, "sigaltstack"),
    (general::__NR_mknod, "mknod"),
    (general::__NR_statfs, "statfs"),
    (general::__NR_fstatfs, "fstatfs"),
    (general::__NR_getpriority, "getpriority"),
    (general::__NR_setpriority, "setpriority"),
    (general::__NR_tkill, "tkill"),
    (general::__NR_futex, "futex"),
    (general::__NR_sched_setaffinity, "sched_setaffinity"),
    (general::__NR_sched_getaffinity, "sched_getaffinity"),
    (general::__NR_restart_syscall, "restart_syscall"),
    (general::__NR_timer_create, "timer_create"),
    (general::__NR_timer_settime, "timer_settime"),
    (general::__NR_timer_gettime, "timer_gettime"),
    (general::__NR_timer_getoverrun, "timer_getoverrun"),
    (general::__NR_timer_delete, "timer_delete"),
    (general::__NR_clock_getres, "clock_getres"),
    (general::__NR_clock_nanosleep, "clock_nanosleep"),
    (general::__NR_tgkill, "tgkill"),
    (general::__NR_waitid, "waitid"),
    (general::__NR_mknodat, "mknodat"),
    (general::__NR_pselect6, "pselect6"),
    (general::__NR_ppoll, "ppoll"),
    (general::__NR_set_robust_list, "set_robust_list"),
    (general::__NR_get_robust_list, "get_robust_list"),
    (general::__NR_dup3, "dup3"),
    (general::__NR_pipe2, "pipe2"),
    (general::__NR_rt_tgsigqueueinfo, "rt_tgsigqueueinfo"),
    (general::__NR_getcpu, "getcpu"),
];

/// The 36 Linux x86-64 syscalls M9 adds (`docs/ARCHITECTURE.md` section 8's
/// M9 table, less `clock_gettime` (228), which M6 already has and C7 extends).
/// Each has its own arm in `syscall::dispatch`; B0 (#471) wired typed `-ENOSYS`
/// stubs for its initial 32 entries until their implementing issues replaced
/// them, #537 added `capget`/`capset`, and #539 added `recvmmsg`/`sendmmsg`
/// directly without a stub phase.
pub const M9_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_madvise, "madvise"),
    (general::__NR_sendfile, "sendfile"),
    (general::__NR_socket, "socket"),
    (general::__NR_connect, "connect"),
    (general::__NR_accept, "accept"),
    (general::__NR_sendto, "sendto"),
    (general::__NR_recvfrom, "recvfrom"),
    (general::__NR_sendmsg, "sendmsg"),
    (general::__NR_recvmsg, "recvmsg"),
    (general::__NR_shutdown, "shutdown"),
    (general::__NR_bind, "bind"),
    (general::__NR_listen, "listen"),
    (general::__NR_getsockname, "getsockname"),
    (general::__NR_getpeername, "getpeername"),
    (general::__NR_socketpair, "socketpair"),
    (general::__NR_setsockopt, "setsockopt"),
    (general::__NR_getsockopt, "getsockopt"),
    (general::__NR_getresuid, "getresuid"),
    (general::__NR_getresgid, "getresgid"),
    (general::__NR_epoll_create, "epoll_create"),
    (general::__NR_epoll_wait, "epoll_wait"),
    (general::__NR_epoll_ctl, "epoll_ctl"),
    (general::__NR_epoll_pwait, "epoll_pwait"),
    (general::__NR_timerfd_create, "timerfd_create"),
    (general::__NR_eventfd, "eventfd"),
    (general::__NR_timerfd_settime, "timerfd_settime"),
    (general::__NR_timerfd_gettime, "timerfd_gettime"),
    (general::__NR_accept4, "accept4"),
    (general::__NR_eventfd2, "eventfd2"),
    (general::__NR_epoll_create1, "epoll_create1"),
    (general::__NR_recvmmsg, "recvmmsg"),
    (general::__NR_sendmmsg, "sendmmsg"),
    (general::__NR_copy_file_range, "copy_file_range"),
    (general::__NR_epoll_pwait2, "epoll_pwait2"),
];

/// The 23 new M10 numbers (added by B0, #595); each trailing comment names
/// the issue that implements it. Existing numbers that M10 extends stay in their own tables.
pub const M10_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_mremap, "mremap"),                       // B1 (#596)
    (general::__NR_getrlimit, "getrlimit"),                 // B3 (#598)
    (general::__NR_getgroups, "getgroups"),                 // B3 (#598)
    (general::__NR_mlock, "mlock"),                         // B1 (#596)
    (general::__NR_munlock, "munlock"),                     // B1 (#596)
    (general::__NR_mlockall, "mlockall"),                   // B1 (#596)
    (general::__NR_munlockall, "munlockall"),               // B1 (#596)
    (general::__NR_setrlimit, "setrlimit"),                 // B3 (#598)
    (general::__NR_inotify_init, "inotify_init"),           // C1 (#601)
    (general::__NR_inotify_add_watch, "inotify_add_watch"), // C1 (#601)
    (general::__NR_inotify_rm_watch, "inotify_rm_watch"),   // C1 (#601)
    (general::__NR_splice, "splice"),                       // C2 (#602)
    (general::__NR_tee, "tee"),                             // C2 (#602)
    (general::__NR_vmsplice, "vmsplice"),                   // C2 (#602)
    (general::__NR_fallocate, "fallocate"),                 // C2 (#602)
    (general::__NR_inotify_init1, "inotify_init1"),         // C1 (#601)
    (general::__NR_preadv, "preadv"),                       // C2 (#602)
    (general::__NR_pwritev, "pwritev"),                     // C2 (#602)
    (general::__NR_memfd_create, "memfd_create"),           // B2 (#597)
    (general::__NR_mlock2, "mlock2"),                       // B1 (#596)
    (general::__NR_preadv2, "preadv2"),                     // C2 (#602)
    (general::__NR_pwritev2, "pwritev2"),                   // C2 (#602)
];

/// Post-M10 Wave A syscalls (#640).
pub const POST_M10_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_gettimeofday, "gettimeofday"),                     // (#640)
    (general::__NR_time, "time"),                                     // (#640)
    (general::__NR_times, "times"),                                   // (#640)
    (general::__NR_sched_setparam, "sched_setparam"),                 // (#640)
    (general::__NR_sched_getparam, "sched_getparam"),                 // (#640)
    (general::__NR_sched_setscheduler, "sched_setscheduler"),         // (#640)
    (general::__NR_sched_getscheduler, "sched_getscheduler"),         // (#640)
    (general::__NR_sched_get_priority_max, "sched_get_priority_max"), // (#640)
    (general::__NR_sched_get_priority_min, "sched_get_priority_min"), // (#640)
    (general::__NR_sched_rr_get_interval, "sched_rr_get_interval"),   // (#640)
    (general::__NR_readahead, "readahead"),                           // (#640)
    (general::__NR_fadvise64, "fadvise64"),                           // (#640)
    (general::__NR_syncfs, "syncfs"),                                 // (#640)
    (general::__NR_membarrier, "membarrier"),                         // (#640)
    (general::__NR_close_range, "close_range"),                       // (#640)
];

/// M11 S1 credential and namespace calls, including previously stubbed adapters.
pub const M11_SYSCALLS: &[(u32, &str)] = &[
    (general::__NR_setuid, "setuid"),
    (general::__NR_setgid, "setgid"),
    (general::__NR_setreuid, "setreuid"),
    (general::__NR_setregid, "setregid"),
    (general::__NR_setresuid, "setresuid"),
    (general::__NR_setresgid, "setresgid"),
    (general::__NR_setfsuid, "setfsuid"),
    (general::__NR_setfsgid, "setfsgid"),
    (general::__NR_capget, "capget"),
    (general::__NR_capset, "capset"),
    (general::__NR_setgroups, "setgroups"),
    (general::__NR_prctl, "prctl"),
    (general::__NR_mount, "mount"),
    (general::__NR_umount2, "umount2"),
    (general::__NR_pivot_root, "pivot_root"),
    (general::__NR_chroot, "chroot"),
    (general::__NR_unshare, "unshare"),
    (general::__NR_setns, "setns"),
];

/// The syscalls ARCHITECTURE section 8 leaves `-ENOSYS` by decision (M8–M10),
/// named for logs only; kept equal to syscalls.py's ENOSYS_BY_DECISION by
/// test_m10_table_covers_the_census.
const ENOSYS_BY_DECISION_NAMES: &[(u32, &str)] = &[
    (general::__NR_clone3, "clone3"),
    (general::__NR_execveat, "execveat"),
    (general::__NR_futex_waitv, "futex_waitv"),
    (general::__NR_signalfd, "signalfd"),
    (general::__NR_signalfd4, "signalfd4"),
    (general::__NR_io_uring_setup, "io_uring_setup"),
    (general::__NR_io_uring_enter, "io_uring_enter"),
    (general::__NR_io_uring_register, "io_uring_register"),
    (general::__NR_pidfd_open, "pidfd_open"),
    (general::__NR_pidfd_send_signal, "pidfd_send_signal"),
    (general::__NR_pidfd_getfd, "pidfd_getfd"),
    (general::__NR_rseq, "rseq"),
    (general::__NR_userfaultfd, "userfaultfd"),
    (general::__NR_pkey_mprotect, "pkey_mprotect"),
    (general::__NR_pkey_alloc, "pkey_alloc"),
    (general::__NR_pkey_free, "pkey_free"),
];

/// Look up a Linux x86-64 syscall in the M6–M10 milestone tables; M10 rows may still be stubs.
fn table_syscall_name(nr: u32) -> Option<&'static str> {
    M6_SYSCALLS
        .iter()
        .chain(M7_SYSCALLS)
        .chain(M8_SYSCALLS)
        .chain(M9_SYSCALLS)
        .chain(M10_SYSCALLS)
        .chain(POST_M10_SYSCALLS)
        .chain(M11_SYSCALLS)
        .find_map(|&(num, name)| (num == nr).then_some(name))
}

/// Look up the name of an M6 through M10 or by-decision ENOSYS Linux x86-64 syscall by number.
pub fn syscall_name(nr: u32) -> Option<&'static str> {
    table_syscall_name(nr)
        .or_else(|| ENOSYS_BY_DECISION_NAMES.iter().find_map(|&(num, name)| (num == nr).then_some(name)))
}

/// Copy an ASCII string into a fixed-size NUL-terminated `c_char` field,
/// zeroing all trailing bytes.
fn write_uts_field(dst: &mut [ctypes::c_char; 65], src: &str) {
    let bytes = src.as_bytes();
    let len = bytes.len().min(dst.len() - 1);
    for (slot, &b) in dst.iter_mut().zip(&bytes[..len]) {
        *slot = b as ctypes::c_char;
    }
    dst[len..].fill(0);
}

/// Read the NUL-terminated UTF-8 prefix of a `Utsname` field.
fn read_uts_field(src: &[ctypes::c_char; 65]) -> &str {
    let len = src.iter().position(|&c| c == 0).unwrap_or(src.len());
    let bytes = zerocopy::IntoBytes::as_bytes(&src[..len]);
    core::str::from_utf8(bytes).unwrap_or("")
}

/// Default `uname(2)` payload advertised to Linux userspace (`ARCHITECTURE.md` §8).
#[inline(never)]
pub fn default_utsname() -> Utsname {
    let mut uts = Utsname {
        sysname: [0; 65],
        nodename: [0; 65],
        release: [0; 65],
        version: [0; 65],
        machine: [0; 65],
        domainname: [0; 65],
    };
    write_uts_field(&mut uts.sysname, "Linux");
    write_uts_field(&mut uts.nodename, "lumen");
    write_uts_field(&mut uts.release, "6.6.0-lumen");
    write_uts_field(&mut uts.version, "#1 SMP Lumen");
    write_uts_field(&mut uts.machine, "x86_64");
    write_uts_field(&mut uts.domainname, "(none)");
    uts
}

/// Log a debug summary of the linked Linux x86-64 ABI table at boot.
///
/// Called from `kmain_on_kernel_stack` so `linux-raw-sys` types and constants
/// are genuinely linked into both `lumen-kernel` and `lumen-kernel-ktest` and
/// covered by `make audit`.
pub fn log_abi_summary() {
    let uts = default_utsname();
    let uname_nr = general::__NR_uname;
    let uname_name = syscall_name(uname_nr).unwrap_or("?");
    let mods = modules::list();
    log::debug!(
        target: "linux",
        "abi: {} M6 syscalls, {} M7, {} M8, {} M9, {} M10, {} M11, {} post-M10 (#{uname_nr} {uname_name}: {} {} {}, -ENOSYS={}), {} boot module(s)",
        M6_SYSCALLS.len(),
        M7_SYSCALLS.len(),
        M8_SYSCALLS.len(),
        M9_SYSCALLS.len(),
        M10_SYSCALLS.len(),
        M11_SYSCALLS.len(),
        POST_M10_SYSCALLS.len(),
        read_uts_field(&uts.sysname),
        read_uts_field(&uts.release),
        read_uts_field(&uts.machine),
        -(errno::ENOSYS as i64),
        mods.len(),
    );
}

/// Why [`run_exec`] did not run a program to its end.
#[derive(Debug)]
enum RunError {
    /// It could not be loaded.
    Load(ExecError),
    /// Its thread could not be started.
    Run(&'static str),
}

// `linux`'s exact environment is checked by `m8_proc`.
const LINUX_ENVP: [&[u8]; 5] =
    [b"PATH=/bin:/usr/bin", b"XDG_RUNTIME_DIR=/tmp", b"WAYLAND_DISPLAY=wayland-0", b"HOME=/", b"TERM=vt100"];
// PTY windows run interactive shells that need the M8/M11 probes in `/usr/local/bin`.
const PTY_ENVP: [&[u8]; 5] = [
    b"PATH=/usr/local/bin:/bin:/usr/bin",
    b"XDG_RUNTIME_DIR=/tmp",
    b"WAYLAND_DISPLAY=wayland-0",
    b"HOME=/",
    b"TERM=vt100",
];

/// Resolve an executable by VFS path (`/…`) or Limine boot module name.
/// A binary read by path runs under its file's name; a boot module under the
/// module's name. The path arm's `"linux"` fallback is never used (`from_path`
/// always records the path).
fn resolve_exec(name: &str) -> Result<(Exec, &'static str), String> {
    let (exec, module_name) = if name.starts_with('/') {
        (Exec::from_path(name), "linux")
    } else {
        let Some(module) = modules::find(name) else {
            return Err(alloc::format!("unknown binary '{name}' (run 'linux' to list)"));
        };
        (Exec::from_image(Cow::Borrowed(module.bytes)), module.name)
    };
    let exec = match exec {
        Ok(exec) => exec,
        Err(e @ ExecError::Read { .. }) => return Err(alloc::format!("{e}")),
        Err(e) => return Err(alloc::format!("failed to load '{name}': {e}")),
    };
    Ok((exec, module_name))
}

/// Thread name for a Linux executable launched as `execfn` (falling back to
/// `module_name` for boot modules or non-UTF-8 paths).
fn thread_name_for(execfn: &[u8], module_name: &'static str) -> ThreadName {
    if execfn.starts_with(b"/") {
        ThreadName::from_path(core::str::from_utf8(execfn).unwrap_or(module_name))
    } else {
        ThreadName::new(module_name)
    }
}

/// Load `exec` and run it in ring 3 on `io` until it ends, on a thread named
/// after the file it was read from (its path's last component, cut as
/// [`ThreadName`] cuts, as Linux names a process: `/usr/local/bin/hello`
/// runs as `hello`), or `module_name` for a boot module, with its path
/// (when it was read by path) recorded for
/// `/proc/<pid>/exe`: how it ended and how many frames it leaked, counted
/// around the load and run after an uncounted load/teardown warms the cache
/// and heap. No cache or heap term is subtracted from the frame difference.
fn run_exec(
    exec: &Exec,
    module_name: &'static str,
    argv: &[&[u8]],
    execfn: &[u8],
    io: ConsoleIo,
) -> Result<(UserExit, i64), RunError> {
    // Pre-warm kernel heap so process/VMA/stack metadata reuses mapped heap
    // pages and physical frame accounting reflects only user-space frames.
    let _warm: Vec<u8> = vec![0u8; 32 * 1024];
    drop(_warm);

    // Establish the cache and heap high-water mark before exact frame accounting.
    let (warm, _) = exec.load(argv, &LINUX_ENVP, execfn).map_err(RunError::Load)?;
    warm.teardown();
    drop(warm);
    let before = frame::free_frames();
    let (space, prog) = exec.load(argv, &LINUX_ENVP, execfn).map_err(RunError::Load)?;
    let space = Arc::new(space);
    let exe_path = exec.exe_path().map(|name| (name, exec.exe_location()));
    exec.release_snap_gates();
    let thread_name = thread_name_for(execfn, module_name);
    let (exit, frames_after) =
        run_elf_process(thread_name, space, prog.entry, prog.rsp, io, exe_path).map_err(RunError::Run)?;
    let leaked = before as i64 - frames_after as i64;
    if leaked != 0 {
        use core::sync::atomic::{AtomicU64, Ordering};
        static LAST: AtomicU64 = AtomicU64::new(0);
        let now = crate::time::now_ns();
        let last = LAST.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= lumen_time::NS_PER_SEC)
            && LAST.compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            log::info!(target: "linux::frames", "leaked_frames={leaked} live_kernel_stack_frames={} heap_pt_frames={}",
                crate::mm::stack::live_frames(), crate::mm::paging::heap_pt_frames());
        }
    }
    Ok((exit, leaked))
}

/// Resolve and validate an executable for a PTY terminal window (`args` empty
/// defaults to `/bin/sh -l`) before allocating a window or PTY pair.
///
/// Limit (#658): when the target lives on ext4, `prepare` enters the volume's
/// `SnapGate` and holds it across `allocate_pty` and `open_window_slot` until
/// `launch` calls `release_snap_gates()`, so a concurrent `snap`/`undo` closer
/// can wait up to its 10 s drain timeout while a terminal window is opening.
pub(crate) struct PreparedPty {
    exec: Exec,
    module_name: &'static str,
    args: Vec<String>,
}

impl PreparedPty {
    pub(crate) fn prepare(args: &[String]) -> Result<Self, String> {
        let args: Vec<String> =
            if args.is_empty() { vec![String::from("/bin/sh"), String::from("-l")] } else { args.to_vec() };
        let (exec, module_name) = resolve_exec(&args[0])?;
        Ok(Self { exec, module_name, args })
    }

    /// Load the prepared binary and launch it as a session leader on `tty`,
    /// returning `(SpawnedElf, comm)` once its PID, stdio, and controlling tty
    /// are established.
    pub(crate) fn launch(
        &self,
        tty: Arc<crate::tty::Tty>,
        wake_on_exit: Option<crate::desktop::Waker>,
    ) -> Result<(crate::user::SpawnedElf, String), String> {
        let argv: Vec<&[u8]> = self.args.iter().map(String::as_bytes).collect();
        let execfn = self.args[0].as_bytes();
        let (space, prog) = self
            .exec
            .load(&argv, &PTY_ENVP, execfn)
            .map_err(|e| alloc::format!("failed to load '{}': {e}", self.args[0]))?;
        let exe_path = self.exec.exe_path().map(|name| (name, self.exec.exe_location()));
        self.exec.release_snap_gates();
        let thread_name = thread_name_for(execfn, self.module_name);
        let comm = String::from(thread_name.as_str());
        let spawned = crate::user::spawn_elf_process(
            thread_name,
            Arc::new(space),
            prog.entry,
            prog.rsp,
            ConsoleIo::Pty(tty),
            exe_path,
            wake_on_exit,
        )
        .map_err(|e| alloc::format!("failed to run '{}': {e}", self.args[0]))?;
        Ok((spawned, comm))
    }
}

/// Shell command: `linux` (list available Limine Linux binaries),
/// `linux <name> [args...]` (load and run a Linux x86-64 ELF64 boot module),
/// or `linux /path [args...]` (load and run a static or dynamically linked
/// ELF64 binary from the VFS, its `PT_INTERP` interpreter too).
#[cfg_attr(feature = "ktest", allow(dead_code))]
pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    if args.is_empty() {
        let mods = modules::list();
        if mods.is_empty() {
            let _ = writeln!(ctx.out, "linux: no boot modules loaded");
            return;
        }
        let _ = writeln!(ctx.out, "linux: {} boot module(s):", mods.len());
        for m in mods {
            let kib = m.bytes.len().div_ceil(1024);
            let _ = writeln!(ctx.out, "  {} ({kib} KiB)", m.name);
        }
        return;
    }

    if ctx.piped() {
        return ctx.fail("linux: not in a pipeline");
    }

    let io = match ctx.out.place() {
        Place::Anywhere => ConsoleIo::Serial,
        Place::Vt(vt) => match process::VtId::new(vt) {
            Some(vt) => ConsoleIo::Vt(vt),
            None => return ctx.fail("linux: invalid virtual terminal"),
        },
        Place::Window(_) => return ctx.fail("linux: run from serial or a virtual terminal"),
    };

    let name = &args[0];
    let (exec, module_name) = match resolve_exec(name) {
        Ok(resolved) => resolved,
        Err(msg) => return ctx.fail(format_args!("linux: {msg}")),
    };

    let argv: Vec<&[u8]> = args.iter().map(|s| s.as_bytes()).collect();
    let (exit, leaked_frames) = match run_exec(&exec, module_name, &argv, name.as_bytes(), io) {
        Ok(ran) => ran,
        Err(RunError::Load(e)) => return ctx.fail(format_args!("linux: failed to load '{name}': {e}")),
        Err(RunError::Run(e)) => return ctx.fail(format_args!("linux: failed to run '{name}': {e}")),
    };

    let signal = exit.signal().map_or(0, |sig| sig.number());
    let status = exit.status();
    match exit {
        UserExit::Exited(_) => {
            let _ = writeln!(ctx.out, "linux: {name} exit={status} leaked_frames={leaked_frames}");
        }
        UserExit::Signaled(_) => {
            let _ = writeln!(ctx.out, "linux: {name} exit={} signal={} leaked_frames={leaked_frames}", status, signal);
        }
        UserExit::Fault { vector, error_code, rip, cr2 } => {
            let _ = writeln!(
                ctx.out,
                "linux: {name} exit={} signal={} vector={vector} ({}) error={error_code:#x} rip={rip:#x} cr2={cr2:#x} leaked_frames={leaked_frames}",
                status,
                signal,
                arch::idt::exception_name(vector),
            );
        }
        UserExit::NonCanonicalRip(rip) => {
            let _ = writeln!(
                ctx.out,
                "linux: {name} exit={status} signal={signal} non-canonical rip={rip:#x} leaked_frames={leaked_frames}"
            );
        }
        UserExit::BusError { rip, cr2 } => {
            let _ = writeln!(
                ctx.out,
                "linux: {name} exit={status} signal={signal} rip={rip:#x} cr2={cr2:#x} leaked_frames={leaked_frames}"
            );
        }
    }
}

crate::ktest!(
    fn abi_constants_match_spec() {
        use core::mem::size_of;

        // 1. All 30 M6 Linux x86-64 syscall numbers (ARCHITECTURE.md §8).
        let expected_syscalls: &[(u32, u32, &str)] = &[
            (general::__NR_read, 0, "read"),
            (general::__NR_write, 1, "write"),
            (general::__NR_close, 3, "close"),
            (general::__NR_fstat, 5, "fstat"),
            (general::__NR_mmap, 9, "mmap"),
            (general::__NR_mprotect, 10, "mprotect"),
            (general::__NR_munmap, 11, "munmap"),
            (general::__NR_brk, 12, "brk"),
            (general::__NR_rt_sigaction, 13, "rt_sigaction"),
            (general::__NR_rt_sigprocmask, 14, "rt_sigprocmask"),
            (general::__NR_ioctl, 16, "ioctl"),
            (general::__NR_readv, 19, "readv"),
            (general::__NR_writev, 20, "writev"),
            (general::__NR_getpid, 39, "getpid"),
            (general::__NR_exit, 60, "exit"),
            (general::__NR_uname, 63, "uname"),
            (general::__NR_getcwd, 79, "getcwd"),
            (general::__NR_getuid, 102, "getuid"),
            (general::__NR_getgid, 104, "getgid"),
            (general::__NR_geteuid, 107, "geteuid"),
            (general::__NR_getegid, 108, "getegid"),
            (general::__NR_getppid, 110, "getppid"),
            (general::__NR_getpgrp, 111, "getpgrp"),
            (general::__NR_arch_prctl, 158, "arch_prctl"),
            (general::__NR_gettid, 186, "gettid"),
            (general::__NR_set_tid_address, 218, "set_tid_address"),
            (general::__NR_clock_gettime, 228, "clock_gettime"),
            (general::__NR_exit_group, 231, "exit_group"),
            (general::__NR_prlimit64, 302, "prlimit64"),
            (general::__NR_getrandom, 318, "getrandom"),
        ];
        crate::kassert_eq!(M6_SYSCALLS.len(), 30);
        crate::kassert_eq!(expected_syscalls.len(), 30);
        for &(actual, spec_nr, name) in expected_syscalls {
            crate::kassert_eq!(actual, spec_nr);
            crate::kassert_eq!(table_syscall_name(spec_nr), Some(name));
            crate::kassert_eq!(syscall_name(spec_nr), Some(name));
        }
        crate::kassert_eq!(syscall_name(u32::MAX), None);

        // 2. Core Linux errno values.
        crate::kassert_eq!(errno::EPERM, 1);
        crate::kassert_eq!(errno::ENOENT, 2);
        crate::kassert_eq!(errno::ESRCH, 3);
        crate::kassert_eq!(errno::EINTR, 4);
        crate::kassert_eq!(errno::EBADF, 9);
        crate::kassert_eq!(errno::EAGAIN, 11);
        crate::kassert_eq!(errno::ENOMEM, 12);
        crate::kassert_eq!(errno::EFAULT, 14);
        crate::kassert_eq!(errno::EEXIST, 17);
        crate::kassert_eq!(errno::EINVAL, 22);
        crate::kassert_eq!(errno::ENOTTY, 25);
        crate::kassert_eq!(errno::ERANGE, 34);
        crate::kassert_eq!(errno::ENOSYS, 38);

        // 3. Terminal ioctl requests.
        crate::kassert_eq!(ioctl::TCGETS, 0x5401);
        crate::kassert_eq!(ioctl::TCSETS, 0x5402);
        crate::kassert_eq!(ioctl::TCSETSW, 0x5403);
        crate::kassert_eq!(ioctl::TCSETSF, 0x5404);
        crate::kassert_eq!(ioctl::TIOCGWINSZ, 0x5413);

        // 4. arch_prctl FS base codes.
        crate::kassert_eq!(ARCH_SET_FS, 0x1002);
        crate::kassert_eq!(ARCH_GET_FS, 0x1003);

        // 5. CLOCK_* IDs supported in M6.
        crate::kassert_eq!(general::CLOCK_REALTIME, 0);
        crate::kassert_eq!(general::CLOCK_MONOTONIC, 1);
        crate::kassert_eq!(general::CLOCK_MONOTONIC_RAW, 4);
        crate::kassert_eq!(general::CLOCK_REALTIME_COARSE, 5);
        crate::kassert_eq!(general::CLOCK_MONOTONIC_COARSE, 6);
        crate::kassert_eq!(general::CLOCK_BOOTTIME, 7);

        // 6. Memory protection / mapping and rlimit constants used in M6.
        crate::kassert_eq!(general::PROT_NONE, 0);
        crate::kassert_eq!(general::PROT_READ, 1);
        crate::kassert_eq!(general::PROT_WRITE, 2);
        crate::kassert_eq!(general::PROT_EXEC, 4);
        crate::kassert_eq!(general::MAP_SHARED, 1);
        crate::kassert_eq!(general::MAP_PRIVATE, 2);
        crate::kassert_eq!(general::MAP_FIXED, 0x10);
        crate::kassert_eq!(general::MAP_ANONYMOUS, 0x20);
        crate::kassert_eq!(general::MAP_FIXED_NOREPLACE, 0x10_0000);
        crate::kassert_eq!(general::RLIMIT_STACK, 3);
        crate::kassert_eq!(general::RLIMIT_NOFILE, 7);
        crate::kassert_eq!(general::RLIM_NLIMITS, 16);

        // 7. Exact Linux x86-64 ABI struct sizes and key field offsets.
        crate::kassert_eq!(size_of::<Utsname>(), 390);
        crate::kassert_eq!(size_of::<general::timespec>(), 16);
        crate::kassert_eq!(size_of::<general::__kernel_timespec>(), 16);
        crate::kassert_eq!(size_of::<general::iovec>(), 16);
        crate::kassert_eq!(size_of::<general::stat>(), 144);
        crate::kassert_eq!(size_of::<general::termios>(), 36);
        crate::kassert_eq!(size_of::<general::winsize>(), 8);
        crate::kassert_eq!(size_of::<general::rlimit64>(), 16);
        crate::kassert_eq!(size_of::<general::sigaction>(), 32);
        crate::kassert_eq!(size_of::<general::kernel_sigaction>(), 32);
        crate::kassert_eq!(core::mem::offset_of!(general::stat, st_mode), 24);
        crate::kassert_eq!(core::mem::offset_of!(general::stat, st_size), 48);
        crate::kassert_eq!(core::mem::offset_of!(general::kernel_sigaction, sa_mask), 24);
        crate::kassert_eq!(core::mem::offset_of!(Utsname, release), 130);

        // 8. Default utsname payload matches ARCHITECTURE.md §8.
        let uts = core::hint::black_box(default_utsname());
        crate::kassert_eq!(read_uts_field(&uts.sysname), "Linux");
        crate::kassert_eq!(read_uts_field(&uts.release), "6.6.0-lumen");
        crate::kassert_eq!(read_uts_field(&uts.machine), "x86_64");

        Ok(())
    }
);

crate::ktest!(
    fn m7_abi_constants_match_spec() {
        use core::mem::{offset_of, size_of};

        // 1. All 49 rows of ARCHITECTURE.md §8's M7 syscall table, by number.
        //    Two are M6's (`mmap` 9, `getcwd` 79: extended in M7, still in
        //    `M6_SYSCALLS`); the other 47 are `M7_SYSCALLS`, whose
        //    `linux-raw-sys` constants `syscall_name` checks against these.
        let m6_rows: &[(u32, &str)] = &[(9, "mmap"), (79, "getcwd")];
        let m7_rows: &[(u32, &str)] = &[
            (2, "open"),
            (4, "stat"),
            (6, "lstat"),
            (8, "lseek"),
            (17, "pread64"),
            (18, "pwrite64"),
            (21, "access"),
            (26, "msync"),
            (72, "fcntl"),
            (73, "flock"),
            (74, "fsync"),
            (75, "fdatasync"),
            (76, "truncate"),
            (77, "ftruncate"),
            (80, "chdir"),
            (81, "fchdir"),
            (82, "rename"),
            (83, "mkdir"),
            (84, "rmdir"),
            (86, "link"),
            (87, "unlink"),
            (88, "symlink"),
            (89, "readlink"),
            (90, "chmod"),
            (91, "fchmod"),
            (92, "chown"),
            (93, "fchown"),
            (94, "lchown"),
            (95, "umask"),
            (162, "sync"),
            (217, "getdents64"),
            (257, "openat"),
            (258, "mkdirat"),
            (260, "fchownat"),
            (262, "newfstatat"),
            (263, "unlinkat"),
            (264, "renameat"),
            (265, "linkat"),
            (266, "symlinkat"),
            (267, "readlinkat"),
            (268, "fchmodat"),
            (269, "faccessat"),
            (280, "utimensat"),
            (316, "renameat2"),
            (332, "statx"),
            (439, "faccessat2"),
            (452, "fchmodat2"),
        ];
        crate::kassert_eq!(m6_rows.len() + m7_rows.len(), 49);
        crate::kassert_eq!(M7_SYSCALLS.len(), 47);
        crate::kassert_eq!(m7_rows.len(), M7_SYSCALLS.len());
        for &(nr, name) in m6_rows {
            crate::kassert_eq!(tables_of(nr), (true, false, false, false));
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        for &(nr, name) in m7_rows {
            crate::kassert_eq!(tables_of(nr), (false, true, false, false));
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        // No number twice: with the lengths above, `M7_SYSCALLS` is exactly
        // the 47 rows.
        for (i, &(nr, _)) in M7_SYSCALLS.iter().enumerate() {
            crate::kassert!(M7_SYSCALLS[i + 1..].iter().all(|&(other, _)| other != nr));
        }

        // 2. The flags and commands the M7 syscalls take (Linux x86-64 values).
        //    `*at` flags: `AT_EACCESS` (faccessat2) and `AT_REMOVEDIR`
        //    (unlinkat) share a bit, so each syscall reads only its own.
        crate::kassert_eq!(general::AT_FDCWD, -100);
        crate::kassert_eq!(general::AT_SYMLINK_NOFOLLOW, 0x100);
        crate::kassert_eq!(general::AT_EACCESS, 0x200);
        crate::kassert_eq!(general::AT_REMOVEDIR, 0x200);
        crate::kassert_eq!(general::AT_SYMLINK_FOLLOW, 0x400);
        crate::kassert_eq!(general::AT_NO_AUTOMOUNT, 0x800);
        crate::kassert_eq!(general::AT_EMPTY_PATH, 0x1000);
        crate::kassert_eq!(general::AT_STATX_SYNC_TYPE, 0x6000);
        crate::kassert_eq!(general::AT_STATX_SYNC_AS_STAT, 0);
        crate::kassert_eq!(general::AT_STATX_FORCE_SYNC, 0x2000);
        crate::kassert_eq!(general::AT_STATX_DONT_SYNC, 0x4000);
        crate::kassert_eq!(general::STATX_BASIC_STATS, 0x7ff);
        crate::kassert_eq!(general::PATH_MAX, 4096);
        //    `open` flags: `O_TMPFILE` includes `O_DIRECTORY`, so a check for
        //    `O_DIRECTORY` alone also matches it.
        crate::kassert_eq!(general::O_RDONLY, 0);
        crate::kassert_eq!(general::O_WRONLY, 1);
        crate::kassert_eq!(general::O_RDWR, 2);
        crate::kassert_eq!(general::O_ACCMODE, 3);
        crate::kassert_eq!(general::O_NOCTTY, 0o400);
        crate::kassert_eq!(general::O_DIRECTORY, 0o200_000);
        crate::kassert_eq!(general::O_NOFOLLOW, 0o400_000);
        crate::kassert_eq!(general::O_CLOEXEC, 0o2_000_000);
        crate::kassert_eq!(general::O_PATH, 0o10_000_000);
        crate::kassert_eq!(general::O_TMPFILE, 0o20_000_000 | general::O_DIRECTORY);
        //    `access` modes.
        crate::kassert_eq!(general::F_OK, 0);
        crate::kassert_eq!(general::X_OK, 1);
        crate::kassert_eq!(general::W_OK, 2);
        crate::kassert_eq!(general::R_OK, 4);
        //    `fcntl` commands and `flock` operations.
        crate::kassert_eq!(general::F_DUPFD, 0);
        crate::kassert_eq!(general::F_GETFD, 1);
        crate::kassert_eq!(general::F_SETFD, 2);
        crate::kassert_eq!(general::F_GETFL, 3);
        crate::kassert_eq!(general::F_SETFL, 4);
        crate::kassert_eq!(general::F_GETLK, 5);
        crate::kassert_eq!(general::F_SETLK, 6);
        crate::kassert_eq!(general::F_SETLKW, 7);
        crate::kassert_eq!(general::F_DUPFD_CLOEXEC, 1030);
        crate::kassert_eq!(general::FD_CLOEXEC, 1);
        crate::kassert_eq!(general::F_RDLCK, 0);
        crate::kassert_eq!(general::F_WRLCK, 1);
        crate::kassert_eq!(general::F_UNLCK, 2);
        crate::kassert_eq!(general::LOCK_SH, 1);
        crate::kassert_eq!(general::LOCK_EX, 2);
        crate::kassert_eq!(general::LOCK_NB, 4);
        crate::kassert_eq!(general::LOCK_UN, 8);
        //    `utimensat`'s `tv_nsec` sentinels. (lumen-vfs's copies of these
        //    and the other flags are checked against linux-raw-sys's at
        //    compile time, in `syscall/at.rs`.)
        crate::kassert_eq!(general::UTIME_NOW, 0x3fff_ffff);
        crate::kassert_eq!(general::UTIME_OMIT, 0x3fff_fffe);
        //    `renameat2` flags: `RENAME_WHITEOUT` is one M7 rejects (`-EINVAL`).
        crate::kassert_eq!(general::RENAME_NOREPLACE, 1);
        crate::kassert_eq!(general::RENAME_EXCHANGE, 2);
        crate::kassert_eq!(general::RENAME_WHITEOUT, 4);
        //    `lseek` whences and `msync` flags.
        crate::kassert_eq!(general::SEEK_SET, 0);
        crate::kassert_eq!(general::SEEK_CUR, 1);
        crate::kassert_eq!(general::SEEK_END, 2);
        crate::kassert_eq!(general::SEEK_DATA, 3);
        crate::kassert_eq!(general::SEEK_HOLE, 4);
        crate::kassert_eq!(general::MS_ASYNC, 1);
        crate::kassert_eq!(general::MS_INVALIDATE, 2);
        crate::kassert_eq!(general::MS_SYNC, 4);

        // 3. The user-visible M7 structs' Linux x86-64 sizes and key offsets.
        //    `stat`: x86-64 puts `st_nlink` (8 bytes) before `st_mode`.
        crate::kassert_eq!(size_of::<general::stat>(), 144);
        crate::kassert_eq!(offset_of!(general::stat, st_nlink), 16);
        crate::kassert_eq!(offset_of!(general::stat, st_mode), 24);
        crate::kassert_eq!(offset_of!(general::stat, st_rdev), 40);
        crate::kassert_eq!(offset_of!(general::stat, st_size), 48);
        crate::kassert_eq!(offset_of!(general::stat, st_blocks), 64);
        crate::kassert_eq!(offset_of!(general::stat, st_atime), 72);
        crate::kassert_eq!(offset_of!(general::stat, st_mtime), 88);
        crate::kassert_eq!(offset_of!(general::stat, st_ctime), 104);
        //    `statx`.
        crate::kassert_eq!(size_of::<general::statx>(), 256);
        crate::kassert_eq!(size_of::<general::statx_timestamp>(), 16);
        crate::kassert_eq!(offset_of!(general::statx, stx_mode), 28);
        crate::kassert_eq!(offset_of!(general::statx, stx_ino), 32);
        crate::kassert_eq!(offset_of!(general::statx, stx_size), 40);
        crate::kassert_eq!(offset_of!(general::statx, stx_blocks), 48);
        crate::kassert_eq!(offset_of!(general::statx, stx_atime), 64);
        crate::kassert_eq!(offset_of!(general::statx, stx_mtime), 112);
        crate::kassert_eq!(offset_of!(general::statx, stx_rdev_major), 128);
        //    `linux_dirent64`: a 19-byte header (`d_ino`, `d_off`, `d_reclen`,
        //    `d_type`), then the NUL-terminated name. `size_of` says 24 (the
        //    header padded to 8), which is not a record's length: a record is
        //    the header plus the name and its NUL, rounded up to 8.
        crate::kassert_eq!(offset_of!(general::linux_dirent64, d_off), 8);
        crate::kassert_eq!(offset_of!(general::linux_dirent64, d_reclen), 16);
        crate::kassert_eq!(offset_of!(general::linux_dirent64, d_type), 18);
        crate::kassert_eq!(offset_of!(general::linux_dirent64, d_name), 19);
        crate::kassert_eq!(size_of::<general::linux_dirent64>(), 24);
        //    `struct flock` (`fcntl`'s `F_GETLK`/`F_SETLK`/`F_SETLKW`).
        crate::kassert_eq!(size_of::<general::flock>(), 32);
        crate::kassert_eq!(offset_of!(general::flock, l_whence), 2);
        crate::kassert_eq!(offset_of!(general::flock, l_start), 8);
        crate::kassert_eq!(offset_of!(general::flock, l_len), 16);
        crate::kassert_eq!(offset_of!(general::flock, l_pid), 24);

        Ok(())
    }
);

#[cfg(feature = "ktest")]
fn tables_of(nr: u32) -> (bool, bool, bool, bool) {
    let has = |t: &[(u32, &str)]| t.iter().any(|&(n, _)| n == nr);
    (has(M6_SYSCALLS), has(M7_SYSCALLS), has(M8_SYSCALLS), has(M9_SYSCALLS))
}

crate::ktest!(
    fn m8_abi_constants_match_spec() {
        use core::mem::{offset_of, size_of};

        // 1. Every row of ARCHITECTURE.md section 8's M8 syscall table, by
        //    number. Eleven are M6's and four M7's (changed in M8, still in
        //    their tables); `membarrier` moved to POST_M10_SYSCALLS, while `sendfile`
        //    moved to `M9_SYSCALLS` in M9; the other 60 are `M8_SYSCALLS`.
        //    Each spec number's name through `syscall_name` must be the row's,
        //    so the tables' `linux-raw-sys` constants equal these numbers.
        let m6_rows: &[(u32, &str)] = &[
            (13, "rt_sigaction"),
            (14, "rt_sigprocmask"),
            (16, "ioctl"),
            (39, "getpid"),
            (60, "exit"),
            (110, "getppid"),
            (111, "getpgrp"),
            (186, "gettid"),
            (218, "set_tid_address"),
            (231, "exit_group"),
            (302, "prlimit64"),
        ];
        let m7_rows: &[(u32, &str)] = &[(72, "fcntl"), (73, "flock"), (76, "truncate"), (77, "ftruncate")];
        let m8_rows: &[(u32, &str)] = &[
            (7, "poll"),
            (15, "rt_sigreturn"),
            (22, "pipe"),
            (23, "select"),
            (24, "sched_yield"),
            (32, "dup"),
            (33, "dup2"),
            (34, "pause"),
            (35, "nanosleep"),
            (36, "getitimer"),
            (37, "alarm"),
            (38, "setitimer"),
            (56, "clone"),
            (57, "fork"),
            (58, "vfork"),
            (59, "execve"),
            (61, "wait4"),
            (62, "kill"),
            (98, "getrusage"),
            (99, "sysinfo"),
            (109, "setpgid"),
            (112, "setsid"),
            (121, "getpgid"),
            (124, "getsid"),
            (127, "rt_sigpending"),
            (128, "rt_sigtimedwait"),
            (129, "rt_sigqueueinfo"),
            (130, "rt_sigsuspend"),
            (131, "sigaltstack"),
            (133, "mknod"),
            (137, "statfs"),
            (138, "fstatfs"),
            (140, "getpriority"),
            (141, "setpriority"),
            (200, "tkill"),
            (202, "futex"),
            (203, "sched_setaffinity"),
            (204, "sched_getaffinity"),
            (219, "restart_syscall"),
            (222, "timer_create"),
            (223, "timer_settime"),
            (224, "timer_gettime"),
            (225, "timer_getoverrun"),
            (226, "timer_delete"),
            (229, "clock_getres"),
            (230, "clock_nanosleep"),
            (234, "tgkill"),
            (247, "waitid"),
            (259, "mknodat"),
            (270, "pselect6"),
            (271, "ppoll"),
            (273, "set_robust_list"),
            (274, "get_robust_list"),
            (292, "dup3"),
            (293, "pipe2"),
            (297, "rt_tgsigqueueinfo"),
            (309, "getcpu"),
        ];
        crate::kassert_eq!(M8_SYSCALLS.len(), 57);
        crate::kassert_eq!(m8_rows.len(), M8_SYSCALLS.len());
        for &(nr, name) in m6_rows {
            crate::kassert_eq!(tables_of(nr), (true, false, false, false));
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        for &(nr, name) in m7_rows {
            crate::kassert_eq!(tables_of(nr), (false, true, false, false));
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        for &(nr, name) in m8_rows {
            crate::kassert_eq!(tables_of(nr), (false, false, true, false));
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        crate::kassert_eq!(table_syscall_name(324), Some("membarrier"));
        // `sendfile` was `-ENOSYS` in M8 and moved to `M9_SYSCALLS` in M9 (C7).
        crate::kassert_eq!(general::__NR_sendfile, 40);
        crate::kassert_eq!(tables_of(40), (false, false, false, true));
        crate::kassert_eq!(table_syscall_name(40), Some("sendfile"));
        crate::kassert_eq!(syscall_name(40), Some("sendfile"));
        // No number twice: with the lengths above, `M8_SYSCALLS` is exactly
        // the 60 rows.
        for (i, &(nr, _)) in M8_SYSCALLS.iter().enumerate() {
            crate::kassert!(M8_SYSCALLS[i + 1..].iter().all(|&(other, _)| other != nr));
        }
        //    The other `-ENOSYS` decisions (section 8, "Stays `-ENOSYS` in
        //    M8"): no table has them either.
        for (nr, name) in [
            (general::__NR_clone3, "clone3"),
            (general::__NR_execveat, "execveat"),
            (general::__NR_futex_waitv, "futex_waitv"),
            (general::__NR_signalfd, "signalfd"),
            (general::__NR_signalfd4, "signalfd4"),
        ] {
            crate::kassert_eq!(table_syscall_name(nr), None);
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        for &(nr, name) in POST_M10_SYSCALLS {
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
        }
        // Every diagnostic-only name must remain absent from all milestone tables.
        for &(nr, name) in ENOSYS_BY_DECISION_NAMES {
            crate::kassert_eq!(table_syscall_name(nr), None);
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        crate::kassert_eq!(general::__NR_clone3, 435);
        crate::kassert_eq!(general::__NR_execveat, 322);
        crate::kassert_eq!(general::__NR_futex_waitv, 449);
        crate::kassert_eq!(general::__NR_sched_setparam, 142);
        crate::kassert_eq!(general::__NR_sched_getparam, 143);
        crate::kassert_eq!(general::__NR_sched_setscheduler, 144);
        crate::kassert_eq!(general::__NR_sched_getscheduler, 145);
        crate::kassert_eq!(general::__NR_sched_get_priority_max, 146);
        crate::kassert_eq!(general::__NR_sched_get_priority_min, 147);
        crate::kassert_eq!(general::__NR_sched_rr_get_interval, 148);
        crate::kassert_eq!(general::__NR_signalfd, 282);
        crate::kassert_eq!(general::__NR_signalfd4, 289);
        crate::kassert_eq!(general::__NR_times, 100);

        // 2. The flags, commands and codes the M8 syscalls take (Linux
        //    x86-64 values).
        //    `clone`'s flags: `fork`'s exit signal sits in the low byte.
        crate::kassert_eq!(general::CSIGNAL, 0xff);
        crate::kassert_eq!(general::CLONE_VM, 0x100);
        crate::kassert_eq!(general::CLONE_FS, 0x200);
        crate::kassert_eq!(general::CLONE_FILES, 0x400);
        crate::kassert_eq!(general::CLONE_SIGHAND, 0x800);
        crate::kassert_eq!(general::CLONE_PIDFD, 0x1000);
        crate::kassert_eq!(general::CLONE_PTRACE, 0x2000);
        crate::kassert_eq!(general::CLONE_VFORK, 0x4000);
        crate::kassert_eq!(general::CLONE_PARENT, 0x8000);
        crate::kassert_eq!(general::CLONE_THREAD, 0x1_0000);
        crate::kassert_eq!(general::CLONE_NEWNS, 0x2_0000);
        crate::kassert_eq!(general::CLONE_SYSVSEM, 0x4_0000);
        crate::kassert_eq!(general::CLONE_SETTLS, 0x8_0000);
        crate::kassert_eq!(general::CLONE_PARENT_SETTID, 0x10_0000);
        crate::kassert_eq!(general::CLONE_CHILD_CLEARTID, 0x20_0000);
        crate::kassert_eq!(general::CLONE_DETACHED, 0x40_0000);
        crate::kassert_eq!(general::CLONE_UNTRACED, 0x80_0000);
        crate::kassert_eq!(general::CLONE_CHILD_SETTID, 0x100_0000);
        //    `wait4`/`waitid` options and `waitid`'s id types.
        crate::kassert_eq!(general::WNOHANG, 1);
        crate::kassert_eq!(general::WUNTRACED, 2);
        crate::kassert_eq!(general::WSTOPPED, 2);
        crate::kassert_eq!(general::WEXITED, 4);
        crate::kassert_eq!(general::WCONTINUED, 8);
        crate::kassert_eq!(general::WNOWAIT, 0x100_0000);
        crate::kassert_eq!(general::__WNOTHREAD, 0x2000_0000);
        crate::kassert_eq!(general::__WALL, 0x4000_0000);
        crate::kassert_eq!(general::__WCLONE, 0x8000_0000);
        crate::kassert_eq!(general::P_ALL, 0);
        crate::kassert_eq!(general::P_PID, 1);
        crate::kassert_eq!(general::P_PGID, 2);
        crate::kassert_eq!(general::P_PIDFD, 3);
        //    Signal numbers: the 31 standard ones, then the real-time range.
        let signals: &[(u32, u32)] = &[
            (general::SIGHUP, 1),
            (general::SIGINT, 2),
            (general::SIGQUIT, 3),
            (general::SIGILL, 4),
            (general::SIGTRAP, 5),
            (general::SIGABRT, 6),
            (general::SIGBUS, 7),
            (general::SIGFPE, 8),
            (general::SIGKILL, 9),
            (general::SIGUSR1, 10),
            (general::SIGSEGV, 11),
            (general::SIGUSR2, 12),
            (general::SIGPIPE, 13),
            (general::SIGALRM, 14),
            (general::SIGTERM, 15),
            (general::SIGSTKFLT, 16),
            (general::SIGCHLD, 17),
            (general::SIGCONT, 18),
            (general::SIGSTOP, 19),
            (general::SIGTSTP, 20),
            (general::SIGTTIN, 21),
            (general::SIGTTOU, 22),
            (general::SIGURG, 23),
            (general::SIGXCPU, 24),
            (general::SIGXFSZ, 25),
            (general::SIGVTALRM, 26),
            (general::SIGPROF, 27),
            (general::SIGWINCH, 28),
            (general::SIGIO, 29),
            (general::SIGPWR, 30),
            (general::SIGSYS, 31),
            (general::SIGRTMIN, 32),
            (general::_NSIG, 64),
        ];
        for &(actual, spec) in signals {
            crate::kassert_eq!(actual, spec);
        }
        //    `rt_sigaction`'s flags and `rt_sigprocmask`'s `how`.
        crate::kassert_eq!(general::SA_NOCLDSTOP, 1);
        crate::kassert_eq!(general::SA_NOCLDWAIT, 2);
        crate::kassert_eq!(general::SA_SIGINFO, 4);
        crate::kassert_eq!(general::SA_RESTORER, 0x400_0000);
        crate::kassert_eq!(general::SA_ONSTACK, 0x800_0000);
        crate::kassert_eq!(general::SA_RESTART, 0x1000_0000);
        crate::kassert_eq!(general::SA_NODEFER, 0x4000_0000);
        crate::kassert_eq!(general::SA_RESETHAND, 0x8000_0000);
        crate::kassert_eq!(general::SIG_BLOCK, 0);
        crate::kassert_eq!(general::SIG_UNBLOCK, 1);
        crate::kassert_eq!(general::SIG_SETMASK, 2);
        //    `sigaltstack`'s flags and sizes.
        crate::kassert_eq!(general::SS_ONSTACK, 1);
        crate::kassert_eq!(general::SS_DISABLE, 2);
        crate::kassert_eq!(general::SS_AUTODISARM, 0x8000_0000);
        crate::kassert_eq!(general::MINSIGSTKSZ, 2048);
        crate::kassert_eq!(general::SIGSTKSZ, 8192);
        //    `siginfo`'s codes: who sent a signal, and `SIGCHLD`'s,
        //    `SIGSEGV`'s and `SIGBUS`'s reasons.
        crate::kassert_eq!(general::SI_USER, 0);
        crate::kassert_eq!(general::SI_KERNEL, 0x80);
        crate::kassert_eq!(general::SI_QUEUE, -1);
        crate::kassert_eq!(general::SI_TIMER, -2);
        crate::kassert_eq!(general::SI_TKILL, -6);
        crate::kassert_eq!(general::CLD_EXITED, 1);
        crate::kassert_eq!(general::CLD_KILLED, 2);
        crate::kassert_eq!(general::CLD_DUMPED, 3);
        crate::kassert_eq!(general::CLD_TRAPPED, 4);
        crate::kassert_eq!(general::CLD_STOPPED, 5);
        crate::kassert_eq!(general::CLD_CONTINUED, 6);
        crate::kassert_eq!(general::SEGV_MAPERR, 1);
        crate::kassert_eq!(general::SEGV_ACCERR, 2);
        crate::kassert_eq!(general::BUS_ADRERR, 2);
        //    Timers: `sigevent`'s notifications, `TIMER_ABSTIME`, the
        //    interval timers, and the clocks M8 refuses (`-EINVAL`).
        crate::kassert_eq!(general::SIGEV_SIGNAL, 0);
        crate::kassert_eq!(general::SIGEV_NONE, 1);
        crate::kassert_eq!(general::SIGEV_THREAD, 2);
        crate::kassert_eq!(general::SIGEV_THREAD_ID, 4);
        crate::kassert_eq!(general::TIMER_ABSTIME, 1);
        crate::kassert_eq!(general::ITIMER_REAL, 0);
        crate::kassert_eq!(general::ITIMER_VIRTUAL, 1);
        crate::kassert_eq!(general::ITIMER_PROF, 2);
        crate::kassert_eq!(general::CLOCK_PROCESS_CPUTIME_ID, 2);
        crate::kassert_eq!(general::CLOCK_THREAD_CPUTIME_ID, 3);
        crate::kassert_eq!(general::CLOCK_REALTIME_ALARM, 8);
        crate::kassert_eq!(general::CLOCK_BOOTTIME_ALARM, 9);
        crate::kassert_eq!(general::CLOCK_TAI, 11);
        //    `futex`'s operations, flags and robust-list words.
        crate::kassert_eq!(general::FUTEX_WAIT, 0);
        crate::kassert_eq!(general::FUTEX_WAKE, 1);
        crate::kassert_eq!(general::FUTEX_REQUEUE, 3);
        crate::kassert_eq!(general::FUTEX_CMP_REQUEUE, 4);
        crate::kassert_eq!(general::FUTEX_WAKE_OP, 5);
        crate::kassert_eq!(general::FUTEX_LOCK_PI, 6);
        crate::kassert_eq!(general::FUTEX_WAIT_BITSET, 9);
        crate::kassert_eq!(general::FUTEX_WAKE_BITSET, 10);
        crate::kassert_eq!(general::FUTEX_PRIVATE_FLAG, 0x80);
        crate::kassert_eq!(general::FUTEX_CLOCK_REALTIME, 0x100);
        crate::kassert_eq!(general::FUTEX_CMD_MASK, !0x180);
        crate::kassert_eq!(general::FUTEX_BITSET_MATCH_ANY, 0xffff_ffff);
        crate::kassert_eq!(general::FUTEX_WAITERS, 0x8000_0000);
        crate::kassert_eq!(general::FUTEX_OWNER_DIED, 0x4000_0000);
        crate::kassert_eq!(general::FUTEX_TID_MASK, 0x3fff_ffff);
        crate::kassert_eq!(general::ROBUST_LIST_LIMIT, 2048);
        //    `poll` events (`select`'s sets are made of them).
        crate::kassert_eq!(general::POLLIN, 0x1);
        crate::kassert_eq!(general::POLLPRI, 0x2);
        crate::kassert_eq!(general::POLLOUT, 0x4);
        crate::kassert_eq!(general::POLLERR, 0x8);
        crate::kassert_eq!(general::POLLHUP, 0x10);
        crate::kassert_eq!(general::POLLNVAL, 0x20);
        crate::kassert_eq!(general::POLLRDNORM, 0x40);
        crate::kassert_eq!(general::POLLRDBAND, 0x80);
        crate::kassert_eq!(general::POLLWRNORM, 0x100);
        crate::kassert_eq!(general::POLLWRBAND, 0x200);
        //    Pipes: `pipe2`'s and `dup3`'s flags, `fcntl`'s pipe sizes,
        //    `FIONREAD`; `mknod`'s file types.
        crate::kassert_eq!(general::O_NONBLOCK, 0o4000);
        crate::kassert_eq!(general::O_DIRECT, 0o40_000);
        crate::kassert_eq!(general::O_CLOEXEC, 0o2_000_000);
        crate::kassert_eq!(general::F_SETPIPE_SZ, 1031);
        crate::kassert_eq!(general::F_GETPIPE_SZ, 1032);
        crate::kassert_eq!(ioctl::FIONREAD, 0x541b);
        crate::kassert_eq!(general::S_IFMT, 0o170_000);
        crate::kassert_eq!(general::S_IFSOCK, 0o140_000);
        crate::kassert_eq!(general::S_IFREG, 0o100_000);
        crate::kassert_eq!(general::S_IFBLK, 0o60_000);
        crate::kassert_eq!(general::S_IFDIR, 0o40_000);
        crate::kassert_eq!(general::S_IFCHR, 0o20_000);
        crate::kassert_eq!(general::S_IFIFO, 0o10_000);
        //    The terminal requests M8's PTYs and console take.
        crate::kassert_eq!(ioctl::TCFLSH, 0x540b);
        crate::kassert_eq!(ioctl::TIOCSCTTY, 0x540e);
        crate::kassert_eq!(ioctl::TIOCGPGRP, 0x540f);
        crate::kassert_eq!(ioctl::TIOCSPGRP, 0x5410);
        crate::kassert_eq!(ioctl::TIOCSWINSZ, 0x5414);
        crate::kassert_eq!(ioctl::TIOCNOTTY, 0x5422);
        crate::kassert_eq!(ioctl::TIOCGSID, 0x5429);
        crate::kassert_eq!(ioctl::TIOCGPTN, 0x8004_5430);
        crate::kassert_eq!(ioctl::TIOCSPTLCK, 0x4004_5431);
        //    The small calls: priorities, `getrusage`'s `who`, `prctl`'s
        //    names, `statfs`'s magic numbers, `RLIMIT_STACK`.
        crate::kassert_eq!(general::PRIO_PROCESS, 0);
        crate::kassert_eq!(general::PRIO_PGRP, 1);
        crate::kassert_eq!(general::PRIO_USER, 2);
        crate::kassert_eq!(general::RUSAGE_SELF, 0);
        crate::kassert_eq!(general::RUSAGE_CHILDREN, -1);
        crate::kassert_eq!(general::RUSAGE_THREAD, 1);
        crate::kassert_eq!(prctl::PR_SET_PDEATHSIG, 1);
        crate::kassert_eq!(prctl::PR_GET_PDEATHSIG, 2);
        crate::kassert_eq!(prctl::PR_SET_NAME, 15);
        crate::kassert_eq!(prctl::PR_GET_NAME, 16);
        crate::kassert_eq!(general::EXT4_SUPER_MAGIC, 0xef53);
        crate::kassert_eq!(general::TMPFS_MAGIC, 0x0102_1994);
        crate::kassert_eq!(general::PROC_SUPER_MAGIC, 0x9fa0);
        crate::kassert_eq!(general::RLIMIT_STACK, 3);
        crate::kassert_eq!(general::RLIM_INFINITY, !0);

        // 3. The errnos the M8 table returns.
        let errnos: &[(u32, u32)] = &[
            (errno::EPERM, 1),
            (errno::ESRCH, 3),
            (errno::EINTR, 4),
            (errno::E2BIG, 7),
            (errno::ENOEXEC, 8),
            (errno::EBADF, 9),
            (errno::ECHILD, 10),
            (errno::EAGAIN, 11),
            (errno::ENOMEM, 12),
            (errno::EFAULT, 14),
            (errno::EBUSY, 16),
            (errno::EEXIST, 17),
            (errno::EINVAL, 22),
            (errno::EMFILE, 24),
            (errno::ENOTTY, 25),
            (errno::ESPIPE, 29),
            (errno::EROFS, 30),
            (errno::EPIPE, 32),
            (errno::EDEADLK, 35),
            (errno::ENOSYS, 38),
            (errno::EOPNOTSUPP, 95),
            (errno::ETIMEDOUT, 110),
        ];
        for &(actual, spec) in errnos {
            crate::kassert_eq!(actual, spec);
        }

        // 4. The user-visible M8 structs' Linux x86-64 sizes and key offsets.
        //    `siginfo`: 128 bytes, the union of each kind's fields at 16.
        crate::kassert_eq!(size_of::<general::siginfo>(), 128);
        crate::kassert_eq!(offset_of!(general::siginfo__bindgen_ty_1__bindgen_ty_1, si_errno), 4);
        crate::kassert_eq!(offset_of!(general::siginfo__bindgen_ty_1__bindgen_ty_1, si_code), 8);
        crate::kassert_eq!(offset_of!(general::siginfo__bindgen_ty_1__bindgen_ty_1, _sifields), 16);
        //    Each kind's fields, offsets in the union: `kill`'s sender,
        //    a POSIX timer's (C13), `sigqueue`'s value, `SIGCHLD`'s status
        //    and times (`waitid`, C6) and a fault's address (C5).
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_1, _pid), 0);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_1, _uid), 4);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_2, _tid), 0);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_2, _overrun), 4);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_2, _sigval), 8);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_3, _pid), 0);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_3, _uid), 4);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_3, _sigval), 8);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_4, _pid), 0);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_4, _uid), 4);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_4, _status), 8);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_4, _utime), 16);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_4, _stime), 24);
        crate::kassert_eq!(offset_of!(general::__sifields__bindgen_ty_5, _addr), 0);
        crate::kassert_eq!(size_of::<general::sigval_t>(), 8);
        //    `stack_t` (`sigaltstack`).
        crate::kassert_eq!(size_of::<general::stack_t>(), 24);
        crate::kassert_eq!(offset_of!(general::stack_t, ss_flags), 8);
        crate::kassert_eq!(offset_of!(general::stack_t, ss_size), 16);
        //    `sigevent` (`timer_create`).
        crate::kassert_eq!(size_of::<general::sigevent>(), 64);
        crate::kassert_eq!(offset_of!(general::sigevent, sigev_signo), 8);
        crate::kassert_eq!(offset_of!(general::sigevent, sigev_notify), 12);
        crate::kassert_eq!(offset_of!(general::sigevent, _sigev_un), 16);
        //    The time structs: `timeval` (`select`, `getrusage`), `itimerval`
        //    (`setitimer`), `itimerspec` (`timer_settime`).
        crate::kassert_eq!(size_of::<general::timeval>(), 16);
        crate::kassert_eq!(size_of::<general::__kernel_old_timeval>(), 16);
        crate::kassert_eq!(size_of::<general::itimerval>(), 32);
        crate::kassert_eq!(offset_of!(general::itimerval, it_value), 16);
        crate::kassert_eq!(size_of::<general::__kernel_itimerspec>(), 32);
        crate::kassert_eq!(offset_of!(general::__kernel_itimerspec, it_value), 16);
        //    `struct rusage`: two `timeval`s, then 14 longs.
        crate::kassert_eq!(size_of::<general::rusage>(), 144);
        crate::kassert_eq!(offset_of!(general::rusage, ru_stime), 16);
        crate::kassert_eq!(offset_of!(general::rusage, ru_maxrss), 32);
        crate::kassert_eq!(offset_of!(general::rusage, ru_nivcsw), 136);
        //    `struct sysinfo`.
        crate::kassert_eq!(size_of::<system::sysinfo>(), 112);
        crate::kassert_eq!(offset_of!(system::sysinfo, totalram), 32);
        crate::kassert_eq!(offset_of!(system::sysinfo, bufferram), 56);
        crate::kassert_eq!(offset_of!(system::sysinfo, procs), 80);
        crate::kassert_eq!(offset_of!(system::sysinfo, totalhigh), 88);
        crate::kassert_eq!(offset_of!(system::sysinfo, mem_unit), 104);
        //    `struct statfs`.
        crate::kassert_eq!(size_of::<general::statfs>(), 120);
        crate::kassert_eq!(offset_of!(general::statfs, f_bsize), 8);
        crate::kassert_eq!(offset_of!(general::statfs, f_fsid), 56);
        crate::kassert_eq!(offset_of!(general::statfs, f_namelen), 64);
        crate::kassert_eq!(offset_of!(general::statfs, f_frsize), 72);
        crate::kassert_eq!(offset_of!(general::statfs, f_flags), 80);
        //    `struct robust_list_head` (`set_robust_list`'s `len`).
        crate::kassert_eq!(size_of::<general::robust_list_head>(), 24);
        crate::kassert_eq!(offset_of!(general::robust_list_head, futex_offset), 8);
        crate::kassert_eq!(offset_of!(general::robust_list_head, list_op_pending), 16);
        //    `struct pollfd`, `select`'s `fd_set` (1024 bits) and the kernel's
        //    `sigset_t` (8 bytes: every `sigsetsize` M8 takes).
        crate::kassert_eq!(size_of::<general::pollfd>(), 8);
        crate::kassert_eq!(offset_of!(general::pollfd, events), 4);
        crate::kassert_eq!(offset_of!(general::pollfd, revents), 6);
        crate::kassert_eq!(size_of::<general::__kernel_fd_set>(), 128);
        crate::kassert_eq!(size_of::<general::kernel_sigset_t>(), 8);
        crate::kassert_eq!(size_of::<general::kernel_sigaction>(), 32);

        Ok(())
    }
);

crate::ktest!(
    fn m9_abi_constants_match_spec() {
        use core::mem::{offset_of, size_of};

        // 1. Every row of ARCHITECTURE.md section 8's M9 syscall table, by
        //    number. `clock_gettime` (228) is M6's (extended in C7); the other
        //    36 are `M9_SYSCALLS`.
        let m9_rows: &[(u32, &str)] = &[
            (28, "madvise"),
            (40, "sendfile"),
            (41, "socket"),
            (42, "connect"),
            (43, "accept"),
            (44, "sendto"),
            (45, "recvfrom"),
            (46, "sendmsg"),
            (47, "recvmsg"),
            (48, "shutdown"),
            (49, "bind"),
            (50, "listen"),
            (51, "getsockname"),
            (52, "getpeername"),
            (53, "socketpair"),
            (54, "setsockopt"),
            (55, "getsockopt"),
            (118, "getresuid"),
            (120, "getresgid"),
            (213, "epoll_create"),
            (232, "epoll_wait"),
            (233, "epoll_ctl"),
            (281, "epoll_pwait"),
            (283, "timerfd_create"),
            (284, "eventfd"),
            (286, "timerfd_settime"),
            (287, "timerfd_gettime"),
            (288, "accept4"),
            (290, "eventfd2"),
            (291, "epoll_create1"),
            (299, "recvmmsg"),
            (307, "sendmmsg"),
            (326, "copy_file_range"),
            (441, "epoll_pwait2"),
        ];
        crate::kassert_eq!(M9_SYSCALLS.len(), 34);
        crate::kassert_eq!(m9_rows.len(), M9_SYSCALLS.len());
        crate::kassert_eq!(tables_of(228), (true, false, false, false));
        crate::kassert_eq!(table_syscall_name(228), Some("clock_gettime"));
        crate::kassert_eq!(syscall_name(228), Some("clock_gettime"));
        for &(nr, name) in m9_rows {
            crate::kassert_eq!(tables_of(nr), (false, false, false, true));
            crate::kassert_eq!(table_syscall_name(nr), Some(name));
            crate::kassert_eq!(syscall_name(nr), Some(name));
        }
        // No duplicate numbers in `M9_SYSCALLS`.
        for (i, &(nr, _)) in M9_SYSCALLS.iter().enumerate() {
            crate::kassert!(M9_SYSCALLS[i + 1..].iter().all(|&(other, _)| other != nr));
        }
        // Section 8 "Stays `-ENOSYS` in M9": M9's additions and re-checked rows
        // (M8's other `-ENOSYS` decisions are pinned in `m8_abi_constants_match_spec`).
        for &(spec_nr, actual, name) in
            &[(282, general::__NR_signalfd, "signalfd"), (289, general::__NR_signalfd4, "signalfd4")]
        {
            crate::kassert_eq!(actual, spec_nr);
            crate::kassert_eq!(table_syscall_name(spec_nr), None);
            crate::kassert_eq!(syscall_name(spec_nr), Some(name));
        }
        crate::kassert_eq!(general::membarrier_cmd::MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED as u32, 0x10);

        // 2. M9 socket, epoll, eventfd, timerfd, madvise and ioctl constants.
        //    Address families.
        crate::kassert_eq!(net::AF_UNSPEC, 0);
        crate::kassert_eq!(net::AF_UNIX, 1);
        crate::kassert_eq!(net::AF_INET, 2);
        crate::kassert_eq!(net::AF_INET6, 10);
        crate::kassert_eq!(net::AF_NETLINK, 16);
        crate::kassert_eq!(net::AF_PACKET, 17);
        //    Socket types and creation flags (`linux-raw-sys` 0.12.1 lacks
        //    `SOCK_NONBLOCK`/`SOCK_CLOEXEC`, so they stay pinned through
        //    `O_NONBLOCK`/`O_CLOEXEC`, which have the same values on x86-64).
        crate::kassert_eq!(net::SOCK_STREAM, 1);
        crate::kassert_eq!(net::SOCK_DGRAM, 2);
        crate::kassert_eq!(net::SOCK_RAW, 3);
        crate::kassert_eq!(net::SOCK_SEQPACKET, 5);
        crate::kassert_eq!(general::O_NONBLOCK, 0o4000);
        crate::kassert_eq!(general::O_CLOEXEC, 0o2_000_000);
        //    Protocols.
        crate::kassert_eq!(net::IPPROTO_IP as u32, 0);
        crate::kassert_eq!(net::IPPROTO_ICMP as u32, 1);
        crate::kassert_eq!(net::IPPROTO_TCP as u32, 6);
        crate::kassert_eq!(net::IPPROTO_UDP as u32, 17);
        crate::kassert_eq!(net::IPPROTO_IPV6 as u32, 41);
        crate::kassert_eq!(net::IPPROTO_ICMPV6, 58);
        //    `shutdown` modes.
        crate::kassert_eq!(net::SHUT_RD, 0);
        crate::kassert_eq!(net::SHUT_WR, 1);
        crate::kassert_eq!(net::SHUT_RDWR, 2);
        //    `sendmsg`/`recvmsg` flags.
        crate::kassert_eq!(net::MSG_OOB, 0x0001);
        crate::kassert_eq!(net::MSG_PEEK, 0x0002);
        crate::kassert_eq!(net::MSG_DONTROUTE, 0x0004);
        crate::kassert_eq!(net::MSG_CTRUNC, 0x0008);
        crate::kassert_eq!(net::MSG_TRUNC, 0x0020);
        crate::kassert_eq!(net::MSG_DONTWAIT, 0x0040);
        crate::kassert_eq!(net::MSG_EOR, 0x0080);
        crate::kassert_eq!(net::MSG_WAITALL, 0x0100);
        crate::kassert_eq!(net::MSG_ERRQUEUE, 0x2000);
        crate::kassert_eq!(net::MSG_NOSIGNAL, 0x4000);
        crate::kassert_eq!(net::MSG_MORE, 0x8000);
        crate::kassert_eq!(net::MSG_CMSG_CLOEXEC, 0x4000_0000);
        //    Control messages (`SOL_SOCKET`).
        crate::kassert_eq!(net::SCM_RIGHTS, 1);
        crate::kassert_eq!(net::SCM_CREDENTIALS, 2);
        crate::kassert_eq!(lumen_sockabi::SCM_MAX_FD, 253);
        crate::kassert_eq!(general::UIO_MAXIOV, 1024);
        //    Option levels and names (section 8's option table).
        crate::kassert_eq!(net::SOL_IP, 0);
        crate::kassert_eq!(net::SOL_SOCKET, 1);
        crate::kassert_eq!(net::SOL_TCP, 6);
        crate::kassert_eq!(net::SOL_IPV6, 41);
        crate::kassert_eq!(net::SOL_ICMPV6, 58);
        crate::kassert_eq!(net::SO_DEBUG, 1);
        crate::kassert_eq!(net::SO_REUSEADDR, 2);
        crate::kassert_eq!(net::SO_TYPE, 3);
        crate::kassert_eq!(net::SO_ERROR, 4);
        crate::kassert_eq!(net::SO_DONTROUTE, 5);
        crate::kassert_eq!(net::SO_BROADCAST, 6);
        crate::kassert_eq!(net::SO_SNDBUF, 7);
        crate::kassert_eq!(net::SO_RCVBUF, 8);
        crate::kassert_eq!(net::SO_KEEPALIVE, 9);
        crate::kassert_eq!(net::SO_OOBINLINE, 10);
        crate::kassert_eq!(net::SO_LINGER, 13);
        crate::kassert_eq!(net::SO_REUSEPORT, 15);
        crate::kassert_eq!(net::SO_PASSCRED, 16);
        crate::kassert_eq!(net::SO_PEERCRED, 17);
        crate::kassert_eq!(net::SO_RCVLOWAT, 18);
        crate::kassert_eq!(net::SO_SNDLOWAT, 19);
        crate::kassert_eq!(net::SO_RCVTIMEO_OLD, 20);
        crate::kassert_eq!(net::SO_SNDTIMEO_OLD, 21);
        crate::kassert_eq!(net::SO_ACCEPTCONN, 30);
        crate::kassert_eq!(net::SO_SNDBUFFORCE, 32);
        crate::kassert_eq!(net::SO_RCVBUFFORCE, 33);
        crate::kassert_eq!(net::SO_PROTOCOL, 38);
        crate::kassert_eq!(net::SO_DOMAIN, 39);
        crate::kassert_eq!(net::SO_RCVTIMEO_NEW, 66);
        crate::kassert_eq!(net::SO_SNDTIMEO_NEW, 67);
        crate::kassert_eq!(net::TCP_NODELAY, 1);
        crate::kassert_eq!(net::TCP_MAXSEG, 2);
        crate::kassert_eq!(net::TCP_CORK, 3);
        crate::kassert_eq!(net::TCP_KEEPIDLE, 4);
        crate::kassert_eq!(net::TCP_KEEPINTVL, 5);
        crate::kassert_eq!(net::TCP_KEEPCNT, 6);
        crate::kassert_eq!(net::TCP_QUICKACK, 12);
        crate::kassert_eq!(net::TCP_USER_TIMEOUT, 18);
        crate::kassert_eq!(net::IP_TOS, 1);
        crate::kassert_eq!(net::IP_TTL, 2);
        crate::kassert_eq!(net::IP_RECVERR, 11);
        crate::kassert_eq!(net::IPV6_CHECKSUM, 7);
        crate::kassert_eq!(net::IPV6_UNICAST_HOPS, 16);
        crate::kassert_eq!(net::IPV6_RECVERR, 25);
        crate::kassert_eq!(net::IPV6_V6ONLY, 26);
        crate::kassert_eq!(net::IPV6_RECVHOPLIMIT, 51);
        crate::kassert_eq!(net::IPV6_HOPLIMIT, 52);
        //    `epoll` ops, flags and event bits.
        crate::kassert_eq!(general::EPOLL_CLOEXEC, 0o2_000_000);
        crate::kassert_eq!(general::EPOLL_CTL_ADD, 1);
        crate::kassert_eq!(general::EPOLL_CTL_DEL, 2);
        crate::kassert_eq!(general::EPOLL_CTL_MOD, 3);
        crate::kassert_eq!(general::EPOLLIN, 0x0001);
        crate::kassert_eq!(general::EPOLLPRI, 0x0002);
        crate::kassert_eq!(general::EPOLLOUT, 0x0004);
        crate::kassert_eq!(general::EPOLLERR, 0x0008);
        crate::kassert_eq!(general::EPOLLHUP, 0x0010);
        crate::kassert_eq!(general::EPOLLRDNORM, 0x0040);
        crate::kassert_eq!(general::EPOLLWRNORM, 0x0100);
        crate::kassert_eq!(general::EPOLLRDHUP, 0x2000);
        crate::kassert_eq!(general::EPOLLEXCLUSIVE, 1 << 28);
        crate::kassert_eq!(general::EPOLLWAKEUP, 1 << 29);
        crate::kassert_eq!(general::EPOLLONESHOT, 1 << 30);
        crate::kassert_eq!(general::EPOLLET, 1 << 31);
        //    `eventfd`, `timerfd`, `madvise`, `ioctl` and CPU-time clocks.
        crate::kassert_eq!(general::EFD_SEMAPHORE, 1);
        crate::kassert_eq!(general::EFD_NONBLOCK, 0o4000);
        crate::kassert_eq!(general::EFD_CLOEXEC, 0o2_000_000);
        crate::kassert_eq!(general::TFD_NONBLOCK, 0o4000);
        crate::kassert_eq!(general::TFD_CLOEXEC, 0o2_000_000);
        crate::kassert_eq!(general::TFD_TIMER_ABSTIME, 1);
        crate::kassert_eq!(general::TFD_TIMER_CANCEL_ON_SET, 2);
        crate::kassert_eq!(general::MADV_FREE, 8);
        crate::kassert_eq!(ioctl::FIONREAD, 0x541b);
        crate::kassert_eq!(ioctl::FIONBIO, 0x5421);
        crate::kassert_eq!(ioctl::FIOCLEX, 0x5451);
        crate::kassert_eq!(general::CLOCK_PROCESS_CPUTIME_ID, 2);
        crate::kassert_eq!(general::CLOCK_THREAD_CPUTIME_ID, 3);
        //    Linux capability ABI versions and upper cap bound (`capget`/`capset`, #537).
        crate::kassert_eq!(general::_LINUX_CAPABILITY_VERSION_1, 0x1998_0330);
        crate::kassert_eq!(general::_LINUX_CAPABILITY_VERSION_2, 0x2007_1026);
        crate::kassert_eq!(general::_LINUX_CAPABILITY_VERSION_3, 0x2008_0522);
        crate::kassert_eq!(general::_LINUX_CAPABILITY_U32S_1, 1);
        crate::kassert_eq!(general::_LINUX_CAPABILITY_U32S_2, 2);
        crate::kassert_eq!(general::_LINUX_CAPABILITY_U32S_3, 2);
        crate::kassert_eq!(general::CAP_LAST_CAP, 40);

        // 3. The errnos the M9 table returns.
        let errnos: &[(u32, u32)] = &[
            (errno::EPERM, 1),
            (errno::ENOENT, 2),
            (errno::ESRCH, 3),
            (errno::EINTR, 4),
            (errno::ENXIO, 6),
            (errno::EBADF, 9),
            (errno::EAGAIN, 11),
            (errno::ENOMEM, 12),
            (errno::EFAULT, 14),
            (errno::EEXIST, 17),
            (errno::EXDEV, 18),
            (errno::EISDIR, 21),
            (errno::EINVAL, 22),
            (errno::EMFILE, 24),
            (errno::ENOTTY, 25),
            (errno::ESPIPE, 29),
            (errno::EPIPE, 32),
            (errno::EDOM, 33),
            (errno::ENOSYS, 38),
            (errno::ELOOP, 40),
            (errno::ENOTSOCK, 88),
            (errno::EDESTADDRREQ, 89),
            (errno::EMSGSIZE, 90),
            (errno::EPROTOTYPE, 91),
            (errno::ENOPROTOOPT, 92),
            (errno::EPROTONOSUPPORT, 93),
            (errno::ESOCKTNOSUPPORT, 94),
            (errno::EOPNOTSUPP, 95),
            (errno::EAFNOSUPPORT, 97),
            (errno::EADDRINUSE, 98),
            (errno::EADDRNOTAVAIL, 99),
            (errno::ENETUNREACH, 101),
            (errno::ECONNABORTED, 103),
            (errno::ECONNRESET, 104),
            (errno::ENOBUFS, 105),
            (errno::EISCONN, 106),
            (errno::ENOTCONN, 107),
            (errno::ETOOMANYREFS, 109),
            (errno::ETIMEDOUT, 110),
            (errno::ECONNREFUSED, 111),
            (errno::EALREADY, 114),
            (errno::EINPROGRESS, 115),
        ];
        for &(actual, spec) in errnos {
            crate::kassert_eq!(actual, spec);
        }

        // 4. The user-visible M9 structs' Linux x86-64 sizes and key offsets:
        //    sizes are pinned against `linux-raw-sys` and `lumen-sockabi`
        //    (except `itimerspec`, which `lumen-sockabi` does not define);
        //    field offsets are checked against `linux-raw-sys` only.
        crate::kassert_eq!(size_of::<net::sockaddr_in>(), 16);
        crate::kassert_eq!(lumen_sockabi::SOCKADDR_IN_LEN, 16);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, sin_family), 0);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, sin_port), 2);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, sin_addr), 4);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, __pad), 8);

        crate::kassert_eq!(size_of::<net::sockaddr_in6>(), 28);
        crate::kassert_eq!(lumen_sockabi::SOCKADDR_IN6_LEN, 28);
        crate::kassert_eq!(offset_of!(net::sockaddr_in6, sin6_family), 0);
        crate::kassert_eq!(offset_of!(net::sockaddr_in6, sin6_port), 2);
        crate::kassert_eq!(offset_of!(net::sockaddr_in6, sin6_flowinfo), 4);
        crate::kassert_eq!(offset_of!(net::sockaddr_in6, sin6_addr), 8);
        crate::kassert_eq!(offset_of!(net::sockaddr_in6, sin6_scope_id), 24);

        crate::kassert_eq!(size_of::<net::sockaddr_un>(), 110);
        crate::kassert_eq!(lumen_sockabi::SOCKADDR_UN_LEN, 110);
        crate::kassert_eq!(offset_of!(net::sockaddr_un, sun_family), 0);
        crate::kassert_eq!(offset_of!(net::sockaddr_un, sun_path), 2);

        crate::kassert_eq!(size_of::<net::__kernel_sockaddr_storage>(), 128);
        crate::kassert_eq!(lumen_sockabi::SOCKADDR_STORAGE_LEN, 128);

        crate::kassert_eq!(size_of::<net::msghdr>(), 56);
        crate::kassert_eq!(lumen_sockabi::MSGHDR_LEN, 56);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_name), 0);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_namelen), 8);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_iov), 16);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_iovlen), 24);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_control), 32);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_controllen), 40);
        crate::kassert_eq!(offset_of!(net::msghdr, msg_flags), 48);

        crate::kassert_eq!(size_of::<net::mmsghdr>(), 64);
        crate::kassert_eq!(offset_of!(net::mmsghdr, msg_hdr), 0);
        crate::kassert_eq!(offset_of!(net::mmsghdr, msg_len), 56);

        crate::kassert_eq!(size_of::<net::cmsghdr>(), 16);
        crate::kassert_eq!(lumen_sockabi::CMSG_HDRLEN, 16);
        crate::kassert_eq!(offset_of!(net::cmsghdr, cmsg_len), 0);
        crate::kassert_eq!(offset_of!(net::cmsghdr, cmsg_level), 8);
        crate::kassert_eq!(offset_of!(net::cmsghdr, cmsg_type), 12);

        crate::kassert_eq!(size_of::<net::ucred>(), 12);
        crate::kassert_eq!(lumen_sockabi::UCRED_LEN, 12);
        crate::kassert_eq!(offset_of!(net::ucred, pid), 0);
        crate::kassert_eq!(offset_of!(net::ucred, uid), 4);
        crate::kassert_eq!(offset_of!(net::ucred, gid), 8);

        crate::kassert_eq!(size_of::<net::linger>(), 8);
        crate::kassert_eq!(lumen_sockabi::LINGER_LEN, 8);
        crate::kassert_eq!(offset_of!(net::linger, l_onoff), 0);
        crate::kassert_eq!(offset_of!(net::linger, l_linger), 4);

        crate::kassert_eq!(size_of::<general::timeval>(), 16);
        crate::kassert_eq!(size_of::<general::__kernel_old_timeval>(), 16);
        crate::kassert_eq!(lumen_sockabi::TIMEVAL_LEN, 16);
        crate::kassert_eq!(offset_of!(general::timeval, tv_sec), 0);
        crate::kassert_eq!(offset_of!(general::timeval, tv_usec), 8);

        // x86-64 `epoll_event` is packed: 12 bytes, `u32` events at 0, `u64` data at 4.
        crate::kassert_eq!(size_of::<general::epoll_event>(), 12);
        crate::kassert_eq!(lumen_sockabi::EPOLL_EVENT_LEN, 12);
        crate::kassert_eq!(offset_of!(general::epoll_event, events), 0);
        crate::kassert_eq!(offset_of!(general::epoll_event, data), 4);

        crate::kassert_eq!(size_of::<general::__kernel_itimerspec>(), 32);
        crate::kassert_eq!(offset_of!(general::__kernel_itimerspec, it_interval), 0);
        crate::kassert_eq!(offset_of!(general::__kernel_itimerspec, it_value), 16);

        crate::kassert_eq!(size_of::<general::__user_cap_header_struct>(), 8);
        crate::kassert_eq!(offset_of!(general::__user_cap_header_struct, version), 0);
        crate::kassert_eq!(offset_of!(general::__user_cap_header_struct, pid), 4);
        crate::kassert_eq!(size_of::<general::__user_cap_data_struct>(), 12);
        crate::kassert_eq!(offset_of!(general::__user_cap_data_struct, effective), 0);
        crate::kassert_eq!(offset_of!(general::__user_cap_data_struct, permitted), 4);
        crate::kassert_eq!(offset_of!(general::__user_cap_data_struct, inheritable), 8);

        Ok(())
    }
);

crate::ktest!(
    fn netdev_ioctl_abi_constants_match_spec() {
        use core::mem::{offset_of, size_of};

        // Socket / netdevice ioctl request codes (Linux x86-64 UAPI).
        crate::kassert_eq!(ioctl::TIOCOUTQ, 0x5411);
        crate::kassert_eq!(ioctl::SIOCGIFNAME, 0x8910);
        crate::kassert_eq!(ioctl::SIOCGIFCONF, 0x8912);
        crate::kassert_eq!(ioctl::SIOCGIFFLAGS, 0x8913);
        crate::kassert_eq!(ioctl::SIOCGIFADDR, 0x8915);
        crate::kassert_eq!(ioctl::SIOCGIFNETMASK, 0x891b);
        crate::kassert_eq!(ioctl::SIOCGIFMTU, 0x8921);
        crate::kassert_eq!(ioctl::SIOCGIFHWADDR, 0x8927);
        crate::kassert_eq!(ioctl::SIOCGIFINDEX, 0x8933);
        crate::kassert_eq!(errno::ENODEV, 19);

        // Netdevice flags (`linux/if.h`).
        crate::kassert_eq!(net::net_device_flags::IFF_UP as i16, 0x0001);
        crate::kassert_eq!(net::net_device_flags::IFF_BROADCAST as i16, 0x0002);
        crate::kassert_eq!(net::net_device_flags::IFF_LOOPBACK as i16, 0x0008);
        crate::kassert_eq!(net::net_device_flags::IFF_RUNNING as i16, 0x0040);
        crate::kassert_eq!(net::net_device_flags::IFF_MULTICAST as i16, 0x1000);

        // `struct ifreq`, `struct ifconf`, and embedded `struct sockaddr_in` layouts.
        // Note: `linux-raw-sys` 0.12.1 substitutes 128-byte `__kernel_sockaddr_storage`
        // for 16-byte UAPI `struct sockaddr`, inflating `net::ifreq` to 144 bytes;
        // real Linux x86-64 `struct ifreq` is `IFNAMSIZ (16) + sizeof(struct ifmap) (24) = 40`.
        crate::kassert_eq!(net::IFNAMSIZ as usize, ifreq::IFNAMSIZ);
        crate::kassert_eq!(size_of::<net::ifmap>(), 24);
        crate::kassert_eq!(size_of::<net::if_settings>(), 16);
        crate::kassert_eq!(ifreq::IFNAMSIZ + size_of::<net::ifmap>(), ifreq::IFREQ_LEN);
        crate::kassert_eq!(offset_of!(net::ifreq, ifr_ifrn), ifreq::IFREQ_NAME_OFFSET);
        crate::kassert_eq!(offset_of!(net::ifreq, ifr_ifru), ifreq::IFREQ_DATA_OFFSET);
        crate::kassert_eq!(size_of::<net::ifconf>(), ifreq::IFCONF_LEN);
        crate::kassert_eq!(offset_of!(net::ifconf, ifc_len), ifreq::IFCONF_LEN_OFFSET);
        crate::kassert_eq!(offset_of!(net::ifconf, ifc_ifcu), ifreq::IFCONF_BUF_OFFSET);
        crate::kassert_eq!(size_of::<net::sockaddr_in>(), ifreq::SOCKADDR_LEN);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, sin_family), ifreq::SOCKADDR_FAMILY_OFFSET);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, sin_port), ifreq::SOCKADDR_DATA_OFFSET);
        crate::kassert_eq!(offset_of!(net::sockaddr_in, sin_addr), ifreq::SOCKADDR_IN_ADDR_OFFSET);

        Ok(())
    }
);

/// Where the spinning test binary ([`spin_elf`]) polls: it spins until the
/// word here is non-zero.
#[cfg(feature = "ktest")]
const SPIN_FLAG: u64 = 0x40_2000;

/// A static binary that spins until the word at [`SPIN_FLAG`] is non-zero,
/// then calls `exit_group(0)`.
#[cfg(feature = "ktest")]
fn spin_elf() -> Vec<u8> {
    use lumen_elf::loader::{ET_EXEC, PF_R, PF_W, PF_X, PT_LOAD};
    let mut code = vec![0xf3, 0x90, 0x48, 0xb8]; // loop: pause; mov rax, SPIN_FLAG
    code.extend_from_slice(&SPIN_FLAG.to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8b, 0x00, 0x48, 0x85, 0xc0, 0x74, 0xec]); // mov rax, [rax]; test; jz loop
    code.extend_from_slice(&[0xb8, 0xe7, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05, 0x0f, 0x0b]); // exit_group(0); ud2
    crate::user::build_elf_with_phdrs(
        ET_EXEC,
        0x40_1000,
        &[
            (PT_LOAD, PF_R | PF_X, 0x1000, 0x40_1000, code.len() as u64, code.len() as u64),
            (PT_LOAD, PF_R | PF_W, 0x2000, SPIN_FLAG, 0, 0x1000),
        ],
        0x2000,
        &[(0x1000, &code)],
    )
}

/// What `run_exec` gave back.
#[cfg(feature = "ktest")]
type Ran = Result<(UserExit, i64), RunError>;

/// What [`run_spinning`] saw while the binary spun, and how it ended.
#[cfg(feature = "ktest")]
struct Spun {
    pid: u32,
    /// The process's recorded path (`/proc/<pid>/exe`).
    exe_path: Option<Arc<[u8]>>,
    /// Its thread's row in `threads`' table (thread, id, ...).
    row: Option<Vec<lumen_shell::pipe::Value>>,
    /// Whether the flag was set, letting it exit.
    released: bool,
    ran: Option<Ran>,
}

/// Run `exec` (a [`spin_elf`]) through `run_exec` with `module_name`, on a
/// thread of its own, and while it spins read its process and its thread's
/// `threads` row; then let it exit (whatever was seen, so the threads
/// always end) and join it.
#[cfg(feature = "ktest")]
fn run_spinning(
    make_exec: impl FnOnce() -> Result<Exec, exec::ExecError> + Send + 'static,
    module_name: &'static str,
    argv0: &'static str,
    on_opened: impl FnOnce(),
) -> Result<Spun, &'static str> {
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::linux::process::{active, active_pids, process_exe_path, process_thread_id};
    use crate::sync::SpinLock;
    use crate::user::copy_to_user;

    let slot: Arc<SpinLock<Option<Ran>>> = Arc::new(SpinLock::new(None));
    let opened = Arc::new(AtomicBool::new(false));
    let open_ok = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let out = slot.clone();
    let opened_bg = opened.clone();
    let open_ok_bg = open_ok.clone();
    let ready_bg = ready.clone();
    // Build and drop `Exec` on the runner thread so its thread-affine
    // `GateGuard` (`!Send`) never crosses threads (#658).
    let runner = crate::sched::spawn("exe-route", move || {
        let Ok(exec) = make_exec() else {
            opened_bg.store(true, Ordering::Release);
            return;
        };
        open_ok_bg.store(true, Ordering::Release);
        opened_bg.store(true, Ordering::Release);
        while !ready_bg.load(Ordering::Acquire) {
            crate::sched::yield_now();
        }
        let ran = run_exec(&exec, module_name, &[argv0.as_bytes()], argv0.as_bytes(), ConsoleIo::Capture);
        *out.lock() = Some(ran);
    })
    .map_err(|_| "spawn")?;

    let open_deadline = crate::time::now_ns() + 5_000_000_000;
    while !opened.load(Ordering::Acquire) && crate::time::now_ns() < open_deadline {
        crate::sched::yield_now();
    }
    on_opened();
    ready.store(true, Ordering::Release);
    if !open_ok.load(Ordering::Acquire) {
        runner.join();
        return Err("Exec setup failed");
    }

    let deadline = crate::time::now_ns() + 5_000_000_000;
    let mut seen = None;
    while seen.is_none() && crate::time::now_ns() < deadline {
        seen =
            active_pids().first().map(|&pid| (pid, process_exe_path(pid), active(pid).and_then(|p| p.address_space())));
        if seen.is_none() {
            crate::sched::yield_now();
        }
    }
    let row = seen.as_ref().and_then(|&(pid, _, _)| process_thread_id(pid)).and_then(|ktid| {
        let id = crate::shell::sysinfo::int(ktid);
        crate::shell::sysinfo::thread_table().rows().iter().find(|r| r.get(1) == Some(&id)).cloned()
    });
    // From inside its space, holding a process user of it meanwhile (the
    // process, on this CPU, may exit as soon as the flag is set; see
    // `with_process_user`); a space already retired (the process gone)
    // isn't entered.
    let released = seen.as_ref().and_then(|(_, _, space)| space.as_ref()).is_some_and(|space| {
        crate::linux::process::with_process_user(space, || copy_to_user(SPIN_FLAG, &1u64.to_le_bytes()).is_ok())
            == Some(true)
    });
    runner.join();
    let ran = slot.lock().take();
    let (pid, exe_path, _) = seen.ok_or("the process never registered")?;
    Ok(Spun { pid, exe_path, row, released, ran })
}

crate::ktest!(
    fn linux_path_route_records_exe_path() {
        // `linux /path`'s route (`Exec::from_path`, `run_exec`,
        // `run_elf_process`, `spawn_ring3_on`, `register_current`): while the
        // program runs, its process carries the path, read from the kernel
        // side, and its thread, as `threads` lists it, is named after the
        // path's last component (cut to 15 bytes: #276), not `run_exec`'s
        // boot-module name; then it exits 0.
        use crate::linux::process::process_exe_path;
        use crate::shell::sysinfo::text;
        use crate::{kassert, kassert_eq};

        // 16 bytes: the thread's name keeps 15, as Linux's comm.
        const NAME: &str = "lumen-ktest-spin";
        const PATH: &str = "/tmp/lumen-ktest-spin";
        const ALIAS: &str = "/tmp/lumen-ktest-link";
        let elf = spin_elf();
        let fixture = exec::ExecFixture::new(PATH, &elf)?;
        let alias = exec::ExecFixture::symlink(ALIAS, NAME.as_bytes())?;

        let spun = run_spinning(
            || Exec::from_path(ALIAS),
            "exe-route",
            ALIAS,
            move || {
                drop(alias);
                drop(fixture);
            },
        )?;
        kassert!(spun.released);
        kassert_eq!(spun.exe_path.as_deref(), Some(PATH.as_bytes()));
        let row = spun.row.ok_or("the process's thread isn't in `threads`")?;
        kassert_eq!(row.first(), Some(&text("lumen-ktest-lin")));
        kassert!(matches!(spun.ran, Some(Ok((UserExit::Exited(0), _)))));
        kassert_eq!(process_exe_path(spun.pid), None);
        Ok(())
    }
);

crate::ktest!(
    fn a_boot_module_runs_under_its_module_name() {
        // `linux <module>`'s route (`Exec::from_image`, no path): its
        // thread, as `threads` lists it, is named `run_exec`'s module name
        // (#276), and no path is recorded; then it exits 0.
        use crate::shell::sysinfo::text;
        use crate::{kassert, kassert_eq};

        let spun = run_spinning(|| Exec::from_image(Cow::Owned(spin_elf())), "ktest-module", "ktest-module", || {})?;
        kassert!(spun.released);
        kassert_eq!(spun.exe_path, None);
        let row = spun.row.ok_or("the process's thread isn't in `threads`")?;
        kassert_eq!(row.first(), Some(&text("ktest-module")));
        kassert!(matches!(spun.ran, Some(Ok((UserExit::Exited(0), _)))));
        Ok(())
    }
);
