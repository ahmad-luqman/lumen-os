//! `/proc`'s node kinds, inode numbers and numeric names: the pure parts of
//! the kernel's procfs (`kernel/src/vfs/procfs.rs`).
//!
//! The fixed `/proc` nodes have inode numbers 1..=18, and the shared initial
//! network namespace target (`ProcKind::NetNs(0)`, on [`DevId::NSFS`]) has
//! [`INO_INIT_NET_NS`] (`0xf000_0000`, Linux's `PROC_DYNAMIC_FIRST`). A
//! per-process node's number is `pid_ino`: bit 48 marks it (`DETACHED_INO_BIT`
//! is far above), bits 16..48 hold the pid and bits 0..16 the tag
//! (`TAG_PID_DIR` and the others, or `TAG_PID_FD_BASE` plus the fd). So every
//! pid is distinct, and an fd keeps its tag below 2^16 because a [`ProcFd`] is
//! in `0..MAX_FDS` and `MAX_FDS <= 0x10000 - TAG_PID_FD_BASE`, which a
//! compile-time assertion keeps. Only [`ProcKind::ino`] hands the numbers out.
//!
//! [`DevId::NSFS`]: crate::DevId::NSFS

use crate::MAX_FDS;
use crate::types::{InodeType, WritePolicy, WriteShape};
use crate::{DETACHED_INO_BIT, VfsError};

/// `/proc` itself.
const INO_ROOT: u64 = 1;
/// `/proc/cpuinfo`.
const INO_CPUINFO: u64 = 2;
/// `/proc/meminfo`.
const INO_MEMINFO: u64 = 3;
/// `/proc/mounts`.
const INO_MOUNTS: u64 = 4;
/// `/proc/version`.
const INO_VERSION: u64 = 5;
/// `/proc/self`.
const INO_SELF: u64 = 6;
const INO_SYS: u64 = 7;
const INO_SYS_NET: u64 = 8;
const INO_SYS_IPV4: u64 = 9;
const INO_LOCAL_PORT_RANGE: u64 = 10;
const INO_SYS_FS: u64 = 11;
const INO_SYS_INOTIFY: u64 = 12;
const INO_INOTIFY_MAX_USER_INSTANCES: u64 = 13;
const INO_INOTIFY_MAX_QUEUED_EVENTS: u64 = 14;
const INO_INOTIFY_MAX_USER_WATCHES: u64 = 15;
/// `/proc/filesystems`.
const INO_FILESYSTEMS: u64 = 16;
const INO_LUMEN: u64 = 17;
const INO_PASSTHROUGH: u64 = 18;
const INO_LUMEN_NET: u64 = 19;
/// Initial network namespace inode number (`net:[4026531840]`, Linux v6.12's
/// `PROC_DYNAMIC_FIRST`, `init_net`'s usual `ns.inum`).
/// Only the boot network namespace uses this identity; mount and user boot
/// namespaces use the next two numbers. Lumen never reuses private IDs; their
/// 32-bit width matches Linux v6.12 `fs/nsfs.c`'s `%u` namespace names.
pub const INO_INIT_NET_NS: u64 = 0xf000_0000;
pub const INO_INIT_MNT_NS: u64 = INO_INIT_NET_NS + 1;
pub const INO_INIT_USER_NS: u64 = INO_INIT_NET_NS + 2;
static NEXT_NS_INO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(INO_INIT_USER_NS as u32 + 1);

/// Allocate a unique nsfs inode for mount, network or user namespaces.
/// Exhaustion is permanent: no namespace type may wrap or reuse an inode.
pub fn allocate_ns_ino() -> Result<u64, VfsError> {
    allocate_ns_ino_from(&NEXT_NS_INO).map(u64::from)
}
fn allocate_ns_ino_from(next: &core::sync::atomic::AtomicU32) -> Result<u32, VfsError> {
    use core::sync::atomic::Ordering;
    next.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1)).map_err(|_| VfsError::NoSpc)
}

/// Canonical `readlink` and `/proc/<pid>/fd/<n>` name for `ProcKind::NetNs(0)`.
pub const INIT_NET_NS_NAME: &[u8] = b"net:[4026531840]";

/// Static contents of `/proc/filesystems` in Linux's `<prefix>\t<name>\n`
/// layout: block-backed `ext4` (empty prefix) followed by the `nodev`
/// filesystems Lumen mounts (`tmpfs`, `procfs`, `devpts`, `devfs`), matching
/// their `FileSystem::name()` strings.
pub const FILESYSTEMS_TEXT: &str = "\text4\nnodev\ttmpfs\nnodev\tprocfs\nnodev\tdevpts\nnodev\tdevfs\n";

/// Number of Linux `RLIMIT_*` resource slots (`RLIM_NLIMITS`).
pub const RLIM_NLIMITS: usize = 16;

/// Linux v6.12 `fs/proc/base.c::lnames` in `RLIMIT_*` order (`0..RLIM_NLIMITS`).
const LIMIT_NAMES: [(&str, Option<&str>); RLIM_NLIMITS] = [
    ("Max cpu time", Some("seconds")),
    ("Max file size", Some("bytes")),
    ("Max data size", Some("bytes")),
    ("Max stack size", Some("bytes")),
    ("Max core file size", Some("bytes")),
    ("Max resident set", Some("bytes")),
    ("Max processes", Some("processes")),
    ("Max open files", Some("files")),
    ("Max locked memory", Some("bytes")),
    ("Max address space", Some("bytes")),
    ("Max file locks", Some("locks")),
    ("Max pending signals", Some("signals")),
    ("Max msgqueue size", Some("bytes")),
    ("Max nice priority", None),
    ("Max realtime priority", None),
    ("Max realtime timeout", Some("us")),
];

/// Formats one rlimit bound (`u64::MAX` as `"unlimited"`), respecting width
/// and alignment from the surrounding format string.
struct LimitVal(u64);

impl core::fmt::Display for LimitVal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 == u64::MAX { f.pad("unlimited") } else { self.0.fmt(f) }
    }
}

/// Formats an optional `/proc/<pid>/limits` unit column (`{:<10}` or empty).
struct UnitCol(Option<&'static str>);

impl core::fmt::Display for UnitCol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(unit) => write!(f, "{unit:<10}"),
            None => Ok(()),
        }
    }
}

/// Format `/proc/<pid>/limits` in Linux v6.12 `proc_pid_limits` layout.
///
/// `limits` holds `(soft, hard)` in `RLIMIT_*` order (`u64::MAX` prints as
/// `unlimited`). Rows without a unit end right after the hard limit's
/// trailing space with `\n`.
pub fn write_pid_limits(out: &mut impl core::fmt::Write, limits: &[(u64, u64); RLIM_NLIMITS]) -> core::fmt::Result {
    out.write_str("Limit                     Soft Limit           Hard Limit           Units     \n")?;
    for (&(name, unit), &(soft, hard)) in LIMIT_NAMES.iter().zip(limits.iter()) {
        writeln!(out, "{name:<25} {:<20} {:<20} {}", LimitVal(soft), LimitVal(hard), UnitCol(unit))?;
    }
    Ok(())
}

/// `/proc/<pid>`'s tag.
const TAG_PID_DIR: u64 = 0;
/// `/proc/<pid>/exe`'s tag.
const TAG_PID_EXE: u64 = 1;
/// `/proc/<pid>/maps`'s tag.
const TAG_PID_MAPS: u64 = 2;
/// `/proc/<pid>/fd`'s tag.
const TAG_PID_FD_DIR: u64 = 3;
/// `/proc/<pid>/mounts`'s tag.
const TAG_PID_MOUNTS: u64 = 4;
/// `/proc/<pid>/uid_map`'s tag.
const TAG_PID_UID_MAP: u64 = 5;
/// `/proc/<pid>/gid_map`'s tag.
const TAG_PID_GID_MAP: u64 = 6;
/// `/proc/<pid>/ns`'s tag.
const TAG_PID_NS_DIR: u64 = 7;
/// `/proc/<pid>/ns/net`'s tag.
const TAG_PID_NS_NET: u64 = 8;
/// `/proc/<pid>/statm`'s tag.
const TAG_PID_STATM: u64 = 9;
const TAG_PID_STATUS: u64 = 10;
/// `/proc/<pid>/comm`'s tag.
const TAG_PID_COMM: u64 = 11;
/// `/proc/<pid>/limits`'s tag.
const TAG_PID_LIMITS: u64 = 12;
/// `/proc/<pid>/fd/<fd>`'s tag is this plus the fd.
const TAG_PID_FD_BASE: u64 = 0x1000;

/// The inode number of `pid`'s node with tag `tag` (see the module docs).
/// `tag` is below 2^16: a `TAG_PID_*`, or `TAG_PID_FD_BASE` plus a [`ProcFd`].
const fn pid_ino(pid: u32, tag: u64) -> u64 {
    (1u64 << 48) | ((pid as u64) << 16) | tag
}

const _: () = {
    // An fd's tag stays below 2^16, and apart from the other tags.
    assert!(MAX_FDS as u64 <= 0x1_0000 - TAG_PID_FD_BASE);
    assert!(TAG_PID_STATM < TAG_PID_STATUS);
    assert!(TAG_PID_STATUS < TAG_PID_COMM);
    assert!(TAG_PID_COMM < TAG_PID_LIMITS);
    assert!(TAG_PID_LIMITS < TAG_PID_FD_BASE);
    // The fixed nodes are below every per-process one, and the largest
    // per-process one is below `DETACHED_INO_BIT`.
    assert!(INO_INOTIFY_MAX_USER_WATCHES < INO_FILESYSTEMS);
    assert!(
        INO_FILESYSTEMS < INO_LUMEN
            && INO_LUMEN < INO_PASSTHROUGH
            && INO_PASSTHROUGH < INO_LUMEN_NET
            && INO_LUMEN_NET < INO_INIT_NET_NS
    );
    assert!(INO_INIT_NET_NS < pid_ino(0, 0));
    assert!(pid_ino(u32::MAX, 0xffff) < DETACHED_INO_BIT);
};

/// A pid or fd name under `/proc`: ASCII digits only, without a sign or a
/// leading zero (but `0` itself), that fit a `u32`. So each number has one
/// name.
pub fn parse_canonical_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if s.len() > 1 && s[0] == b'0' {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

/// An fd `/proc/<pid>/fd` can show: one in `0..MAX_FDS`, the range a
/// process's fd table keeps. Made only by [`ProcFd::try_from`] (an fd) and
/// [`ProcFd::parse`] (an fd's name).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcFd(u16);

/// An fd outside `0..MAX_FDS`, refused by [`ProcFd::try_from`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdOutOfRange(pub i32);

// Every fd in `0..MAX_FDS` fits the `u16`.
const _: () = assert!(MAX_FDS <= u16::MAX as usize + 1);

impl ProcFd {
    /// The fd.
    pub const fn get(self) -> i32 {
        self.0 as i32
    }

    /// The fd `name` names under `/proc/<pid>/fd`: a canonical number
    /// ([`parse_canonical_u32`]) in `0..MAX_FDS`.
    pub fn parse(name: &[u8]) -> Option<Self> {
        let fd = parse_canonical_u32(name)?;
        if (fd as usize) < MAX_FDS { Some(Self(fd as u16)) } else { None }
    }
}

impl TryFrom<i32> for ProcFd {
    type Error = FdOutOfRange;

    fn try_from(fd: i32) -> Result<Self, FdOutOfRange> {
        match u16::try_from(fd) {
            Ok(v) if (v as usize) < MAX_FDS => Ok(Self(v)),
            _ => Err(FdOutOfRange(fd)),
        }
    }
}

/// Which `/proc/sys/fs/inotify/*` tunable a [`ProcKind::InotifyLimit`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum InotifyLimit {
    /// `/proc/sys/fs/inotify/max_user_instances`.
    MaxUserInstances,
    /// `/proc/sys/fs/inotify/max_queued_events`.
    MaxQueuedEvents,
    /// `/proc/sys/fs/inotify/max_user_watches`.
    MaxUserWatches,
}

/// What a procfs node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProcKind {
    /// `/proc`.
    Root,
    /// `/proc/sys`.
    Sys,
    /// `/proc/sys/net`.
    SysNet,
    /// `/proc/sys/net/ipv4`.
    SysIpv4,
    /// `/proc/sys/net/ipv4/ip_local_port_range`.
    LocalPortRange,
    /// `/proc/sys/fs`.
    SysFs,
    /// `/proc/sys/fs/inotify`.
    SysInotify,
    /// `/proc/sys/fs/inotify/*`.
    InotifyLimit(InotifyLimit),
    /// `/proc/cpuinfo`.
    Cpuinfo,
    /// `/proc/meminfo`.
    Meminfo,
    /// `/proc/mounts`.
    Mounts,
    /// `/proc/filesystems`.
    Filesystems,
    Lumen,
    Passthrough,
    LumenNet,
    /// `/proc/version`.
    Version,
    /// `/proc/self`, a symlink to the caller's `<pid>`.
    SelfLink,
    /// Shared target of `/proc/<pid>/ns/net`, one immutable identity per namespace.
    NetNs(u64),
    /// Shared initial mount namespace identity.
    InitMntNs,
    MntNs(u64),
    /// User namespace setgroups policy.
    PidSetgroups(u32),
    UserNs(u64),
    PidNsUser(u32),
    PidNsMnt(u32),
    /// `/proc/<pid>`.
    PidDir(u32),
    /// `/proc/<pid>/exe`.
    PidExe(u32),
    PidCwd(u32),
    PidRoot(u32),
    /// `/proc/<pid>/maps`.
    PidMaps(u32),
    /// `/proc/<pid>/status`.
    PidStatus(u32),
    /// `/proc/<pid>/comm`.
    PidComm(u32),
    /// `/proc/<pid>/limits`.
    PidLimits(u32),
    /// `/proc/<pid>/fd`.
    PidFdDir(u32),
    /// `/proc/<pid>/mounts`.
    PidMounts(u32),
    PidMountinfo(u32),
    /// `/proc/<pid>/uid_map`.
    PidUidMap(u32),
    /// `/proc/<pid>/gid_map`.
    PidGidMap(u32),
    /// `/proc/<pid>/ns`.
    PidNsDir(u32),
    /// `/proc/<pid>/ns/net` (magic symlink to [`Self::NetNs`]).
    PidNsNet(u32),
    /// `/proc/<pid>/statm`.
    PidStatm(u32),
    /// `/proc/<pid>/fd/<fd>`.
    PidFdLink(u32, ProcFd),
}

impl ProcKind {
    /// Parent and children of the fixed directories below the proc root.
    pub const fn sys_children(self) -> (Self, &'static [(&'static [u8], Self)]) {
        match self {
            Self::Lumen => (Self::Root, &[(b"passthrough", Self::Passthrough), (b"net", Self::LumenNet)]),
            Self::Sys => (Self::Root, &[(b"fs", Self::SysFs), (b"net", Self::SysNet)]),
            Self::SysNet => (Self::Sys, &[(b"ipv4", Self::SysIpv4)]),
            Self::SysIpv4 => (Self::SysNet, &[(b"ip_local_port_range", Self::LocalPortRange)]),
            Self::SysFs => (Self::Sys, &[(b"inotify", Self::SysInotify)]),
            Self::SysInotify => (
                Self::SysFs,
                &[
                    (b"max_queued_events", Self::InotifyLimit(InotifyLimit::MaxQueuedEvents)),
                    (b"max_user_instances", Self::InotifyLimit(InotifyLimit::MaxUserInstances)),
                    (b"max_user_watches", Self::InotifyLimit(InotifyLimit::MaxUserWatches)),
                ],
            ),
            _ => panic!("not a sysctl directory"),
        }
    }

    /// The node's inode number (see the module docs).
    pub const fn ino(self) -> u64 {
        match self {
            Self::Root => INO_ROOT,
            Self::Sys => INO_SYS,
            Self::SysNet => INO_SYS_NET,
            Self::SysIpv4 => INO_SYS_IPV4,
            Self::LocalPortRange => INO_LOCAL_PORT_RANGE,
            Self::SysFs => INO_SYS_FS,
            Self::SysInotify => INO_SYS_INOTIFY,
            Self::InotifyLimit(InotifyLimit::MaxUserInstances) => INO_INOTIFY_MAX_USER_INSTANCES,
            Self::InotifyLimit(InotifyLimit::MaxQueuedEvents) => INO_INOTIFY_MAX_QUEUED_EVENTS,
            Self::InotifyLimit(InotifyLimit::MaxUserWatches) => INO_INOTIFY_MAX_USER_WATCHES,
            Self::Cpuinfo => INO_CPUINFO,
            Self::Meminfo => INO_MEMINFO,
            Self::Mounts => INO_MOUNTS,
            Self::Filesystems => INO_FILESYSTEMS,
            Self::Lumen => INO_LUMEN,
            Self::Passthrough => INO_PASSTHROUGH,
            Self::LumenNet => INO_LUMEN_NET,
            Self::Version => INO_VERSION,
            Self::SelfLink => INO_SELF,
            Self::NetNs(id) => {
                if id == 0 {
                    INO_INIT_NET_NS
                } else {
                    id
                }
            }
            Self::InitMntNs => INO_INIT_MNT_NS,
            Self::MntNs(id) => id,
            Self::PidSetgroups(p) => pid_ino(p, 13),
            Self::UserNs(id) => {
                if id == 0 {
                    INO_INIT_USER_NS
                } else {
                    id
                }
            }
            Self::PidNsUser(p) => pid_ino(p, 14),
            Self::PidNsMnt(p) => pid_ino(p, 15),
            Self::PidDir(p) => pid_ino(p, TAG_PID_DIR),
            Self::PidExe(p) => pid_ino(p, TAG_PID_EXE),
            Self::PidCwd(p) => pid_ino(p, 16),
            Self::PidRoot(p) => pid_ino(p, 17),
            Self::PidMountinfo(p) => pid_ino(p, 18),
            Self::PidMaps(p) => pid_ino(p, TAG_PID_MAPS),
            Self::PidStatus(p) => pid_ino(p, TAG_PID_STATUS),
            Self::PidComm(p) => pid_ino(p, TAG_PID_COMM),
            Self::PidLimits(p) => pid_ino(p, TAG_PID_LIMITS),
            Self::PidFdDir(p) => pid_ino(p, TAG_PID_FD_DIR),
            Self::PidMounts(p) => pid_ino(p, TAG_PID_MOUNTS),
            Self::PidUidMap(p) => pid_ino(p, TAG_PID_UID_MAP),
            Self::PidGidMap(p) => pid_ino(p, TAG_PID_GID_MAP),
            Self::PidNsDir(p) => pid_ino(p, TAG_PID_NS_DIR),
            Self::PidNsNet(p) => pid_ino(p, TAG_PID_NS_NET),
            Self::PidStatm(p) => pid_ino(p, TAG_PID_STATM),
            Self::PidFdLink(p, fd) => pid_ino(p, TAG_PID_FD_BASE + fd.0 as u64),
        }
    }

    /// Directory, symlink or regular file.
    pub const fn inode_type(self) -> InodeType {
        match self {
            Self::Root
            | Self::Lumen
            | Self::Sys
            | Self::SysNet
            | Self::SysIpv4
            | Self::SysFs
            | Self::SysInotify
            | Self::PidDir(_)
            | Self::PidFdDir(_)
            | Self::PidNsDir(_) => InodeType::Dir,
            Self::SelfLink
            | Self::PidExe(_)
            | Self::PidCwd(_)
            | Self::PidRoot(_)
            | Self::PidNsNet(_)
            | Self::PidNsUser(_)
            | Self::PidNsMnt(_)
            | Self::PidFdLink(_, _) => InodeType::Symlink,
            Self::LocalPortRange
            | Self::InotifyLimit(_)
            | Self::Cpuinfo
            | Self::Meminfo
            | Self::Mounts
            | Self::Filesystems
            | Self::Passthrough
            | Self::LumenNet
            | Self::Version
            | Self::NetNs(_)
            | Self::InitMntNs
            | Self::MntNs(_)
            | Self::UserNs(_)
            | Self::PidStatus(_)
            | Self::PidComm(_)
            | Self::PidLimits(_)
            | Self::PidMaps(_)
            | Self::PidMounts(_)
            | Self::PidMountinfo(_)
            | Self::PidUidMap(_)
            | Self::PidGidMap(_)
            | Self::PidSetgroups(_)
            | Self::PidStatm(_) => InodeType::File,
        }
    }

    /// Whether the VFS may keep this node in its dentry and inode caches.
    /// A per-process node goes when its process or fd does, and pids can be
    /// reused after reap, so the VFS caches stay clear of them (#263); the
    /// kernel's procfs instead caches per-pid nodes per mount, bound to a
    /// `Weak<Process>` and evicted on reuse. `self` names a different process
    /// for each caller, so it stays out too. `ProcKind::NetNs(0)` lives on the unmounted
    /// `DevId::NSFS` device and is already held as the single kernel-wide
    /// `INIT_NET_NS` inode, so it stays out of `InodeCache` as well. Fixed per
    /// node: the VFS asks under Lock 9.
    pub const fn cacheable(self) -> bool {
        match self {
            Self::Root
            | Self::Lumen
            | Self::Sys
            | Self::SysNet
            | Self::SysIpv4
            | Self::LocalPortRange
            | Self::SysFs
            | Self::SysInotify
            | Self::InotifyLimit(_)
            | Self::Cpuinfo
            | Self::Meminfo
            | Self::Mounts
            | Self::Filesystems
            | Self::Passthrough
            | Self::LumenNet
            | Self::Version => true,
            Self::SelfLink
            | Self::NetNs(_)
            | Self::InitMntNs
            | Self::MntNs(_)
            | Self::UserNs(_)
            | Self::PidDir(_)
            | Self::PidExe(_)
            | Self::PidCwd(_)
            | Self::PidRoot(_)
            | Self::PidStatus(_)
            | Self::PidComm(_)
            | Self::PidLimits(_)
            | Self::PidMaps(_)
            | Self::PidFdDir(_)
            | Self::PidMounts(_)
            | Self::PidMountinfo(_)
            | Self::PidUidMap(_)
            | Self::PidGidMap(_)
            | Self::PidSetgroups(_)
            | Self::PidNsDir(_)
            | Self::PidNsNet(_)
            | Self::PidNsUser(_)
            | Self::PidNsMnt(_)
            | Self::PidStatm(_)
            | Self::PidFdLink(_, _) => false,
        }
    }

    /// Write-open, `access(..., W_OK)`, and metadata-mutation policy:
    /// writable sysctls, `comm`, and `uid_map`/`gid_map` skip `/proc`'s
    /// read-only mount check so `write_at` (sysctl update, process-name update,
    /// or `-EPERM` in the initial user namespace) and metadata hooks run,
    /// `ProcKind::NetNs(0)` is immutable (`-EPERM`), and all other nodes follow normal
    /// read-only mount rules (`-EROFS`).
    pub const fn write_policy(self) -> WritePolicy {
        match self {
            Self::LocalPortRange
            | Self::InotifyLimit(_)
            | Self::PidComm(_)
            | Self::PidUidMap(_)
            | Self::PidGidMap(_)
            | Self::PidSetgroups(_) => WritePolicy::SkipRoMount,
            Self::NetNs(_) | Self::InitMntNs | Self::MntNs(_) | Self::UserNs(_) => WritePolicy::Immutable,
            _ => WritePolicy::Normal,
        }
    }

    /// How write syscalls drive writes to this node: `/proc/<pid>/comm` is a
    /// 15-byte [`WriteShape::SingleShot`] (no `FMODE_PWRITE`, no
    /// `.splice_write`), `/proc/<pid>/{uid_map,gid_map}` have `.write` only
    /// ([`WriteShape::NoSplice`]), and all other nodes use [`WriteShape::Stream`].
    pub const fn write_shape(self) -> WriteShape {
        match self {
            Self::PidComm(_) => WriteShape::SingleShot { max: 15 },
            Self::PidUidMap(_) | Self::PidGidMap(_) | Self::PidSetgroups(_) => WriteShape::NoSplice,
            _ => WriteShape::Stream,
        }
    }

    /// The node's permission bits: directories `0555`, symlinks `0777`,
    /// writable sysctls, `comm`, and `uid_map`/`gid_map` `0644`, other files `0444`.
    pub const fn mode(self) -> u16 {
        match self {
            Self::PidFdDir(_) => 0o500,
            Self::LocalPortRange
            | Self::InotifyLimit(_)
            | Self::PidComm(_)
            | Self::PidUidMap(_)
            | Self::PidGidMap(_)
            | Self::PidSetgroups(_) => 0o644,
            _ => match self.inode_type() {
                InodeType::Dir => 0o555,
                InodeType::Symlink => 0o777,
                _ => 0o444,
            },
        }
    }

    /// Pure kind-level liveness given the caller's process and fd predicates:
    /// fixed nodes and the shared [`Self::NetNs`] stay live;
    /// `/proc/<pid>/fd/<fd>` dies when the fd closes; every other per-process
    /// node (including `/proc/<pid>/ns/net`, whose `lstat`/`lookup`/`readdir`
    /// stay live on an unreaped zombie as in Linux `fs/proc/namespaces.c`)
    /// lives until the process is reaped. The kernel additionally binds
    /// per-pid inodes to a `Weak<Process>` so a reaped process's inode does not
    /// stay live across PID reuse, while keeping an already-opened
    /// `/proc/<pid>/mounts` readable after reap.
    pub fn is_live(self, has_pid: impl FnOnce(u32) -> bool, has_fd: impl FnOnce(u32, ProcFd) -> bool) -> bool {
        match self {
            Self::PidDir(p)
            | Self::PidExe(p)
            | Self::PidCwd(p)
            | Self::PidRoot(p)
            | Self::PidMountinfo(p)
            | Self::PidStatus(p)
            | Self::PidComm(p)
            | Self::PidLimits(p)
            | Self::PidMaps(p)
            | Self::PidFdDir(p)
            | Self::PidMounts(p)
            | Self::PidUidMap(p)
            | Self::PidGidMap(p)
            | Self::PidSetgroups(p)
            | Self::PidNsDir(p)
            | Self::PidNsNet(p)
            | Self::PidNsUser(p)
            | Self::PidNsMnt(p)
            | Self::PidStatm(p) => has_pid(p),
            Self::PidFdLink(p, fd) => has_fd(p, fd),
            Self::Root
            | Self::Lumen
            | Self::Sys
            | Self::SysNet
            | Self::SysIpv4
            | Self::LocalPortRange
            | Self::SysFs
            | Self::SysInotify
            | Self::InotifyLimit(_)
            | Self::Cpuinfo
            | Self::Meminfo
            | Self::Mounts
            | Self::Filesystems
            | Self::Passthrough
            | Self::LumenNet
            | Self::Version
            | Self::SelfLink
            | Self::NetNs(_)
            | Self::InitMntNs
            | Self::MntNs(_)
            | Self::UserNs(_) => true,
        }
    }
}

/// Read the next base-0 unsigned procfs integer token starting at `pos`
/// (Linux v6.12 `proc_get_long`: skips leading ASCII whitespace, rejects
/// signs, accepts `0x`/`0X` hex and leading-`0` octal, and requires any
/// trailing delimiter to be space, tab, or newline). Returns `Ok(None)` when
/// only whitespace remains.
fn next_proc_token<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<Option<(&'a str, u32)>, VfsError> {
    while bytes.get(*pos).is_some_and(u8::is_ascii_whitespace) {
        *pos += 1;
    }
    if *pos == bytes.len() {
        return Ok(None);
    }
    let start = *pos;
    while bytes.get(*pos).is_some_and(|b| !b.is_ascii_whitespace()) {
        *pos += 1;
    }
    let token = &bytes[start..*pos];
    if token.len() >= 21 || !token[0].is_ascii_digit() || bytes.get(*pos).is_some_and(|b| !b" \t\n".contains(b)) {
        return Err(VfsError::Inval);
    }
    let (digits, radix) = if token.starts_with(b"0x") || token.starts_with(b"0X") {
        (&token[2..], 16)
    } else if token.starts_with(b"0") && token.len() > 1 {
        (&token[1..], 8)
    } else {
        (token, 10)
    };
    let text = core::str::from_utf8(digits).map_err(|_| VfsError::Inval)?;
    if text.starts_with('+') || text.starts_with('-') {
        return Err(VfsError::Inval);
    }
    Ok(Some((text, radix)))
}

/// Parse one non-negative integer (`0..=i32::MAX`) for `/proc/sys/fs/inotify/*`
/// (Linux v6.12 uses `proc_dointvec_minmax` for `max_queued_events` and
/// `proc_doulongvec_minmax` capped at `INT_MAX` for `max_user_instances` and
/// `max_user_watches`), returning `(Some(val), consumed)` or `(None, bytes.len())`
/// on nonzero offset / empty write.
pub fn parse_proc_sysctl_int(bytes: &[u8], offset: u64) -> Result<(Option<usize>, usize), VfsError> {
    if offset != 0 || bytes.is_empty() {
        return Ok((None, bytes.len()));
    }
    let mut pos = 0;
    let Some((text, radix)) = next_proc_token(bytes, &mut pos)? else {
        return Err(VfsError::Inval);
    };
    let val = i32::from_str_radix(text, radix).map_err(|_| VfsError::Inval)?;
    while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
        pos += 1;
    }
    Ok((Some(val as usize), pos))
}

/// Tokenize up to two Linux v6.12 proc_dointvec integers and consumed bytes.
/// Range policy belongs to PortTable; missing endpoints retain their old values.
/// proc_get_long uses base 0, rejects plus signs and permits space/tab/newline trailers.
pub fn parse_local_port_range(bytes: &[u8], offset: u64) -> Result<([Option<u16>; 2], usize), VfsError> {
    let mut values = [None; 2];
    let mut pos = 0;
    // __do_proc_dointvec jumps to out without reducing lenp in strict mode.
    if offset != 0 || bytes.is_empty() {
        return Ok((values, bytes.len()));
    }
    for value in &mut values {
        let Some((text, radix)) = next_proc_token(bytes, &mut pos)? else {
            break;
        };
        *value = Some(u16::from_str_radix(text, radix).map_err(|_| VfsError::Inval)?);
    }
    if values[0].is_none() {
        return Err(VfsError::Inval);
    }
    while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
        pos += 1;
    }
    Ok((values, pos))
}

/// Linux fs/proc_namespace.c: show mount IDs and per-mount restrictions from
/// the target's pinned namespace, formatting only after releasing its tree.
pub fn format_namespace_mounts<F: crate::LockFamily + 'static>(
    lookup: &dyn crate::namespace::resolve::PathLookup,
    namespace: &crate::MntNamespace<F>,
    root: &crate::Path,
    info: bool,
) -> Result<alloc::vec::Vec<u8>, VfsError>
where
    F::Lock<crate::MountTree>: Send + Sync,
{
    use crate::mount::MountPolicy as P;
    let mut out = alloc::vec::Vec::new();
    // MountTree iterates by globally increasing MountId (Linux mnt_list).
    for (path, parent) in namespace.mounts() {
        let Ok(mountpoint) = crate::namespace::resolve::compute_path_name_beneath(lookup, root, &path) else {
            continue;
        };
        let fs = path.mount().filesystem();
        let dev = fs.dev_id();
        let flags = path.mount().flags();
        let mode = if path.mount().readonly() { "ro" } else { "rw" };
        let mut options = alloc::string::String::from(mode);
        if !info && fs.errored() {
            options.push_str(",errors=remount-ro");
        }
        for (bit, _, name) in crate::mount::MOUNT_FLAGS {
            if bit != P::RDONLY && flags & bit != 0 {
                options.push(',');
                options.push_str(name);
            }
        }
        let escaped = |bytes: &[u8]| -> Result<alloc::vec::Vec<u8>, VfsError> {
            let mut text = alloc::vec::Vec::new();
            text.try_reserve(bytes.len().saturating_mul(4)).map_err(|_| VfsError::NoMem)?;
            for b in bytes {
                match b {
                    b' ' => text.extend_from_slice(b"\\040"),
                    b'\t' => text.extend_from_slice(b"\\011"),
                    b'\n' => text.extend_from_slice(b"\\012"),
                    b'\\' => text.extend_from_slice(b"\\134"),
                    _ => text.push(*b),
                }
            }
            Ok(text)
        };
        let mountpoint = escaped(&mountpoint)?;
        let mut line;
        if info {
            // Subtree roots are named in their underlying filesystem.
            let subtree = if path.mount().root_ino() == fs.root_inode().ino() {
                alloc::vec![b'/']
            } else {
                let Ok(name) = crate::namespace::resolve::filesystem_name(&fs.root_inode(), path.inode()) else {
                    continue;
                };
                name
            };
            let parent_id = parent.as_ref().map_or(path.mount().id().get(), |p| p.mount().id().get());
            let subtree = escaped(&subtree)?;
            line =
                try_format(format_args!("{} {} {}:{} ", path.mount().id().get(), parent_id, dev.major(), dev.minor()))?;
            let super_mode = if fs.read_only() { "ro" } else { "rw" };
            let errors = if fs.errored() { ",errors=remount-ro" } else { "" };
            let suffix = try_format(format_args!(" {} - {} none {}{}\n", options, fs.name(), super_mode, errors))?;
            line.try_reserve(subtree.len() + 1 + mountpoint.len() + suffix.len()).map_err(|_| VfsError::NoMem)?;
            line.extend_from_slice(&subtree);
            line.push(b' ');
            line.extend_from_slice(&mountpoint);
            line.extend_from_slice(&suffix);
        } else {
            let source = if fs.name() == "ext4" { "/dev/vda" } else { fs.name() };
            line = try_format(format_args!("{source} "))?;
            let suffix = try_format(format_args!(" {} {} 0 0\n", fs.name(), options))?;
            line.try_reserve(mountpoint.len() + suffix.len()).map_err(|_| VfsError::NoMem)?;
            line.extend_from_slice(&mountpoint);
            line.extend_from_slice(&suffix);
        }
        out.try_reserve(line.len()).map_err(|_| VfsError::NoMem)?;
        out.extend_from_slice(&line);
    }
    Ok(out)
}

/// Fallible formatting keeps procfs allocation failures as ENOMEM.
fn try_format(args: core::fmt::Arguments<'_>) -> Result<alloc::vec::Vec<u8>, VfsError> {
    use core::fmt::Write;
    struct Text(alloc::string::String);
    impl Write for Text {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            self.0.try_reserve(text.len()).map_err(|_| core::fmt::Error)?;
            self.0.push_str(text);
            Ok(())
        }
    }
    let mut text = Text(alloc::string::String::new());
    text.write_fmt(args).map_err(|_| VfsError::NoMem)?;
    Ok(text.0.into_bytes())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::collections::BTreeSet;
    use std::vec::Vec;

    use super::*;

    const FIXED: [ProcKind; 6] =
        [ProcKind::Root, ProcKind::Cpuinfo, ProcKind::Meminfo, ProcKind::Mounts, ProcKind::Version, ProcKind::SelfLink];

    fn fd(n: i32) -> ProcFd {
        ProcFd::try_from(n).unwrap()
    }

    fn all_kinds(p: u32) -> [ProcKind; 22] {
        [
            ProcKind::Root,
            ProcKind::Cpuinfo,
            ProcKind::Meminfo,
            ProcKind::Mounts,
            ProcKind::Filesystems,
            ProcKind::Version,
            ProcKind::SelfLink,
            ProcKind::NetNs(0),
            ProcKind::PidDir(p),
            ProcKind::PidExe(p),
            ProcKind::PidMaps(p),
            ProcKind::PidStatus(p),
            ProcKind::PidComm(p),
            ProcKind::PidLimits(p),
            ProcKind::PidFdDir(p),
            ProcKind::PidMounts(p),
            ProcKind::PidUidMap(p),
            ProcKind::PidGidMap(p),
            ProcKind::PidNsDir(p),
            ProcKind::PidNsNet(p),
            ProcKind::PidStatm(p),
            ProcKind::PidFdLink(p, fd(0)),
        ]
    }

    #[test]
    fn init_net_ns_name_matches_ino() {
        assert_eq!(INIT_NET_NS_NAME, std::format!("net:[{INO_INIT_NET_NS}]").as_bytes());
    }

    #[test]
    fn the_fixed_nodes_are_inodes_one_to_six() {
        let inos: Vec<u64> = FIXED.iter().map(|k| k.ino()).collect();
        assert_eq!(inos, [1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn pid_ino_packs_the_marker_the_pid_and_the_tag() {
        assert_eq!(pid_ino(0, 0), 0x0001_0000_0000_0000);
        assert_eq!(pid_ino(1, 0), 0x0001_0000_0001_0000);
        assert_eq!(pid_ino(1, 4), 0x0001_0000_0001_0004);
        // Pids above 2^16 stay distinct (the kernel ktest's pair).
        assert_eq!(ProcKind::PidDir(65537).ino(), 0x0001_0001_0001_0000);
        assert_ne!(ProcKind::PidDir(1).ino(), ProcKind::PidDir(65537).ino());
        // The largest pid and tag fill bits 0..49, below DETACHED_INO_BIT.
        assert_eq!(pid_ino(u32::MAX, 0xffff), 0x0001_ffff_ffff_ffff);
        assert_eq!(pid_ino(u32::MAX, 0xffff) & DETACHED_INO_BIT, 0);
    }

    #[test]
    fn each_per_process_node_has_its_own_tag() {
        let p = 7;
        let base = 0x0001_0000_0007_0000;
        assert_eq!(ProcKind::NetNs(0).ino(), INO_INIT_NET_NS);
        assert_eq!(ProcKind::PidDir(p).ino(), base);
        assert_eq!(ProcKind::PidExe(p).ino(), base + 1);
        assert_eq!(ProcKind::PidMaps(p).ino(), base + 2);
        assert_eq!(ProcKind::PidStatus(p).ino(), base + 10);
        assert_eq!(ProcKind::PidComm(p).ino(), base + 11);
        assert_eq!(ProcKind::PidLimits(p).ino(), base + 12);
        assert_eq!(ProcKind::Filesystems.ino(), 16);
        assert_eq!(ProcKind::PidFdDir(p).ino(), base + 3);
        assert_eq!(ProcKind::PidMounts(p).ino(), base + 4);
        assert_eq!(ProcKind::PidUidMap(p).ino(), base + 5);
        assert_eq!(ProcKind::PidGidMap(p).ino(), base + 6);
        assert_eq!(ProcKind::PidNsDir(p).ino(), base + 7);
        assert_eq!(ProcKind::PidNsNet(p).ino(), base + 8);
        assert_eq!(ProcKind::PidStatm(p).ino(), base + 9);
        assert_eq!(ProcKind::PidFdLink(p, fd(0)).ino(), base + 0x1000);
        assert_eq!(ProcKind::PidFdLink(p, fd(3)).ino(), base + 0x1003);
        assert_eq!(ProcKind::PidFdLink(p, fd(1023)).ino(), base + 0x13ff);
    }

    #[test]
    fn every_fd_tag_stays_in_the_tag_bits_and_apart_from_the_others() {
        // The compile-time bound, restated: the last fd's tag is below 2^16.
        assert!(TAG_PID_FD_BASE + MAX_FDS as u64 <= 0x1_0000);
        let pid = u32::MAX;
        let fixed_tags = [
            TAG_PID_DIR,
            TAG_PID_EXE,
            TAG_PID_MAPS,
            TAG_PID_FD_DIR,
            TAG_PID_MOUNTS,
            TAG_PID_UID_MAP,
            TAG_PID_GID_MAP,
            TAG_PID_NS_DIR,
            TAG_PID_NS_NET,
            TAG_PID_STATM,
            TAG_PID_STATUS,
            TAG_PID_COMM,
            TAG_PID_LIMITS,
        ];
        let mut seen = BTreeSet::new();
        for tag in fixed_tags {
            assert!(seen.insert(pid_ino(pid, tag)));
        }
        for n in 0..MAX_FDS as i32 {
            let ino = ProcKind::PidFdLink(pid, fd(n)).ino();
            // The pid's bits are untouched, and the tag reads back the fd.
            assert_eq!(ino >> 16, pid_ino(pid, 0) >> 16, "fd {n}");
            assert_eq!(ino & 0xffff, TAG_PID_FD_BASE + n as u64, "fd {n}");
            assert!(seen.insert(ino), "fd {n}");
        }
        // No per-process node is a fixed one.
        for kind in FIXED {
            assert!(!seen.contains(&kind.ino()));
        }
        assert!(!seen.contains(&ProcKind::NetNs(0).ino()));
    }

    #[test]
    fn a_proc_fd_is_only_one_in_the_fd_table_range() {
        let last = MAX_FDS as i32 - 1;
        assert_eq!(ProcFd::try_from(0).map(ProcFd::get), Ok(0));
        assert_eq!(ProcFd::try_from(last).map(ProcFd::get), Ok(last));
        assert_eq!(ProcFd::try_from(MAX_FDS as i32), Err(FdOutOfRange(MAX_FDS as i32)));
        assert_eq!(ProcFd::try_from(-1), Err(FdOutOfRange(-1)));
        assert_eq!(ProcFd::try_from(i32::MIN), Err(FdOutOfRange(i32::MIN)));
        assert_eq!(ProcFd::try_from(0x1_0000), Err(FdOutOfRange(0x1_0000)));
        assert_eq!(ProcFd::try_from(i32::MAX), Err(FdOutOfRange(i32::MAX)));
    }

    #[test]
    fn an_fd_name_parses_to_a_proc_fd_in_one_step() {
        let last = MAX_FDS as i32 - 1;
        assert_eq!(ProcFd::parse(b"0"), Some(fd(0)));
        assert_eq!(ProcFd::parse(b"3"), Some(fd(3)));
        assert_eq!(ProcFd::parse(std::format!("{last}").as_bytes()), Some(fd(last)));
        for name in [
            &*std::format!("{MAX_FDS}"), // one past the last fd
            "65536",                     // past the u16
            "2147483648",                // past i32
            "4294967295",                // u32::MAX
            "4294967296",                // past u32
            "",                          // empty
            "03",                        // a leading zero
            "+3",                        // a sign
            "-1",                        // negative
        ] {
            assert_eq!(ProcFd::parse(name.as_bytes()), None, "{name:?}");
        }
    }

    #[test]
    fn each_kind_has_its_type_and_mode() {
        let p = 9;
        let expect = [
            (ProcKind::Root, InodeType::Dir, 0o555),
            (ProcKind::Cpuinfo, InodeType::File, 0o444),
            (ProcKind::Meminfo, InodeType::File, 0o444),
            (ProcKind::Mounts, InodeType::File, 0o444),
            (ProcKind::Filesystems, InodeType::File, 0o444),
            (ProcKind::Lumen, InodeType::Dir, 0o555),
            (ProcKind::Passthrough, InodeType::File, 0o444),
            (ProcKind::LumenNet, InodeType::File, 0o444),
            (ProcKind::Version, InodeType::File, 0o444),
            (ProcKind::SelfLink, InodeType::Symlink, 0o777),
            (ProcKind::NetNs(0), InodeType::File, 0o444),
            (ProcKind::PidDir(p), InodeType::Dir, 0o555),
            (ProcKind::PidExe(p), InodeType::Symlink, 0o777),
            (ProcKind::PidMaps(p), InodeType::File, 0o444),
            (ProcKind::PidStatus(p), InodeType::File, 0o444),
            (ProcKind::PidComm(p), InodeType::File, 0o644),
            (ProcKind::PidLimits(p), InodeType::File, 0o444),
            (ProcKind::PidFdDir(p), InodeType::Dir, 0o500),
            (ProcKind::PidMounts(p), InodeType::File, 0o444),
            (ProcKind::PidUidMap(p), InodeType::File, 0o644),
            (ProcKind::PidGidMap(p), InodeType::File, 0o644),
            (ProcKind::PidNsDir(p), InodeType::Dir, 0o555),
            (ProcKind::PidNsNet(p), InodeType::Symlink, 0o777),
            (ProcKind::PidStatm(p), InodeType::File, 0o444),
            (ProcKind::PidFdLink(p, fd(0)), InodeType::Symlink, 0o777),
        ];
        for (kind, itype, mode) in expect {
            assert_eq!((kind.inode_type(), kind.mode()), (itype, mode), "{kind:?}");
        }
    }

    #[test]
    fn write_policy_matches_linux() {
        for kind in all_kinds(9) {
            let want = match kind {
                ProcKind::PidComm(_) | ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) => WritePolicy::SkipRoMount,
                ProcKind::NetNs(0) => WritePolicy::Immutable,
                _ => WritePolicy::Normal,
            };
            assert_eq!(kind.write_policy(), want, "{kind:?}");
        }
    }

    #[test]
    fn write_shape_matches_linux() {
        for kind in all_kinds(9) {
            let want = match kind {
                ProcKind::PidComm(_) => WriteShape::SingleShot { max: 15 },
                ProcKind::PidUidMap(_) | ProcKind::PidGidMap(_) => WriteShape::NoSplice,
                _ => WriteShape::Stream,
            };
            assert_eq!(kind.write_shape(), want, "{kind:?}");
        }
    }

    #[test]
    fn is_live_tracks_process_and_fd_lifetimes() {
        let live_pid = 7;
        let dead_pid = 9;
        let check = |kind: ProcKind| kind.is_live(|p| p == live_pid, |p, f| p == live_pid && f == fd(3));
        for fixed in [
            ProcKind::Root,
            ProcKind::Cpuinfo,
            ProcKind::Meminfo,
            ProcKind::Mounts,
            ProcKind::Filesystems,
            ProcKind::Version,
            ProcKind::SelfLink,
            ProcKind::NetNs(0),
        ] {
            assert!(check(fixed), "{fixed:?}");
        }
        // Live (or unreaped zombie) process: every per-pid node (and open fd 3) is live; closed fd 4 is not.
        for kind in all_kinds(live_pid) {
            let want = !matches!(kind, ProcKind::PidFdLink(_, _));
            assert_eq!(check(kind), want, "live {kind:?}");
        }
        assert!(check(ProcKind::PidFdLink(live_pid, fd(3))));
        assert!(!check(ProcKind::PidFdLink(live_pid, fd(4))));

        // Reaped process: every per-pid node is gone, fixed nodes stay live.
        for kind in all_kinds(dead_pid) {
            let want = matches!(
                kind,
                ProcKind::Root
                    | ProcKind::Cpuinfo
                    | ProcKind::Meminfo
                    | ProcKind::Mounts
                    | ProcKind::Filesystems
                    | ProcKind::Version
                    | ProcKind::SelfLink
                    | ProcKind::NetNs(0)
            );
            assert_eq!(check(kind), want, "dead {kind:?}");
        }
    }

    #[test]
    fn only_the_fixed_files_and_the_root_are_cacheable() {
        for kind in all_kinds(9) {
            let cacheable = matches!(
                kind,
                ProcKind::Root
                    | ProcKind::Cpuinfo
                    | ProcKind::Meminfo
                    | ProcKind::Mounts
                    | ProcKind::Filesystems
                    | ProcKind::Version
            );
            assert_eq!(kind.cacheable(), cacheable, "{kind:?}");
            // The kernel's ktest tells the uncacheable ones by number: `self`,
            // `ProcKind::NetNs(0)`, or one numbered from `/proc/0`'s up.
            let by_ino = kind.ino() == ProcKind::SelfLink.ino()
                || kind.ino() == ProcKind::NetNs(0).ino()
                || kind.ino() >= ProcKind::PidDir(0).ino();
            assert_eq!(by_ino, !cacheable, "{kind:?}");
        }
    }

    #[test]
    fn canonical_numbers_parse() {
        assert_eq!(parse_canonical_u32(b"0"), Some(0));
        assert_eq!(parse_canonical_u32(b"7"), Some(7));
        assert_eq!(parse_canonical_u32(b"10"), Some(10));
        assert_eq!(parse_canonical_u32(b"1023"), Some(1023));
        assert_eq!(parse_canonical_u32(b"4294967295"), Some(u32::MAX));
    }

    #[test]
    fn non_canonical_names_are_refused() {
        for name in [
            "",            // empty
            "+1",          // a sign `str::parse` would take
            "+0",          // a signed zero
            "-1",          // negative
            "01",          // a leading zero
            "00",          // zero twice
            "007",         // several leading zeros
            "4294967296",  // u32::MAX + 1
            "99999999999", // far past u32
            " 1",          // whitespace before
            "1 ",          // whitespace after
            "1a",          // a letter
            "0x1",         // hex
            "\u{0661}",    // a non-ASCII digit (Arabic-Indic one)
            "self",        // a fixed name
        ] {
            assert_eq!(parse_canonical_u32(name.as_bytes()), None, "{name:?}");
        }
        // Names are bytes (#268): bytes that aren't UTF-8 don't pass, nor does
        // a non-ASCII character.
        for name in [b"1\xff" as &[u8], b"\xff", b"\xc3\xa1"] {
            assert_eq!(parse_canonical_u32(name), None, "{name:?}");
        }
    }
    #[test]
    fn local_port_range_tokenization() {
        for text in [" ", "+40000", "-1 50", "1 65536", "a 50", "08", "0x", "1\r2"] {
            assert_eq!(parse_local_port_range(text.as_bytes(), 0), Err(VfsError::Inval), "{text:?}");
        }
        for (text, expected, count) in [
            ("", [None, None], 0),
            ("40000", [Some(40000), None], 5),
            ("40000 40050 extra", [Some(40000), Some(40050)], 12),
            ("0x9c40 0116162\n", [Some(40000), Some(40050)], 15),
            ("0 1", [Some(0), Some(1)], 3),
            ("50 49", [Some(50), Some(49)], 5),
        ] {
            assert_eq!(parse_local_port_range(text.as_bytes(), 0), Ok((expected, count)), "{text:?}");
        }
    }
    #[test]
    fn local_port_range_nonzero_offsets_ignore_even_invalid_input() {
        for offset in [1, 11, u64::MAX] {
            for bytes in [b"40000 40050".as_slice(), b"invalid", b""] {
                assert_eq!(parse_local_port_range(bytes, offset), Ok(([None, None], bytes.len())));
            }
        }
    }
    #[test]
    fn sysctl_directory_chain() {
        assert_eq!(
            ProcKind::Sys.sys_children(),
            (ProcKind::Root, &[(b"fs".as_slice(), ProcKind::SysFs), (b"net".as_slice(), ProcKind::SysNet)][..])
        );
        assert_eq!(ProcKind::SysNet.sys_children(), (ProcKind::Sys, &[(b"ipv4".as_slice(), ProcKind::SysIpv4)][..]));
        assert_eq!(
            ProcKind::SysIpv4.sys_children(),
            (ProcKind::SysNet, &[(b"ip_local_port_range".as_slice(), ProcKind::LocalPortRange)][..])
        );
        assert_eq!(
            ProcKind::SysFs.sys_children(),
            (ProcKind::Sys, &[(b"inotify".as_slice(), ProcKind::SysInotify)][..])
        );
        assert_eq!(
            ProcKind::SysInotify.sys_children(),
            (
                ProcKind::SysFs,
                &[
                    (b"max_queued_events".as_slice(), ProcKind::InotifyLimit(InotifyLimit::MaxQueuedEvents)),
                    (b"max_user_instances".as_slice(), ProcKind::InotifyLimit(InotifyLimit::MaxUserInstances)),
                    (b"max_user_watches".as_slice(), ProcKind::InotifyLimit(InotifyLimit::MaxUserWatches)),
                ][..]
            )
        );
    }
    #[test]
    fn sysctl_nodes_have_distinct_inodes_and_root_write_policy() {
        for (kind, ino, is_file) in [
            (ProcKind::Sys, 7, false),
            (ProcKind::SysNet, 8, false),
            (ProcKind::SysIpv4, 9, false),
            (ProcKind::LocalPortRange, 10, true),
            (ProcKind::SysFs, 11, false),
            (ProcKind::SysInotify, 12, false),
            (ProcKind::InotifyLimit(InotifyLimit::MaxUserInstances), 13, true),
            (ProcKind::InotifyLimit(InotifyLimit::MaxQueuedEvents), 14, true),
            (ProcKind::InotifyLimit(InotifyLimit::MaxUserWatches), 15, true),
        ] {
            assert_eq!(kind.ino(), ino);
            assert!(kind.cacheable());
            assert!(kind.is_live(|_| false, |_, _| false));
            if is_file {
                assert_eq!(kind.inode_type(), InodeType::File);
                assert_eq!(kind.mode(), 0o644);
                assert_eq!(kind.write_policy(), WritePolicy::SkipRoMount);
            } else {
                assert_eq!(kind.inode_type(), InodeType::Dir);
                assert_eq!(kind.mode(), 0o555);
            }
        }
    }
    #[test]
    fn proc_sysctl_int_parsing() {
        for bad in [" ", "+1", "-1", "2147483648", "abc", "08", "0x", "1\r"] {
            assert_eq!(parse_proc_sysctl_int(bad.as_bytes(), 0), Err(VfsError::Inval), "{bad:?}");
        }
        for (text, want, consumed) in [
            ("", None, 0),
            ("0\n", Some(0), 2),
            ("  128 \t\n", Some(128), 8),
            ("16384", Some(16384), 5),
            ("2147483647\n", Some(i32::MAX as usize), 11),
            ("0x100\n", Some(256), 6),
            ("0100\n", Some(64), 5),
            ("512 extra", Some(512), 4),
        ] {
            assert_eq!(parse_proc_sysctl_int(text.as_bytes(), 0), Ok((want, consumed)), "{text:?}");
        }
        assert_eq!(parse_proc_sysctl_int(b"invalid", 1), Ok((None, 7)));
    }

    #[test]
    fn filesystems_text_formats_mounted_fs_names() {
        let specs = [(false, "ext4"), (true, "tmpfs"), (true, "procfs"), (true, "devpts"), (true, "devfs")];
        let mut expected = std::string::String::new();
        for (nodev, name) in specs {
            if nodev {
                expected.push_str("nodev");
            }
            expected.push('\t');
            expected.push_str(name);
            expected.push('\n');
        }
        assert_eq!(FILESYSTEMS_TEXT, expected);
    }

    #[test]
    fn pid_limits_text_matches_linux_format() {
        let mut limits = [(u64::MAX, u64::MAX); RLIM_NLIMITS];
        limits[0] = (60, 120);
        limits[3] = (8_388_608, u64::MAX);
        limits[7] = (1024, 1024);
        limits[13] = (0, 20);
        limits[14] = (0, 0);
        limits[15] = (500_000, u64::MAX);
        let mut out = std::string::String::new();
        write_pid_limits(&mut out, &limits).unwrap();
        let expected = "\
Limit                     Soft Limit           Hard Limit           Units     \n\
Max cpu time              60                   120                  seconds   \n\
Max file size             unlimited            unlimited            bytes     \n\
Max data size             unlimited            unlimited            bytes     \n\
Max stack size            8388608              unlimited            bytes     \n\
Max core file size        unlimited            unlimited            bytes     \n\
Max resident set          unlimited            unlimited            bytes     \n\
Max processes             unlimited            unlimited            processes \n\
Max open files            1024                 1024                 files     \n\
Max locked memory         unlimited            unlimited            bytes     \n\
Max address space         unlimited            unlimited            bytes     \n\
Max file locks            unlimited            unlimited            locks     \n\
Max pending signals       unlimited            unlimited            signals   \n\
Max msgqueue size         unlimited            unlimited            bytes     \n\
Max nice priority         0                    20                   \n\
Max realtime priority     0                    0                    \n\
Max realtime timeout      500000               unlimited            us        \n";
        assert_eq!(out, expected);
    }
}

#[cfg(test)]
mod nsfs_ids {
    use super::*;
    #[test]
    fn namespace_ids_are_shared_u32_and_exhaustion_never_wraps() {
        use core::sync::atomic::AtomicU32;
        let ids = [allocate_ns_ino().unwrap(), allocate_ns_ino().unwrap(), allocate_ns_ino().unwrap()];
        assert!(ids.windows(2).all(|w| w[0] < w[1]));
        assert!(ids.iter().all(|id| *id > INO_INIT_USER_NS && u32::try_from(*id).is_ok()));
        assert_eq!(ProcKind::NetNs(ids[0]).ino(), ids[0]);
        assert_eq!(ProcKind::MntNs(ids[1]).ino(), ids[1]);
        assert_eq!(ProcKind::UserNs(ids[2]).ino(), ids[2]);
        assert_eq!(ProcKind::UserNs(0).ino(), INO_INIT_USER_NS);
        assert_eq!(ProcKind::InitMntNs.ino(), INO_INIT_MNT_NS);
        let end = AtomicU32::new(u32::MAX - 1);
        assert_eq!(allocate_ns_ino_from(&end), Ok(u32::MAX - 1));
        assert_eq!(allocate_ns_ino_from(&end), Err(VfsError::NoSpc));
        assert_eq!(allocate_ns_ino_from(&end), Err(VfsError::NoSpc));
    }
}
