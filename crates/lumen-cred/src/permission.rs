//! Decisions for S1's enforcement sites. Mount flags, process identities,
//! sessions, fd modes, and error ordering remain the caller's responsibility.

use crate::*;

#[derive(Clone, Copy, Debug)]
pub struct File {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub directory: bool,
}

/// Initial inode ownership and permissions, with uid/gid named to avoid swaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
}

/// POSIX mode bits; requests can combine READ, WRITE and EXECUTE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access(u8);

impl Access {
    /// Convert a POSIX R/W/X mask; bits outside the low three are ignored.
    pub const fn from_mask(mask: u8) -> Self {
        Self(mask & 7)
    }
    pub const READ: Self = Self(4);
    pub const WRITE: Self = Self(2);
    pub const EXECUTE: Self = Self(1);
    pub const fn new(read: bool, write: bool, execute: bool) -> Self {
        Self(((read as u8) * 4) | ((write as u8) * 2) | execute as u8)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum PtraceMode {
    Fs,
    Real,
}

impl Creds {
    /// Linux `copy_process`: the real uid's tasks, with initial-root and cap exemptions.
    pub fn may_fork(&self, count: u64, limit: u64) -> bool {
        self.uids.real == 0 || self.resource_exempt() || count < limit
    }

    /// Capability exemption shared by task and Unix in-flight resource limits.
    pub fn resource_exempt(&self) -> bool {
        self.capable(CAP_SYS_RESOURCE) || self.capable(CAP_SYS_ADMIN)
    }

    fn all_ids_match(&self, uid: u32, gid: u32) -> bool {
        [self.uids.real, self.uids.effective, self.uids.saved].iter().all(|id| *id == uid)
            && [self.gids.real, self.gids.effective, self.gids.saved].iter().all(|id| *id == gid)
    }
    /// Linux `set_one_prio_perm` / `check_same_owner`.
    pub fn may_renice(&self, target: &Self) -> bool {
        self.capable(CAP_SYS_NICE)
            || self.uids.effective == target.uids.real
            || self.uids.effective == target.uids.effective
    }
    /// Linux `check_prlimit_permission`.
    pub fn may_prlimit(&self, target: &Self) -> bool {
        self.capable(CAP_SYS_RESOURCE) || target.all_ids_match(self.uids.real, self.gids.real)
    }
    /// Linux `scm_check_creds`: id checks precede the pid lookup.
    pub fn may_send_ucred(&self, uid: u32, gid: u32, own_pid: bool) -> Result<(), Error> {
        if uid == INVALID_ID || gid == INVALID_ID || !self.user_ns.is_initial() {
            return Err(Error::Invalid);
        }
        if (!own_pid && !self.capable(CAP_SYS_ADMIN))
            || (!self.uids.contains(uid) && !self.capable(CAP_SETUID))
            || (!self.gids.contains(gid) && !self.capable(CAP_SETGID))
        {
            return Err(Error::Permission);
        }
        Ok(())
    }
    /// Linux `inode_owner_or_capable`.
    pub fn owner_or_capable(&self, file: File) -> bool {
        self.uids.fs == file.uid || self.capable(CAP_FOWNER)
    }

    /// Linux v6.12 `inode_init_owner` and `mode_strip_sgid` (fs/inode.c).
    pub fn init_owner(&self, parent: Option<File>, mut mode: u16, is_dir: bool) -> Owner {
        let gid = if let Some(parent) = parent.filter(|p| p.mode & 0o2000 != 0) {
            if is_dir {
                mode |= 0o2000;
            } else if mode & 0o2010 == 0o2010 && !self.in_group(parent.gid) && !self.capable(CAP_FSETID) {
                mode &= !0o2000;
            }
            parent.gid
        } else {
            self.gids.fs
        };
        Owner { uid: self.uids.fs, gid, mode }
    }

    /// Linux v6.12 `fs/namei.c:generic_permission`: root still needs some
    /// execute bit for a regular file; DAC_READ_SEARCH never overrides write.
    pub fn may_access(&self, file: File, access: Access) -> bool {
        let shift = if self.uids.fs == file.uid {
            6
        } else if self.in_group(file.gid) {
            3
        } else {
            0
        };
        let wanted = u16::from(access.0);
        if (file.mode >> shift) & wanted == wanted {
            return true;
        }
        if self.capable(CAP_DAC_OVERRIDE) && (file.directory || wanted & 1 == 0 || file.mode & 0o111 != 0) {
            return true;
        }
        self.capable(CAP_DAC_READ_SEARCH) && wanted & 2 == 0 && (file.directory || wanted & 1 == 0)
    }

    /// `fs/open.c:access_override_creds`: use real IDs and only real root's
    /// permitted capabilities, unless NO_SETUID_FIXUP preserves the effective set.
    /// The temporary credential cannot escape this permission check.
    pub fn may_access_real(&self, file: File, access: Access) -> bool {
        let mut new = self.clone();
        new.uids.fs = self.uids.real;
        new.gids.fs = self.gids.real;
        if self.securebits & SECBIT_NO_SETUID_FIXUP == 0 {
            new.caps.effective = if self.uids.real == 0 { self.caps.permitted } else { 0 };
        }
        new.may_access(file, access)
    }

    /// `fs/namei.c:check_sticky`; parent write/search is a separate check.
    pub fn may_delete_sticky(&self, parent: File, file_uid: u32) -> bool {
        parent.mode & 0o1000 == 0 || self.uids.fs == parent.uid || self.uids.fs == file_uid || self.capable(CAP_FOWNER)
    }

    /// `fs/attr.c:setattr_prepare`: owner or FOWNER; FSETID preserves SGID
    /// for a caller outside the file's group.
    pub fn chmod(&self, file: File, mode: u16) -> Result<u16, Error> {
        if !self.owner_or_capable(file) {
            return Err(Error::Permission);
        }
        Ok(if self.in_group(file.gid) || self.capable(CAP_FSETID) { mode } else { mode & !0o2000 })
    }

    /// `fs/attr.c:chown_ok`/`chgrp_ok`; -1 means leave the id unchanged.
    pub fn may_chown(&self, file: File, uid: u32, gid: u32) -> Result<(), Error> {
        if self.user_ns != UserNs::Initial && (uid != INVALID_ID || gid != INVALID_ID) {
            return Err(Error::Invalid);
        }
        if self.capable(CAP_CHOWN) {
            return Ok(());
        }
        if (uid != INVALID_ID && (self.uids.fs != file.uid || uid != file.uid))
            || (gid != INVALID_ID && (self.uids.fs != file.uid || (gid != file.gid && !self.in_group(gid))))
        {
            return Err(Error::Permission);
        }
        Ok(())
    }

    /// `chown_common` always clears SUID on non-directories; SGID follows
    /// `setattr_should_drop_sgid`, including its non-member case.
    pub fn mode_after_chown(&self, file: File) -> u16 {
        if file.directory {
            return file.mode;
        }
        file.mode
            & !(0o4000
                | if file.mode & 0o0010 != 0 || (!self.in_group(file.gid) && !self.capable(CAP_FSETID)) {
                    0o2000
                } else {
                    0
                })
    }

    /// `fs/attr.c:setattr_should_drop_suidgid`: clear SUID and unauthorized SGID
    /// before a regular-file write unless the caller has FSETID.
    pub fn mode_after_write(&self, file: File) -> u16 {
        let mode = file.mode;
        if self.capable(CAP_FSETID) {
            return mode;
        }
        mode & !(0o4000 | if mode & 0o0010 != 0 || !self.in_group(file.gid) { 0o2000 } else { 0 })
    }

    /// `kernel/signal.c:kill_ok_by_cred` / `check_kill_permission`.
    /// `same_session_cont` is true only for SIGCONT in the same session.
    pub fn may_signal(&self, target: &Self, same_group: bool, same_session_cont: bool) -> bool {
        same_group
            || same_session_cont
            || self.capable(CAP_KILL)
            || [self.uids.real, self.uids.effective]
                .iter()
                .any(|id| *id == target.uids.real || *id == target.uids.saved)
    }

    /// `kernel/ptrace.c:__ptrace_may_access` followed by
    /// `security/commoncap.c:cap_ptrace_access_check`. Child namespace
    /// ownership never grants authority in Lumen. The kernel must snapshot
    /// target creds before its Acquire load of dumpable.
    pub fn ptrace_may_access(&self, target: &Self, mode: PtraceMode, same_group: bool, dumpable: bool) -> bool {
        if same_group {
            return true;
        }
        let (uid, gid, caps) = match mode {
            PtraceMode::Fs => (self.uids.fs, self.gids.fs, self.stored_caps().effective),
            PtraceMode::Real => (self.uids.real, self.gids.real, self.stored_caps().permitted),
        };
        let privileged = self.capable(CAP_SYS_PTRACE);
        let ids_match = target.all_ids_match(uid, gid);
        (ids_match || privileged)
            && (dumpable || privileged)
            && (privileged || (self.user_ns.id() == target.user_ns.id() && target.stored_caps().permitted & !caps == 0))
    }
}
