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

/// POSIX mode bits; requests can combine READ, WRITE and EXECUTE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access(u8);

impl Access {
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
    /// permitted capabilities. S1 requires this even with NO_SETUID_FIXUP.
    /// The temporary credential cannot escape this permission check.
    pub fn may_access_real(&self, file: File, access: Access) -> bool {
        let mut new = self.clone();
        new.uids.fs = self.uids.real;
        new.gids.fs = self.gids.real;
        new.caps.effective = if self.uids.real == 0 { self.caps.permitted } else { 0 };
        new.may_access(file, access)
    }

    /// `fs/namei.c:check_sticky`; parent write/search is a separate check.
    pub fn may_delete_sticky(&self, parent: File, file_uid: u32) -> bool {
        parent.mode & 0o1000 == 0 || self.uids.fs == parent.uid || self.uids.fs == file_uid || self.capable(CAP_FOWNER)
    }

    /// `fs/attr.c:inode_change_ok`: owner or FOWNER; FSETID preserves SGID
    /// for a caller outside the file's group.
    pub fn chmod(&self, file: File, mode: u16) -> Result<u16, Error> {
        if self.uids.fs != file.uid && !self.capable(CAP_FOWNER) {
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

    /// `fs/inode.c:should_remove_suid`: clear SUID and executable SGID
    /// before a regular-file write unless the caller has FSETID.
    pub fn mode_after_write(&self, mode: u16) -> u16 {
        if self.capable(CAP_FSETID) {
            return mode;
        }
        mode & !(0o4000 | if mode & 0o0010 != 0 { 0o2000 } else { 0 })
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
            PtraceMode::Fs => (self.uids.fs, self.gids.fs, self.caps().effective),
            PtraceMode::Real => (self.uids.real, self.gids.real, self.caps().permitted),
        };
        let privileged = self.capable(CAP_SYS_PTRACE);
        let ids_match = [target.uids.real, target.uids.effective, target.uids.saved].iter().all(|id| *id == uid)
            && [target.gids.real, target.gids.effective, target.gids.saved].iter().all(|id| *id == gid);
        (ids_match || privileged)
            && (dumpable || privileged)
            && (privileged || (self.user_ns == target.user_ns && target.caps().permitted & !caps == 0))
    }
}
