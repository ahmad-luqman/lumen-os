//! Exec credential transform: Linux v6.12 `fs/exec.c:bprm_fill_uid`,
//! `begin_new_exec`, and `security/commoncap.c:cap_bprm_creds_from_file`.

use crate::*;

/// Facts about the final executable, captured before committing an exec.
/// Interpreters and mount permissions must also be checked by the loader.
#[derive(Clone, Copy, Debug)]
pub struct ExecFile {
    /// Executable owner in kernel uid space.
    pub file_uid: u32,
    /// Executable group in kernel gid space.
    pub file_gid: u32,
    /// Executable permission and set-ID bits.
    pub mode: u16,
    /// Whether the executable mount suppresses set-ID transitions.
    pub nosuid: bool,
    /// Optional PT_INTERP inode; its readability also controls dumpability.
    pub interpreter: Option<File>,
}

/// Pure exec decisions; the kernel publishes them around the mm swap.
#[derive(Clone, Debug)]
pub struct ExecResult {
    /// Credentials to publish at commit.
    pub creds: Creds,
    /// AT_SECURE and the secure-exec stack-limit rule.
    pub secure: bool,
    /// Whether the new image may be exposed through ptrace/procfs.
    pub dumpable: bool,
    /// Secure or permitted-raising exec clears every parent-death signal.
    pub clear_pdeathsig: bool,
}

impl Creds {
    /// Infallible credential transform after the loader's executable check.
    /// A vanished execute bit or an unmapped owner merely skips file set-ID.
    pub fn exec(&self, file: ExecFile, nnp: bool, shared_fs: bool) -> ExecResult {
        let inode = File { uid: file.file_uid, gid: file.file_gid, mode: file.mode, directory: false };
        let mut new = self.clone();
        let initial = self.user_ns == UserNs::Initial;
        if initial
            && !file.nosuid
            && !nnp
            && file.mode & 0o6000 != 0
            && file.file_uid != INVALID_ID
            && file.file_gid != INVALID_ID
            && self.may_access(inode, Access::EXECUTE)
        {
            if file.mode & 0o4000 != 0 {
                new.uids.effective = file.file_uid;
            }
            if file.mode & 0o2010 == 0o2010 {
                new.gids.effective = file.file_gid;
            }
        }
        let old_caps = self.caps();
        let mut caps = old_caps;
        caps.permitted = 0;
        let root = initial && new.securebits & SECBIT_NOROOT == 0;
        if root && (new.uids.real == 0 || new.uids.effective == 0) {
            caps.permitted = caps.bounding | caps.inheritable;
        }
        // handle_privileged_root decides fE before the unsafe downgrade.
        let effective = root && new.uids.effective == 0;
        let is_setid = new.uids.effective != self.uids.real || new.gids.effective != self.gids.real;
        if (is_setid || caps.permitted & !old_caps.permitted != 0) && (nnp || shared_fs) {
            caps.permitted &= old_caps.permitted;
            if nnp || !self.capable(CAP_SETUID) {
                new.uids.effective = new.uids.real;
                new.gids.effective = new.gids.real;
            }
        }
        if is_setid {
            caps.ambient = 0;
        }
        caps.permitted |= caps.ambient;
        caps.effective = if effective { caps.permitted } else { caps.ambient };
        new.uids.saved = new.uids.effective;
        new.uids.fs = new.uids.effective;
        new.gids.saved = new.gids.effective;
        new.gids.fs = new.gids.effective;
        new.securebits &= !SECBIT_KEEP_CAPS;
        *new.caps_mut() = caps;
        let secure = is_setid || (new.uids.real != 0 && (effective || caps.permitted & !caps.ambient != 0));
        let raised = caps.permitted & !old_caps.permitted != 0;
        let dumpable = self.uids.effective == self.uids.real
            && self.gids.effective == self.gids.real
            && self.may_access(inode, Access::READ)
            && file.interpreter.is_none_or(|i| self.may_access(i, Access::READ))
            && !self.commit_resets_dumpable(&new);
        ExecResult { creds: new, secure, dumpable, clear_pdeathsig: secure || raised }
    }
}

impl ExecResult {
    /// Linux `_STK_LIM`: a secure exec caps the soft stack limit at 8 MiB.
    pub fn stack_soft_limit(&self, old: u64) -> u64 {
        if self.secure { old.min(8 * 1024 * 1024) } else { old }
    }
}
