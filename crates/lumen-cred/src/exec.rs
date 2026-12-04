//! Exec credential transform: Linux v6.12 `fs/exec.c:bprm_fill_uid`,
//! `begin_new_exec`, and `security/commoncap.c:cap_bprm_creds_from_file`.

use crate::*;

/// Facts about the final executable, captured before committing an exec.
/// Interpreters and mount permissions must also be checked by the loader.
#[derive(Clone, Copy, Debug)]
pub struct Exec {
    pub file_uid: u32,
    pub file_gid: u32,
    pub mode: u16,
    pub nosuid: bool,
    pub no_new_privs: bool,
    pub shared_fs: bool,
    pub executable: bool,
    pub readable: bool,
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub creds: Creds,
    pub secure: bool,
    pub dumpable: bool,
    pub clear_pdeathsig: bool,
}

impl Creds {
    /// Applies S1's exec transform, with no file capabilities. A denied exec
    /// leaves the old credentials untouched. Unlike Linux's shared-fs handling,
    /// S1 ignores file set-ID bits whenever the filesystem state is shared.
    pub fn exec(&self, file: Exec) -> Result<ExecResult, Error> {
        if !file.executable {
            return Err(Error::Access);
        }
        let mut new = self.clone();
        let initial = self.user_ns == UserNs::Initial;
        if initial && !file.nosuid && !file.no_new_privs && !file.shared_fs {
            if file.file_uid == INVALID_ID || file.file_gid == INVALID_ID {
                return Err(Error::Invalid);
            }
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
        // is_setid compares the new effective ids to the OLD REAL ids, even
        // when the executable has no set-ID bits (commoncap.c:830).
        let is_setid = new.uids.effective != self.uids.real || new.gids.effective != self.gids.real;
        if (is_setid || caps.permitted & !old_caps.permitted != 0)
            && (file.no_new_privs || (file.shared_fs && !self.capable(CAP_SETUID)))
        {
            caps.permitted &= old_caps.permitted;
            new.uids.effective = new.uids.real;
            new.gids.effective = new.gids.real;
        }
        if is_setid {
            caps.ambient = 0;
        }
        caps.permitted |= caps.ambient;
        caps.effective = if initial && new.uids.effective == 0 { caps.permitted } else { caps.ambient };
        new.uids.saved = new.uids.effective;
        new.uids.fs = new.uids.effective;
        new.gids.saved = new.gids.effective;
        new.gids.fs = new.gids.effective;
        new.securebits &= !SECBIT_KEEP_CAPS;
        *new.caps_mut() = caps;
        let secure = is_setid
            || (new.uids.real != 0 && ((initial && new.uids.effective == 0) || caps.permitted & !caps.ambient != 0));
        let raised = caps.permitted & !old_caps.permitted != 0;
        let dumpable =
            new.uids.effective == new.uids.real && new.gids.effective == new.gids.real && file.readable && !raised;
        Ok(ExecResult { creds: new, secure, dumpable, clear_pdeathsig: secure || raised })
    }
}
