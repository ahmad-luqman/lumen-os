//! Linux v6.12 `kernel/sys.c:__sys_set*id` and
//! `security/commoncap.c:cap_task_fix_setuid`.

use crate::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ids {
    pub real: u32,
    pub effective: u32,
    pub saved: u32,
    pub fs: u32,
}

impl Ids {
    pub const fn all(id: u32) -> Self {
        Self { real: id, effective: id, saved: id, fs: id }
    }
    pub(crate) fn contains(self, id: u32) -> bool {
        [self.real, self.effective, self.saved].contains(&id)
    }
}

#[derive(Clone, Copy)]
enum Change {
    Id(u32),
    Re(u32, u32),
    Res(u32, u32, u32),
    Fs(u32),
}

impl Creds {
    pub fn setuid(&self, uid: u32) -> Result<Self, Error> {
        self.change_id(Change::Id(uid), true)
    }
    pub fn setgid(&self, gid: u32) -> Result<Self, Error> {
        self.change_id(Change::Id(gid), false)
    }
    pub fn setreuid(&self, real: u32, effective: u32) -> Result<Self, Error> {
        self.change_id(Change::Re(real, effective), true)
    }
    pub fn setregid(&self, real: u32, effective: u32) -> Result<Self, Error> {
        self.change_id(Change::Re(real, effective), false)
    }
    pub fn setresuid(&self, real: u32, effective: u32, saved: u32) -> Result<Self, Error> {
        self.change_id(Change::Res(real, effective, saved), true)
    }
    pub fn setresgid(&self, real: u32, effective: u32, saved: u32) -> Result<Self, Error> {
        self.change_id(Change::Res(real, effective, saved), false)
    }

    /// Never fails; returns the old visible fsuid and the resulting credentials.
    pub fn setfsuid(&self, uid: u32) -> (u32, Self) {
        (self.visible_id(self.uids.fs), self.change_id(Change::Fs(uid), true).unwrap_or_else(|_| self.clone()))
    }
    /// Never fails; returns the old visible fsgid and the resulting credentials.
    pub fn setfsgid(&self, gid: u32) -> (u32, Self) {
        (self.visible_id(self.gids.fs), self.change_id(Change::Fs(gid), false).unwrap_or_else(|_| self.clone()))
    }

    fn change_id(&self, change: Change, uid: bool) -> Result<Self, Error> {
        let old = if uid { self.uids } else { self.gids };
        let privileged = self.capable(if uid { CAP_SETUID } else { CAP_SETGID });
        let mut ids = old;
        let validate = |id| {
            if id != INVALID_ID && self.user_ns != UserNs::Initial { Err(Error::Invalid) } else { Ok(()) }
        };
        match change {
            Change::Id(id) => {
                validate(id)?;
                if id == INVALID_ID {
                    return Err(Error::Invalid);
                }
                if privileged {
                    ids.real = id;
                    ids.saved = id;
                } else if id != old.real && id != old.saved {
                    return Err(Error::Permission);
                }
                ids.effective = id;
                ids.fs = id;
            }
            Change::Re(real, effective) => {
                validate(real)?;
                validate(effective)?;
                if real != INVALID_ID {
                    if !privileged && real != old.real && real != old.effective {
                        return Err(Error::Permission);
                    }
                    ids.real = real;
                }
                if effective != INVALID_ID {
                    if !privileged && !old.contains(effective) {
                        return Err(Error::Permission);
                    }
                    ids.effective = effective;
                }
                if real != INVALID_ID || (effective != INVALID_ID && effective != old.real) {
                    ids.saved = ids.effective;
                }
                ids.fs = ids.effective;
            }
            Change::Res(real, effective, saved) => {
                for id in [real, effective, saved] {
                    validate(id)?;
                }
                // Linux's no-op fast path preserves a separately selected fsid
                // when the effective argument is -1.
                if (real == INVALID_ID || real == old.real)
                    && (effective == INVALID_ID || (effective == old.effective && effective == old.fs))
                    && (saved == INVALID_ID || saved == old.saved)
                {
                    return Ok(self.clone());
                }
                for id in [real, effective, saved] {
                    if id != INVALID_ID && !privileged && !old.contains(id) {
                        return Err(Error::Permission);
                    }
                }
                if real != INVALID_ID {
                    ids.real = real;
                }
                if effective != INVALID_ID {
                    ids.effective = effective;
                }
                if saved != INVALID_ID {
                    ids.saved = saved;
                }
                ids.fs = ids.effective;
            }
            Change::Fs(id) => {
                validate(id)?;
                if id == INVALID_ID {
                    return Err(Error::Invalid);
                }
                if !privileged && !old.contains(id) && id != old.fs {
                    return Err(Error::Permission);
                }
                ids.fs = id;
            }
        }
        let mut new = self.clone();
        if uid {
            new.uids = ids;
            if self.securebits & SECBIT_NO_SETUID_FIXUP == 0 {
                if matches!(change, Change::Fs(_)) {
                    if old.fs == 0 && ids.fs != 0 {
                        new.caps.effective &= !CAP_FS_SET;
                    }
                    if old.fs != 0 && ids.fs == 0 {
                        new.caps.effective |= new.caps.permitted & CAP_FS_SET;
                    }
                } else {
                    if old.contains(0) && !ids.contains(0) {
                        if self.securebits & SECBIT_KEEP_CAPS == 0 {
                            new.caps.permitted = 0;
                            new.caps.effective = 0;
                        }
                        new.caps.ambient = 0;
                    }
                    if old.effective == 0 && ids.effective != 0 {
                        new.caps.effective = 0;
                    }
                    if old.effective != 0 && ids.effective == 0 {
                        new.caps.effective = new.caps.permitted;
                    }
                }
            }
        } else {
            new.gids = ids;
        }
        Ok(new)
    }
}
