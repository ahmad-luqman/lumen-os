//! Capability decisions from Linux v6.12 `security/commoncap.c`.

use crate::{Creds, Error};

pub type CapSet = u64;
pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL_SET: CapSet = (1 << (CAP_LAST_CAP + 1)) - 1;
pub const CAP_CHOWN: u32 = 0;
pub const CAP_DAC_OVERRIDE: u32 = 1;
pub const CAP_DAC_READ_SEARCH: u32 = 2;
pub const CAP_FOWNER: u32 = 3;
pub const CAP_FSETID: u32 = 4;
pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_SETPCAP: u32 = 8;
pub const CAP_LINUX_IMMUTABLE: u32 = 9;
pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_IPC_LOCK: u32 = 14;
pub const CAP_SYS_RAWIO: u32 = 17;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_NICE: u32 = 23;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_MKNOD: u32 = 27;
pub const CAP_MAC_OVERRIDE: u32 = 32;
/// Linux v6.12 `include/linux/capability.h:CAP_FS_SET` (eight bits).
pub const CAP_FS_SET: CapSet = (1 << CAP_CHOWN)
    | (1 << CAP_DAC_OVERRIDE)
    | (1 << CAP_DAC_READ_SEARCH)
    | (1 << CAP_FOWNER)
    | (1 << CAP_FSETID)
    | (1 << CAP_MKNOD)
    | (1 << CAP_LINUX_IMMUTABLE)
    | (1 << CAP_MAC_OVERRIDE);
pub const SANDBOX_CAPS: CapSet = (1 << CAP_NET_BIND_SERVICE) | (1 << CAP_IPC_LOCK);

pub const SECBIT_NOROOT: u32 = 1;
pub const SECBIT_NOROOT_LOCKED: u32 = 2;
pub const SECBIT_NO_SETUID_FIXUP: u32 = 4;
pub const SECBIT_NO_SETUID_FIXUP_LOCKED: u32 = 8;
pub const SECBIT_KEEP_CAPS: u32 = 16;
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 32;
pub const SECBIT_NO_CAP_AMBIENT_RAISE: u32 = 64;
pub const SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED: u32 = 128;
const SECURE_ALL_LOCKS: u32 = 0xaa;

pub const fn contains(set: CapSet, cap: u32) -> bool {
    cap <= CAP_LAST_CAP && set & (1 << cap) != 0
}

pub fn cap_bit(cap: u32) -> Result<CapSet, Error> {
    if cap > CAP_LAST_CAP { Err(Error::Invalid) } else { Ok(1 << cap) }
}

/// Read-only snapshot; editing a copy does not modify credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub permitted: CapSet,
    pub effective: CapSet,
    pub inheritable: CapSet,
    pub ambient: CapSet,
    pub bounding: CapSet,
}

impl Caps {
    pub const ROOT: Self =
        Self { permitted: CAP_FULL_SET, effective: CAP_FULL_SET, inheritable: 0, ambient: 0, bounding: CAP_FULL_SET };
}

impl Creds {
    /// `cap_capset` plus `mk_kernel_cap`'s masking of unknown bits. Child
    /// capset follows the same set algebra, including its cosmetic SETPCAP,
    /// without giving that capability to any authority check.
    pub fn capset(&self, effective: CapSet, permitted: CapSet, inheritable: CapSet) -> Result<Self, Error> {
        let old = self.caps();
        let effective = effective & CAP_FULL_SET;
        let permitted = permitted & CAP_FULL_SET;
        let inheritable = inheritable & CAP_FULL_SET;
        if (inheritable & !(old.inheritable | old.permitted) != 0 && !contains(old.effective, CAP_SETPCAP))
            || inheritable & !(old.inheritable | old.bounding) != 0
            || permitted & !old.permitted != 0
            || effective & !permitted != 0
        {
            return Err(Error::Permission);
        }
        let mut new = self.clone();
        let caps = new.caps_mut();
        caps.effective = effective;
        caps.permitted = permitted;
        caps.inheritable = inheritable;
        caps.ambient &= permitted & inheritable;
        Ok(new)
    }

    /// `cap_prctl_drop`: bounding drops do not themselves drop P/E/I/A.
    /// Privilege is checked before the cap number; child SETPCAP has no authority.
    pub fn drop_bounding(&self, cap: u32) -> Result<Self, Error> {
        if !self.capable(CAP_SETPCAP) {
            return Err(Error::Permission);
        }
        let bit = cap_bit(cap)?;
        let mut new = self.clone();
        new.caps_mut().bounding &= !bit;
        Ok(new)
    }

    /// Read an ambient capability, rejecting numbers above CAP_LAST_CAP.
    pub fn ambient_is_set(&self, cap: u32) -> Result<bool, Error> {
        Ok(self.caps().ambient & cap_bit(cap)? != 0)
    }

    pub fn read_bounding(&self, cap: u32) -> Result<bool, Error> {
        Ok(self.caps().bounding & cap_bit(cap)? != 0)
    }

    /// `cap_task_prctl(PR_SET_SECUREBITS)`: lock bits are irreversible.
    pub fn set_securebits(&self, bits: u32) -> Result<Self, Error> {
        if !self.capable(CAP_SETPCAP)
            || bits & !0xff != 0
            || ((self.securebits & SECURE_ALL_LOCKS) >> 1) & (self.securebits ^ bits) != 0
            || self.securebits & SECURE_ALL_LOCKS & !bits != 0
        {
            return Err(Error::Permission);
        }
        let mut new = self.clone();
        new.securebits = bits;
        Ok(new)
    }

    /// `PR_SET_KEEPCAPS` needs no capability, but obeys KEEP_CAPS_LOCKED.
    pub fn set_keepcaps(&self, value: u32) -> Result<Self, Error> {
        if value > 1 {
            return Err(Error::Invalid);
        }
        if self.securebits & SECBIT_KEEP_CAPS_LOCKED != 0 {
            return Err(Error::Permission);
        }
        let mut new = self.clone();
        new.securebits = (new.securebits & !SECBIT_KEEP_CAPS) | (value * SECBIT_KEEP_CAPS);
        Ok(new)
    }

    /// `PR_CAP_AMBIENT`: the sole departure from Linux is RAISE, which
    /// always returns EPERM. Only `Creds::sandbox` can create a grant.
    pub fn ambient(&self, operation: Ambient) -> Result<Self, Error> {
        let mask = match operation {
            Ambient::Clear => 0,
            Ambient::Lower(cap) => !cap_bit(cap)?,
            Ambient::Raise(cap) => {
                cap_bit(cap)?;
                return Err(Error::Permission);
            }
        };
        let mut new = self.clone();
        new.caps_mut().ambient &= mask;
        Ok(new)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Ambient {
    Raise(u32),
    Lower(u32),
    Clear,
}
