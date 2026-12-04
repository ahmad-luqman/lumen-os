//! Immutable credentials and checked Linux v6.12 transitions (#653).
//!
//! The kernel supplies snapshots and atomically publishes successful transitions.
//! Nothing here takes a lock. Only nonempty `setgroups` allocates; other
//! transitions share the supplementary groups. Stored kernel ids remain
//! meaningful in a child user namespace, but its reported capabilities confer
//! no authority. See ARCHITECTURE section 8, M11 S1 for Lumen's departures.

#![no_std]

extern crate alloc;

mod caps;
mod exec;
mod ids;
mod permission;

pub use caps::*;
pub use exec::{ExecFile, ExecResult};
pub use ids::Ids;
pub use permission::{Access, File, Owner, PtraceMode};

use alloc::{sync::Arc, vec::Vec};

/// Linux uid/gid sentinel; never a mapped id.
pub const INVALID_ID: u32 = u32::MAX;
/// Linux's unmapped uid/gid presentation.
pub const OVERFLOW_ID: u32 = 65534;
pub const NGROUPS_MAX: usize = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Permission,
    Access,
}

/// Namespace identity. The kernel allocates unique nonzero child ids.
/// No child has id mappings, so nesting is refused and its parent is initial.
#[derive(Clone, Copy, Debug)]
pub enum UserNs {
    Initial,
    Child { id: u64, caps: Caps },
}

/// Immutable supplementary groups: the empty list uses a static slice, while
/// nonempty lists share one allocation across credential snapshots and forks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups(Option<Arc<[u32]>>);

impl core::ops::Deref for Groups {
    type Target = [u32];

    fn deref(&self) -> &Self::Target {
        self.0.as_deref().unwrap_or(&[])
    }
}

/// All fields are private: callers can only publish checked transitions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Creds {
    uids: Ids,
    gids: Ids,
    groups: Groups,
    caps: Caps,
    securebits: u32,
    user_ns: UserNs,
}

impl Creds {
    /// Linux v6.12 `kernel/cred.c:init_cred`: root, full P/E/B, empty I/A.
    pub const fn root() -> Self {
        Self {
            uids: Ids::all(0),
            gids: Ids::all(0),
            groups: Groups(None),
            caps: Caps::ROOT,
            securebits: 0,
            user_ns: UserNs::Initial,
        }
    }

    /// Kernel-only launch grant. The caller must reserve a unique uid, publish
    /// `no_new_privs = true`, and pass only the launcher's chosen descriptors.
    /// S1 permits only NET_BIND_SERVICE and IPC_LOCK; ambient carries the grant
    /// through ordinary non-root execs. This is not a userspace transition.
    pub fn sandbox(uid: u32, gid: u32, grant: CapSet) -> Result<Self, Error> {
        if uid == 0 || uid == INVALID_ID || gid < 1000 || gid == INVALID_ID {
            return Err(Error::Invalid);
        }
        if grant & !SANDBOX_CAPS != 0 {
            return Err(Error::Permission);
        }
        Ok(Self {
            uids: Ids::all(uid),
            gids: Ids::all(gid),
            groups: Groups(None),
            caps: Caps { permitted: grant, effective: grant, inheritable: grant, ambient: grant, bounding: grant },
            securebits: 0,
            user_ns: UserNs::Initial,
        })
    }

    pub const fn uids(&self) -> Ids {
        self.uids
    }
    pub const fn gids(&self) -> Ids {
        self.gids
    }
    pub fn groups(&self) -> Groups {
        self.groups.clone()
    }
    pub const fn user_ns(&self) -> UserNs {
        self.user_ns
    }
    pub const fn securebits(&self) -> u32 {
        self.securebits
    }

    /// Capabilities stored in the initial namespace; child sets never alter them.
    pub const fn stored_caps(&self) -> Caps {
        self.caps
    }

    /// `capget` and `/proc/status` show child sets in a child namespace.
    pub const fn caps(&self) -> Caps {
        match self.user_ns {
            UserNs::Child { caps, .. } => caps,
            UserNs::Initial => self.caps,
        }
    }

    /// Every authority check uses this method, never the sets shown by capget.
    pub fn capable(&self, cap: u32) -> bool {
        self.user_ns == UserNs::Initial && contains(self.caps.effective, cap)
    }

    /// Render a kernel id in the reader's user namespace.
    pub const fn visible_id(&self, id: u32) -> u32 {
        match self.user_ns {
            UserNs::Initial => id,
            UserNs::Child { .. } => OVERFLOW_ID,
        }
    }

    /// Filesystem group membership includes fsgid and sorted supplementary gids.
    pub fn in_group(&self, gid: u32) -> bool {
        self.gids.fs == gid || self.groups.binary_search(&gid).is_ok()
    }

    /// Linux v6.12 `kernel/groups.c:may_setgroups` / `setgroups`.
    /// Child namespaces lack mappings and return EPERM before copying gids.
    pub fn may_setgroups(&self) -> Result<(), Error> {
        if self.capable(CAP_SETGID) { Ok(()) } else { Err(Error::Permission) }
    }

    /// Validate, sort and publish supplementary groups after may_setgroups.
    pub fn setgroups(&self, mut groups: Vec<u32>) -> Result<Self, Error> {
        self.may_setgroups()?;
        if groups.len() > NGROUPS_MAX || groups.contains(&INVALID_ID) {
            return Err(Error::Invalid);
        }
        groups.sort_unstable();
        let mut new = self.clone();
        new.groups = Groups(if groups.is_empty() { None } else { Some(groups.into()) });
        Ok(new)
    }

    /// Pure portion of `create_user_ns` (Linux v6.12 `kernel/user_namespace.c`).
    /// The kernel validates clone flags and unshare thread/mm constraints.
    /// S2 supplies current_chrooted when chroot exists. Child capability sets
    /// are cosmetic: `capable` always refuses them.
    pub fn new_user_namespace(&self, id: u64) -> Result<Self, Error> {
        if id == 0 {
            return Err(Error::Invalid);
        }
        if self.user_ns != UserNs::Initial {
            return Err(Error::Permission);
        }
        let mut new = self.clone();
        new.user_ns = UserNs::Child { id, caps: Caps::ROOT };
        new.securebits = 0;
        Ok(new)
    }

    /// Whether committing `new` must clear dumpable and all parent-death
    /// signals, per Linux v6.12 `kernel/cred.c:commit_creds`. The kernel must
    /// clear dumpable before publication, and signals after dropping its lock.
    pub fn commit_resets_dumpable(&self, new: &Self) -> bool {
        self.uids.effective != new.uids.effective
            || self.uids.fs != new.uids.fs
            || self.gids.effective != new.gids.effective
            || self.gids.fs != new.gids.fs
            || new.caps.permitted & !self.caps.permitted != 0
    }

    fn caps_mut(&mut self) -> &mut Caps {
        match &mut self.user_ns {
            UserNs::Initial => &mut self.caps,
            UserNs::Child { caps, .. } => caps,
        }
    }
}

impl UserNs {
    /// Whether this is the initial namespace, where capabilities confer authority.
    pub fn is_initial(self) -> bool {
        matches!(self, Self::Initial)
    }
    /// Stable namespace identity; zero is reserved for Initial.
    pub const fn id(self) -> u64 {
        match self {
            Self::Initial => 0,
            Self::Child { id, .. } => id,
        }
    }
}

impl PartialEq for UserNs {
    fn eq(&self, other: &Self) -> bool {
        self.id() == other.id()
    }
}
impl Eq for UserNs {}
