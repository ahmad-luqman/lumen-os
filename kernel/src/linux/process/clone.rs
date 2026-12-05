//! Validated process and thread clone requests.

use crate::linux::{errno, general};

/// A supported process clone, validated before allocating child resources.
#[derive(Clone, Copy)]
pub(crate) struct ProcessClone(u32);

impl ProcessClone {
    pub(crate) const FORK: Self = Self(general::SIGCHLD);
    pub(crate) const VFORK: Self = Self(general::CLONE_VM | general::CLONE_VFORK | general::SIGCHLD);

    /// Linux clears the alternate stack only for shared VM without vfork.
    pub(super) fn keeps_alt_stack(self) -> bool {
        self.0 & (general::CLONE_VM | general::CLONE_VFORK) != general::CLONE_VM
    }

    pub(super) fn bits(self) -> u32 {
        self.0
    }

    pub(super) fn is_thread(self) -> bool {
        self.0 & general::CLONE_THREAD != 0
    }
}

/// Validate M8's process-clone flags before allocating anything.
pub(crate) fn clone_flags(flags: u32, tls: u64) -> Result<ProcessClone, u32> {
    // Legacy clone's low byte is CSIGNAL, including 0x80 (CLONE_NEWTIME
    // for unshare). It must never participate in namespace validation.
    if (flags & general::CLONE_NEWUSER != 0 && flags & (general::CLONE_FS | general::CLONE_THREAD) != 0)
        || (flags & general::CLONE_NEWNS != 0 && flags & general::CLONE_FS != 0)
    {
        return Err(errno::EINVAL);
    }
    if flags & general::CLONE_NEWNET != 0 && flags & general::CLONE_THREAD != 0 {
        return Err(errno::EINVAL);
    }
    let allowed = general::CLONE_NEWNET
        | general::CLONE_NEWNS
        | general::CLONE_NEWUSER
        | general::CLONE_NEWCGROUP
        | general::CSIGNAL
        | general::CLONE_VM
        | general::CLONE_FS
        | general::CLONE_FILES
        | general::CLONE_SIGHAND
        | general::CLONE_THREAD
        | general::CLONE_VFORK
        | general::CLONE_SETTLS
        | general::CLONE_PARENT_SETTID
        | general::CLONE_CHILD_SETTID
        | general::CLONE_CHILD_CLEARTID
        | general::CLONE_SYSVSEM
        | general::CLONE_DETACHED
        | general::CLONE_IO
        | general::CLONE_PTRACE
        | general::CLONE_UNTRACED;
    let namespaces = general::CLONE_NEWNS
        | general::CLONE_NEWNET
        | general::CLONE_NEWUTS
        | general::CLONE_NEWIPC
        | general::CLONE_NEWPID;
    if flags & !(allowed | namespaces) != 0 {
        return Err(errno::EINVAL);
    }
    if (flags & general::CLONE_THREAD != 0 && flags & general::CLONE_SIGHAND == 0)
        || (flags & general::CLONE_SIGHAND != 0 && flags & general::CLONE_VM == 0)
    {
        return Err(errno::EINVAL);
    }
    crate::linux::syscall::cred::namespace_flags(flags & !general::CSIGNAL)?;
    if flags & !allowed != 0
        || (flags & general::CLONE_SIGHAND != 0 && flags & general::CLONE_THREAD == 0)
        || (flags & general::CLONE_THREAD == 0 && flags & general::CSIGNAL != general::SIGCHLD)
        || (flags & general::CLONE_THREAD != 0
            && flags & (general::CLONE_FILES | general::CLONE_FS) != (general::CLONE_FILES | general::CLONE_FS))
    {
        return Err(errno::EINVAL);
    }
    if flags & general::CLONE_SETTLS != 0 && tls >= crate::user::USER_MAX {
        return Err(errno::EPERM);
    }
    Ok(ProcessClone(flags))
}

crate::ktest!(
    fn clone_thread_accepts_every_exit_signal_byte() {
        use crate::linux::process;
        use crate::{kassert, kassert_eq};

        process::in_test_process(|_| {
            let thread = general::CLONE_THREAD
                | general::CLONE_VM
                | general::CLONE_SIGHAND
                | general::CLONE_FS
                | general::CLONE_FILES
                | general::CLONE_PARENT_SETTID
                | general::CLONE_CHILD_CLEARTID;
            // The ignored byte must not require namespace capabilities either.
            for creds in [lumen_cred::Creds::root(), lumen_cred::Creds::sandbox(1000, 1000, 0).unwrap()] {
                process::current_process()
                    .update_creds(|_| Ok((creds.clone(), ())))
                    .map_err(|_| "set test credentials")?;
                for signal in 0..=general::CSIGNAL {
                    let request = clone_flags(thread | signal, 0).map_err(|_| "thread exit signal rejected")?;
                    kassert!(request.is_thread());
                    kassert_eq!(request.bits() & !general::CSIGNAL, thread);
                }
                kassert!(clone_flags(general::SIGCHLD, 0).is_ok());
            }
            Ok(())
        })?
    }
);
