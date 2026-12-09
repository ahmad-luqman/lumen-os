use lumen_cred::*;

const KEEP: u32 = INVALID_ID;
const BIND: u64 = 1 << CAP_NET_BIND_SERVICE;

fn plain() -> ExecFile {
    ExecFile { file_uid: 0, file_gid: 0, mode: 0o755, nosuid: false, interpreter: None }
}

fn user() -> Creds {
    Creds::root().setgid(1000).unwrap().setuid(1000).unwrap()
}

#[test]
fn initial_and_sandbox_credentials() {
    let root = Creds::root();
    assert_eq!(root.uids(), Ids::all(0));
    assert_eq!(root.gids(), Ids::all(0));
    assert_eq!(root.caps(), Caps::ROOT);
    assert!(root.groups().is_empty());
    assert!(root.capable(40));
    assert!(!root.capable(41));
    let sandbox = Creds::sandbox(100001, 100001, BIND).unwrap();
    assert_eq!(sandbox.uids(), Ids::all(100001));
    assert_eq!(
        sandbox.caps(),
        Caps { permitted: BIND, effective: BIND, inheritable: BIND, ambient: BIND, bounding: BIND }
    );
    for (uid, gid, caps, error) in [
        (0, 1000, 0, Error::Invalid),
        (KEEP, 1000, 0, Error::Invalid),
        (1000, 5, 0, Error::Invalid),
        (1000, KEEP, 0, Error::Invalid),
        (1000, 1000, 1 << CAP_SYS_ADMIN, Error::Permission),
    ] {
        assert_eq!(Creds::sandbox(uid, gid, caps), Err(error));
    }
}

#[test]
fn setuid_saved_ids_and_capability_fixups() {
    let root = Creds::root();
    assert_eq!(root.setuid(KEEP), Err(Error::Invalid));
    let temp = root.setresuid(1000, 0, 0).unwrap();
    let dropped = temp.setresuid(KEEP, 1000, KEEP).unwrap();
    assert_eq!(dropped.caps().effective, 0);
    assert_eq!(dropped.caps().permitted, CAP_FULL_SET);
    let restored = dropped.setuid(0).unwrap();
    assert_eq!(restored.uids(), Ids { real: 1000, effective: 0, saved: 0, fs: 0 });
    assert_eq!(restored.caps().effective, CAP_FULL_SET);
    let gone = restored.setuid(1000).unwrap();
    assert_eq!(gone.uids(), Ids::all(1000));
    assert_eq!(gone.caps().permitted, 0);
    assert_eq!(gone.caps().effective, 0);
    assert_eq!(gone.setuid(0), Err(Error::Permission));
    assert_eq!(gone.setuid(1000).unwrap(), gone);
}

#[test]
fn setreid_and_setresid_saved_and_fs_rules() {
    // Real-id changes save the resulting effective id even when its argument is -1.
    let c = Creds::root().setreuid(1000, KEEP).unwrap();
    assert_eq!(c.uids(), Ids { real: 1000, effective: 0, saved: 0, fs: 0 });
    let c = c.setreuid(KEEP, 1000).unwrap();
    assert_eq!(c.uids().saved, 0); // effective == old real: retain saved root
    assert_eq!(c.setreuid(2000, KEEP), Err(Error::Permission));
    assert_eq!(c.setresuid(KEEP, KEEP, 2000), Err(Error::Permission));
    assert_eq!(c.setreuid(0, 1000), Err(Error::Permission));
    let c = c.setreuid(KEEP, 0).unwrap().setreuid(0, 1000).unwrap();
    assert_eq!(c.uids().saved, 1000);
    let c = Creds::root().setfsuid(123).1;
    assert_eq!(c.setresuid(KEEP, KEEP, KEEP).unwrap().uids().fs, 123);
    assert_eq!(c.setresuid(KEEP, 0, KEEP).unwrap().uids().fs, 0);
    assert_eq!(c.setresuid(7, KEEP, KEEP).unwrap().uids().fs, 0);
    assert_eq!(c.setreuid(KEEP, KEEP).unwrap().uids().fs, 0);
    let c = Creds::root().setregid(1000, 2000).unwrap().setuid(1000).unwrap();
    assert_eq!(c.gids(), Ids { real: 1000, effective: 2000, saved: 2000, fs: 2000 });
    assert_eq!(c.setgid(1000).unwrap().gids().effective, 1000);
    assert_eq!(c.setgid(3000), Err(Error::Permission));
    assert_eq!(c.setregid(2000, 1000).unwrap().gids().saved, 1000);
    assert_eq!(c.setresgid(2000, 1000, 1000).unwrap().gids().fs, 1000);
    assert_eq!(c.setresgid(KEEP, KEEP, 3000), Err(Error::Permission));
    assert_eq!(c.setgid(KEEP), Err(Error::Invalid));
}

#[test]
fn fsids_return_old_ids_and_only_fix_filesystem_capabilities() {
    let root = Creds::root();
    let (old, changed) = root.setfsuid(1000);
    assert_eq!(old, 0);
    assert_eq!(changed.uids(), Ids { real: 0, effective: 0, saved: 0, fs: 1000 });
    assert_eq!(CAP_FS_SET.count_ones(), 8);
    assert_eq!(changed.caps().effective, CAP_FULL_SET & !CAP_FS_SET);
    assert_eq!(changed.setfsuid(0).1.caps().effective, CAP_FULL_SET);
    assert_eq!(changed.setfsuid(KEEP), (1000, changed.clone()));
    let nonroot = user();
    assert_eq!(nonroot.setfsuid(0), (1000, nonroot.clone()));
    assert_eq!(nonroot.setfsgid(0), (1000, nonroot));
    let (old, changed) = root.setfsgid(123);
    assert_eq!(old, 0);
    assert_eq!(changed.gids().fs, 123);
    assert_eq!(changed.caps(), root.caps());
}

#[test]
fn keepcaps_no_fixup_and_securebit_locks() {
    let root = Creds::root();
    let c = root.set_keepcaps(1).unwrap().setuid(1000).unwrap();
    assert_eq!(c.caps().permitted, CAP_FULL_SET);
    assert_eq!(c.caps().effective, 0);
    assert_eq!(c.exec(plain(), false, false).creds.caps().permitted, 0);
    let c = root.set_securebits(SECBIT_NO_SETUID_FIXUP).unwrap().setuid(1000).unwrap();
    assert_eq!(c.caps().effective, CAP_FULL_SET);
    assert_eq!(c.setfsuid(0).1.caps().effective, CAP_FULL_SET);
    for (bit, lock) in [
        (SECBIT_NOROOT, SECBIT_NOROOT_LOCKED),
        (SECBIT_NO_SETUID_FIXUP, SECBIT_NO_SETUID_FIXUP_LOCKED),
        (SECBIT_KEEP_CAPS, SECBIT_KEEP_CAPS_LOCKED),
        (SECBIT_NO_CAP_AMBIENT_RAISE, SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED),
    ] {
        let c = root.set_securebits(bit | lock).unwrap();
        assert_eq!(c.set_securebits(lock), Err(Error::Permission));
        assert_eq!(c.set_securebits(bit), Err(Error::Permission));
        assert_eq!(c.set_securebits(bit | lock).unwrap(), c);
        let c = root.set_securebits(lock).unwrap();
        assert_eq!(c.set_securebits(bit | lock), Err(Error::Permission));
    }
    assert_eq!(root.set_securebits(256), Err(Error::Permission));
    assert_eq!(user().set_securebits(0), Err(Error::Permission));
    assert!(user().set_keepcaps(1).is_ok());
    assert_eq!(root.set_keepcaps(2), Err(Error::Invalid));
    let c = root.set_securebits(SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED).unwrap();
    assert_eq!(c.set_keepcaps(1), Err(Error::Permission));
    assert_eq!(c.exec(plain(), false, false).creds.securebits(), SECBIT_KEEP_CAPS_LOCKED);
}

#[test]
fn capset_subset_rules_and_unknown_bits() {
    let root = Creds::root();
    let c = root.capset(0, BIND, BIND).unwrap();
    assert_eq!(c.capset(BIND, BIND, BIND).unwrap().caps().effective, BIND);
    assert_eq!(c.capset(0, BIND | 1, BIND), Err(Error::Permission));
    assert_eq!(c.capset(1, BIND, BIND), Err(Error::Permission));
    assert_eq!(c.capset(0, BIND, BIND | 1), Err(Error::Permission));
    let c = root.capset(1 << CAP_SETPCAP, 1 << CAP_SETPCAP, 0).unwrap();
    assert_eq!(c.capset(0, 0, BIND).unwrap().caps().inheritable, BIND);
    let c = c.drop_bounding(CAP_NET_BIND_SERVICE).unwrap();
    assert_eq!(c.capset(0, 0, BIND), Err(Error::Permission));
    let c = root.capset(CAP_FULL_SET, CAP_FULL_SET, BIND).unwrap().drop_bounding(CAP_NET_BIND_SERVICE).unwrap();
    assert_eq!(c.capset(0, 0, BIND).unwrap().caps().inheritable, BIND);
    assert_eq!(root.capset(u64::MAX, u64::MAX, u64::MAX).unwrap().caps().effective, CAP_FULL_SET);
    assert_eq!(root.drop_bounding(41), Err(Error::Invalid));
    assert_eq!(user().drop_bounding(0), Err(Error::Permission));
    let c = root.drop_bounding(CAP_NET_BIND_SERVICE).unwrap();
    assert!(!c.read_bounding(CAP_NET_BIND_SERVICE).unwrap());
    assert_eq!(c.caps().permitted, CAP_FULL_SET);
}

#[test]
fn ambient_can_only_shrink_outside_the_launcher() {
    let c = Creds::sandbox(1000, 1000, SANDBOX_CAPS).unwrap();
    assert_eq!(c.ambient(Ambient::Raise(CAP_NET_BIND_SERVICE)), Err(Error::Permission));
    assert_eq!(c.ambient(Ambient::Raise(41)), Err(Error::Invalid));
    assert_eq!(c.ambient(Ambient::Lower(CAP_IPC_LOCK)).unwrap().caps().ambient, BIND);
    assert_eq!(c.ambient(Ambient::Clear).unwrap().caps().ambient, 0);
    assert_eq!(c.capset(BIND, BIND, SANDBOX_CAPS).unwrap().caps().ambient, BIND);
    assert_eq!(c.capset(SANDBOX_CAPS, SANDBOX_CAPS, BIND).unwrap().caps().ambient, BIND);
}

#[test]
fn groups_are_sorted_shared_and_privileged() {
    let c = Creds::root().setgroups(vec![9, 3, 9, 4]).unwrap();
    assert_eq!(&*c.groups(), &[3, 4, 9, 9]);
    assert!(core::ptr::eq::<[u32]>(&*c.groups(), &*c.clone().groups()));
    let child = c.clone().setgroups(vec![123]).unwrap();
    assert_eq!(&*child.groups(), &[123]);
    assert_eq!(&*c.groups(), &[3, 4, 9, 9]);
    assert!(c.in_group(3));
    assert!(c.in_group(0));
    assert!(!c.in_group(2));
    let cleared = c.setgroups(vec![]).unwrap();
    assert!(cleared.groups().is_empty());
    assert!(!cleared.in_group(3));
    assert_eq!(&*c.groups(), &[3, 4, 9, 9]);
    assert_eq!(c.setgroups(vec![KEEP]), Err(Error::Invalid));
    assert_eq!(c.setgroups(vec![0; NGROUPS_MAX + 1]), Err(Error::Invalid));
    assert_eq!(user().setgroups(vec![]), Err(Error::Permission));
    assert_eq!(user().setgroups(vec![KEEP]), Err(Error::Permission));
    assert!(c.setgroups(vec![0; NGROUPS_MAX]).is_ok());
}

#[test]
fn exec_root_refills_but_nnp_bounds_gains() {
    let c = Creds::root().capset(0, 0, 0).unwrap();
    let out = c.exec(plain(), false, false);
    assert_eq!(out.creds.caps().permitted, CAP_FULL_SET);
    assert_eq!(out.creds.caps().effective, CAP_FULL_SET);
    assert!(!out.secure);
    assert!(!out.dumpable); // S1 makes any privilege-raising exec nondumpable.
    let out = c.exec(plain(), true, false);
    assert_eq!(out.creds.caps().permitted, 0);
    assert!(out.dumpable);
    let c =
        Creds::root().capset(CAP_FULL_SET, CAP_FULL_SET, BIND).unwrap().drop_bounding(CAP_NET_BIND_SERVICE).unwrap();
    assert_eq!(c.exec(plain(), false, false).creds.caps().permitted, CAP_FULL_SET);
    let c = c.capset(CAP_FULL_SET, CAP_FULL_SET, 0).unwrap();
    assert_eq!(c.exec(plain(), false, false).creds.caps().permitted, CAP_FULL_SET & !BIND);
    let c = Creds::root().set_securebits(SECBIT_NOROOT).unwrap();
    assert_eq!(c.exec(plain(), false, false).creds.caps().permitted, 0);
}

#[test]
fn exec_setid_nosuid_nnp_shared_fs_and_group_execute() {
    let c = user();
    let suid = ExecFile { mode: 0o4755, ..plain() };
    let out = c.exec(suid, false, false);
    assert_eq!(out.creds.uids(), Ids { real: 1000, effective: 0, saved: 0, fs: 0 });
    assert_eq!(out.creds.caps().permitted, CAP_FULL_SET);
    assert!(out.secure);
    assert!(!out.dumpable);
    assert!(out.clear_pdeathsig);
    for (file, nnp, shared) in
        [(ExecFile { nosuid: true, ..suid }, false, false), (suid, true, false), (suid, false, true)]
    {
        let out = c.exec(file, nnp, shared);
        assert_eq!(out.creds.uids(), Ids::all(1000));
        assert_eq!(out.creds.caps().permitted, 0);
        assert_eq!(out.secure, shared);
        assert!(out.dumpable);
    }
    assert_eq!(c.exec(ExecFile { mode: 0o4600, ..suid }, false, false).creds.uids(), c.uids());
    assert_eq!(c.exec(ExecFile { mode: 0o2744, ..plain() }, false, false).creds.gids(), Ids::all(1000));
    assert_eq!(c.exec(ExecFile { mode: 0o2755, ..plain() }, false, false).creds.gids().effective, 0);
    assert!(!c.exec(ExecFile { mode: 0o111, ..plain() }, false, false).dumpable);
    let c = Creds::root().capset(0, 0, 0).unwrap();
    assert_eq!(c.exec(plain(), false, true).creds.caps().permitted, 0);
}

#[test]
fn exec_is_setid_compares_real_ids_and_preserves_only_ambient() {
    let c = Creds::root().setresuid(1000, 0, 0).unwrap();
    assert!(c.exec(plain(), false, false).secure);
    let out = c.exec(plain(), true, false);
    assert_eq!(out.creds.uids(), Ids::all(1000));
    assert!(out.secure); // is_setid was computed before unsafe fallback
    let out = Creds::root().exec(ExecFile { file_uid: 1000, mode: 0o4755, ..plain() }, false, false);
    assert!(out.secure);
    assert_eq!(out.creds.caps().permitted, CAP_FULL_SET);
    assert_eq!(out.creds.caps().effective, 0);
    let c = Creds::sandbox(1000, 1000, BIND).unwrap();
    let out = c.exec(plain(), true, false);
    assert_eq!(out.creds.caps(), c.caps());
    assert!(!out.secure);
    assert!(out.dumpable);
    let out = c.exec(ExecFile { file_uid: 2000, mode: 0o4755, ..plain() }, false, false);
    assert_eq!(out.creds.caps().ambient, 0);
    assert_eq!(out.creds.caps().permitted, 0);
}

#[test]
fn child_namespace_sets_are_visible_but_never_authority() {
    let root = Creds::root();
    assert_eq!(root.new_user_namespace(0), Err(Error::Invalid));
    let old = Creds::sandbox(1000, 1000, BIND).unwrap();
    let child = old.new_user_namespace(7).unwrap();
    assert_eq!(child.uids(), old.uids());
    assert_eq!(child.stored_caps(), old.stored_caps());
    assert_eq!(child.caps(), Caps::ROOT);
    for cap in 0..=CAP_LAST_CAP {
        assert!(!child.capable(cap));
    }
    assert_eq!(child.visible_id(0), OVERFLOW_ID);
    assert_eq!(child.visible_id(1000), OVERFLOW_ID);
    assert_eq!(child.new_user_namespace(8), Err(Error::Permission));
    assert_eq!(child.setuid(0), Err(Error::Invalid));
    assert_eq!(child.setgid(1000), Err(Error::Invalid));
    assert_eq!(child.setresuid(KEEP, 1000, KEEP), Err(Error::Invalid));
    assert_eq!(child.setregid(1000, KEEP), Err(Error::Invalid));
    assert_eq!(child.setgroups(vec![1000]), Err(Error::Permission));
    assert_eq!(child.setfsuid(0), (OVERFLOW_ID, child.clone()));
    assert_eq!(child.setfsgid(1000), (OVERFLOW_ID, child.clone()));
    assert_eq!(child.capset(0, BIND, BIND).unwrap().caps().permitted, BIND);
    assert_eq!(child.capset(0, BIND, BIND).unwrap().stored_caps(), old.stored_caps());
    assert_eq!(child.exec(ExecFile { mode: 0o4755, ..plain() }, false, false).creds.caps().permitted, 0);
}

#[test]
fn commit_resets_only_for_sensitive_ids_or_permitted_gain() {
    let root = Creds::root();
    assert!(root.commit_resets_dumpable(&root.setfsuid(1000).1));
    assert!(root.commit_resets_dumpable(&root.setfsgid(1000).1));
    assert!(root.commit_resets_dumpable(&root.setuid(1000).unwrap()));
    assert!(root.commit_resets_dumpable(&root.setgid(1000).unwrap()));
    assert!(!root.commit_resets_dumpable(&root.setresuid(1000, KEEP, KEEP).unwrap()));
    let c = root.capset(0, 0, 0).unwrap();
    assert!(!root.commit_resets_dumpable(&c));
    assert!(c.commit_resets_dumpable(&root));
    assert!(!root.commit_resets_dumpable(&root.new_user_namespace(1).unwrap()));
}

#[test]
fn dac_uses_fsids_groups_and_exact_capability_overrides() {
    let file = File { uid: 1000, gid: 2000, mode: 0o640, directory: false };
    assert!(user().may_access(file, Access::WRITE));
    let stranger = Creds::sandbox(3000, 3000, 0).unwrap();
    assert!(!stranger.may_access(file, Access::READ));
    let group = Creds::root().setgroups(vec![2000]).unwrap().setgid(3000).unwrap().setuid(3000).unwrap();
    assert!(group.may_access(file, Access::READ));
    assert!(!group.may_access(file, Access::WRITE));
    let root = Creds::root();
    assert!(root.may_access(file, Access::WRITE));
    assert!(!root.may_access(file, Access::EXECUTE));
    assert!(root.may_access(File { mode: 0o001, ..file }, Access::EXECUTE));
    assert!(root.may_access(File { directory: true, mode: 0, ..file }, Access::EXECUTE));
    let fs_owner = root.setfsuid(1000).1.capset(0, CAP_FULL_SET, 0).unwrap();
    assert_eq!(fs_owner.uids().effective, 0);
    assert!(fs_owner.may_access(file, Access::WRITE));
    let fs_group = root.setfsgid(2000).1.capset(0, CAP_FULL_SET, 0).unwrap();
    assert_eq!(fs_group.gids().effective, 0);
    assert!(fs_group.may_access(file, Access::READ));
    assert!(!fs_group.may_access(file, Access::WRITE));
    let read_search = root.capset(1 << CAP_DAC_READ_SEARCH, CAP_FULL_SET, 0).unwrap();
    assert!(read_search.may_access(file, Access::READ));
    assert!(!read_search.may_access(file, Access::WRITE));
    assert!(!read_search.may_access(File { mode: 0o010, ..file }, Access::EXECUTE));
    assert!(read_search.may_access(File { directory: true, mode: 0, ..file }, Access::EXECUTE));
    let c = root.setresuid(1000, 0, 0).unwrap();
    assert!(c.may_access(file, Access::READ));
    assert!(!c.may_access_real(File { uid: 2000, gid: 2000, mode: 0, ..file }, Access::READ));
    assert!(c.may_access_real(file, Access::WRITE));
    let c = root.capset(0, CAP_FULL_SET, 0).unwrap();
    assert!(!c.may_access(file, Access::READ));
    assert!(c.may_access_real(file, Access::READ));
    let c = root.set_securebits(SECBIT_NO_SETUID_FIXUP).unwrap().setuid(3000).unwrap();
    assert!(c.may_access(file, Access::READ));
    assert!(c.may_access_real(file, Access::READ));
    let child = root.new_user_namespace(1).unwrap();
    assert!(!child.may_access(file, Access::READ));
}

#[test]
fn ownership_sticky_chmod_chown_and_write_setid_rules() {
    let c = user();
    let file = File { uid: 1000, gid: 2000, mode: 0o6777, directory: false };
    assert_eq!(c.chmod(file, 0o2777), Ok(0o777));
    assert_eq!(c.chmod(File { gid: 1000, ..file }, 0o2777), Ok(0o2777));
    assert_eq!(c.chmod(File { uid: 2000, ..file }, 0o777), Err(Error::Permission));
    assert_eq!(Creds::root().chmod(file, 0o2777), Ok(0o2777));
    assert_eq!(c.may_chown(file, 2000, KEEP), Err(Error::Permission));
    assert_eq!(c.may_chown(file, 1000, 1000), Ok(()));
    assert_eq!(c.may_chown(file, KEEP, 2000), Ok(()));
    assert_eq!(c.may_chown(file, KEEP, 3000), Err(Error::Permission));
    assert_eq!(Creds::root().may_chown(file, 123, 456), Ok(()));
    let parent = File { uid: 2000, gid: 2000, mode: 0o1777, directory: true };
    assert!(!c.may_delete_sticky(parent, 3000));
    assert!(c.may_delete_sticky(parent, 1000));
    assert!(c.may_delete_sticky(File { uid: 1000, ..parent }, 3000));
    assert!(Creds::root().may_delete_sticky(parent, 3000));
    assert_eq!(c.mode_after_write(file), 0o777);
    assert_eq!(c.mode_after_write(File { mode: 0o6767, ..file }), 0o767);
    assert_eq!(c.mode_after_chown(File { mode: 0o2644, ..file }), 0o644);
    assert_eq!(c.mode_after_chown(File { mode: 0o2644, gid: 1000, ..file }), 0o2644);
    assert_eq!(Creds::root().mode_after_chown(File { mode: 0o2644, ..file }), 0o2644);
    assert_eq!(Creds::root().mode_after_chown(file), 0o777);
    assert_eq!(c.mode_after_chown(File { directory: true, ..file }), 0o6777);
    assert_eq!(Creds::root().mode_after_write(file), 0o6777);
}

#[test]
fn signal_permission_includes_saved_uid_and_session_cont() {
    let c = user();
    let root = Creds::root();
    assert!(!c.may_signal(&root, false, false));
    assert!(c.may_signal(&root, true, false));
    assert!(c.may_signal(&root, false, true));
    assert!(root.may_signal(&c, false, false));
    let target = root.setresuid(2000, 3000, 1000).unwrap();
    assert!(c.may_signal(&target, false, false));
    let target = root.setresuid(2000, 1000, 3000).unwrap();
    assert!(!c.may_signal(&target, false, false)); // target euid alone is not enough
    assert!(!root.new_user_namespace(1).unwrap().may_signal(&c, false, false));
}

#[test]
fn ptrace_thread_group_ids_dumpable_and_permitted_subset() {
    let root = Creds::root();
    let c = user();
    assert!(c.ptrace_may_access(&root, PtraceMode::Fs, true, false));
    assert!(!c.ptrace_may_access(&root, PtraceMode::Fs, false, true));
    assert!(c.ptrace_may_access(&c, PtraceMode::Fs, false, true));
    assert!(!c.ptrace_may_access(&c, PtraceMode::Fs, false, false));
    let target = Creds::sandbox(1000, 1000, BIND).unwrap();
    assert!(!c.ptrace_may_access(&target, PtraceMode::Fs, false, true));
    let caller = target.capset(0, BIND, BIND).unwrap();
    assert!(!caller.ptrace_may_access(&target, PtraceMode::Fs, false, true));
    assert!(caller.ptrace_may_access(&target, PtraceMode::Real, false, true));
    assert!(root.ptrace_may_access(&target, PtraceMode::Fs, false, false));
    let child = root.new_user_namespace(1).unwrap();
    assert!(!child.ptrace_may_access(&root, PtraceMode::Fs, false, true));
    let c = root.capset(0, CAP_FULL_SET, 0).unwrap();
    let different_saved = root.setresuid(KEEP, KEEP, 1000).unwrap();
    assert!(!c.ptrace_may_access(&different_saved, PtraceMode::Real, false, true));
    let different_gid = root.setresgid(KEEP, 1000, KEEP).unwrap();
    assert!(!c.ptrace_may_access(&different_gid, PtraceMode::Real, false, true));
    let fs_caller = root
        .set_securebits(SECBIT_NO_SETUID_FIXUP)
        .unwrap()
        .setuid(1000)
        .unwrap()
        .setgid(1000)
        .unwrap()
        .setfsuid(2000)
        .1
        .setfsgid(2000)
        .1
        .capset(0, 0, 0)
        .unwrap();
    let target = Creds::sandbox(2000, 2000, 0).unwrap();
    assert!(fs_caller.ptrace_may_access(&target, PtraceMode::Fs, false, true));
    assert!(!fs_caller.ptrace_may_access(&target, PtraceMode::Real, false, true));
}

#[test]
fn init_owner_strips_unauthorized_sgid() {
    let user = user();
    let parent = File { uid: 0, gid: 42, mode: 0o2777, directory: true };
    assert_eq!(user.init_owner(Some(parent), 0o2755, false), Owner { uid: 1000, gid: 42, mode: 0o755 });
    // vfs_prepare_mode strips SGID while group execute is still present,
    // then applies the umask (the VFS tests exercise that ordering).
    let owner = user.init_owner(Some(parent), 0o2775, false);
    assert_eq!(Owner { mode: owner.mode & !0o010, ..owner }, Owner { uid: 1000, gid: 42, mode: 0o765 });
    assert_eq!(user.init_owner(Some(parent), 0o2644, false), Owner { uid: 1000, gid: 42, mode: 0o2644 });
    assert_eq!(user.init_owner(Some(parent), 0o755, true), Owner { uid: 1000, gid: 42, mode: 0o2755 });
    assert_eq!(Creds::root().init_owner(Some(parent), 0o2755, false), Owner { uid: 0, gid: 42, mode: 0o2755 });
    let member = Creds::root().setgroups(vec![42]).unwrap().setgid(1000).unwrap().setuid(1000).unwrap();
    assert_eq!(member.init_owner(Some(parent), 0o2755, false), Owner { uid: 1000, gid: 42, mode: 0o2755 });
}

#[test]
fn exec_unmapped_owners_and_unsafe_capability_cutback() {
    let u = user();
    for mode in [0o755, 0o6755] {
        for (uid, gid) in [(KEEP, 0), (0, KEEP)] {
            let out = u.exec(ExecFile { file_uid: uid, file_gid: gid, mode, ..plain() }, false, false);
            assert_eq!(out.creds.uids(), u.uids());
            assert_eq!(out.creds.gids(), u.gids());
        }
    }
    let cap = 1 << CAP_SETUID;
    let c = Creds::root().capset(cap, cap, 0).unwrap();
    let out = c.exec(ExecFile { file_uid: 2000, mode: 0o4755, ..plain() }, false, true);
    assert_eq!(out.creds.uids().effective, 2000);
    assert_eq!(out.creds.caps().permitted, cap);
    assert_eq!(out.creds.caps().effective, 0);
    assert!(out.secure && !out.dumpable && out.clear_pdeathsig);
    for (real, effective, expected) in [(0, 1000, 0), (1000, 0, CAP_FULL_SET)] {
        let c = Creds::root().setresuid(real, effective, 0).unwrap();
        let out = c.exec(plain(), true, false);
        assert_eq!(out.creds.caps().effective, expected);
        assert!(!out.dumpable);
    }
}

#[test]
fn exec_gid_and_saved_fs_ids_and_dumpable() {
    let c = user();
    for (file, uids, gids) in [
        (
            ExecFile { file_gid: 2000, mode: 0o2755, ..plain() },
            Ids::all(1000),
            Ids { real: 1000, effective: 2000, saved: 2000, fs: 2000 },
        ),
        (
            ExecFile { file_uid: 2000, mode: 0o4755, ..plain() },
            Ids { real: 1000, effective: 2000, saved: 2000, fs: 2000 },
            Ids::all(1000),
        ),
    ] {
        let out = c.exec(file, false, false);
        assert_eq!(out.creds.uids(), uids);
        assert_eq!(out.creds.gids(), gids);
        assert!(out.secure && !out.dumpable && out.clear_pdeathsig);
        let unsafe_out = c.exec(file, false, true);
        assert_eq!(unsafe_out.creds.uids(), c.uids());
        assert_eq!(unsafe_out.creds.gids(), c.gids());
        assert!(unsafe_out.secure && unsafe_out.clear_pdeathsig);
        let child = c.new_user_namespace(9).unwrap();
        let out = child.exec(file, false, false);
        assert_eq!(out.creds.uids(), child.uids());
        assert_eq!(out.creds.gids(), child.gids());
    }
    let c = Creds::root().setresgid(1000, 2000, 2000).unwrap().setuid(1000).unwrap();
    let out = c.exec(plain(), true, false);
    assert_eq!(out.creds.gids(), Ids::all(1000));
    assert!(!out.dumpable && out.secure && out.clear_pdeathsig);
    let c = Creds::root().setfsuid(1000).1;
    assert!(!c.exec(plain(), false, false).dumpable);
    assert!(!user().exec(plain(), false, false).clear_pdeathsig);
    let c = Creds::root().capset(0, 0, 0).unwrap();
    assert!(c.exec(plain(), false, false).clear_pdeathsig); // gain without AT_SECURE
}

#[test]
fn access_masks_real_fsgid_and_ownership_components() {
    let c = user();
    let f = File { uid: 0, gid: 2000, mode: 0o644, directory: false };
    assert!(!c.may_access(f, Access::from_mask(6)));
    assert!(!c.may_access(f, Access::from_mask(5)));
    assert!(c.may_access(f, Access::from_mask(4)));
    let c = Creds::root().setgid(1000).unwrap().setfsgid(2000).1.setuid(1000).unwrap();
    let f = File { mode: 0o040, ..f };
    assert!(c.may_access(f, Access::READ));
    assert!(!c.may_access_real(f, Access::READ));
    assert_eq!(c.may_chown(f, f.uid, KEEP), Err(Error::Permission));
    assert_eq!(c.may_chown(f, KEEP, 2000), Err(Error::Permission));
    assert!(c.may_delete_sticky(File { directory: true, mode: 0o777, ..f }, 3));
    assert_eq!(c.new_user_namespace(1).unwrap().may_chown(f, 0, KEEP), Err(Error::Invalid));
    let root = Creds::root();
    assert!(root.may_access(File { mode: 0o010, ..f }, Access::EXECUTE));
    let empty = root.capset(0, 0, 0).unwrap();
    assert!(!empty.may_access_real(File { mode: 0, ..f }, Access::READ));
    assert_eq!(c.mode_after_write(File { gid: 2000, mode: 0o2640, ..f }), 0o2640);
    assert_eq!(c.mode_after_write(File { gid: 3000, mode: 0o2640, ..f }), 0o640);
}

#[test]
fn id_and_fs_capability_edges() {
    let c = Creds::root().setresuid(1000, 2000, 3000).unwrap();
    assert_eq!(c.setresuid(KEEP, 3000, KEEP).unwrap().uids().effective, 3000);
    assert_eq!(c.setfsuid(1000).1.uids().fs, 1000);
    assert_eq!(c.setfsuid(1000).1.caps(), c.caps());
    let root = Creds::root();
    assert!(!root.capable(64));
    let cap = 1 << CAP_SETUID;
    assert_eq!(root.capset(cap, cap, 0).unwrap().setgid(5), Err(Error::Permission));
    let c = root.setfsuid(1000).1;
    let reduced = c.capset(0, CAP_FULL_SET, 0).unwrap();
    assert_eq!(reduced.setfsuid(0).1.caps().effective, CAP_FS_SET);
    assert_eq!(root.capset(cap, CAP_FULL_SET, 0).unwrap().setresuid(1000, KEEP, KEEP).unwrap().caps().effective, cap);
    let c = root.setresuid(0, 1000, 0).unwrap();
    assert_eq!(c.setresuid(1000, 1000, 1000).unwrap().caps().permitted, 0);
    let c = root.setresuid(1000, 0, 1000).unwrap();
    assert_eq!(c.setresuid(1000, 1000, 1000).unwrap().caps().permitted, 0);
    let c = root.setfsuid(1000).1;
    assert!(c.commit_resets_dumpable(&c.setresuid(KEEP, 1000, KEEP).unwrap()));
    let c = root.setfsgid(1000).1;
    assert!(c.commit_resets_dumpable(&c.setresgid(KEEP, 1000, KEEP).unwrap()));
}

#[test]
fn distinct_signal_and_ptrace_ids() {
    let target = Creds::root().setresuid(1000, 2000, 3000).unwrap();
    for (r, e, allowed) in
        [(1000, 4000, true), (4000, 1000, true), (3000, 4000, true), (4000, 3000, true), (2000, 4000, false)]
    {
        let c = Creds::root().setresuid(r, e, 5000).unwrap();
        assert_eq!(c.may_signal(&target, false, false), allowed);
    }
    let base = Creds::root().setgid(1000).unwrap().setuid(1000).unwrap();
    for target in [
        Creds::root().setgid(1000).unwrap().setresuid(1000, 2000, 1000).unwrap(),
        Creds::root().setresgid(1000, 2000, 1000).unwrap().setuid(1000).unwrap(),
        Creds::root().setresgid(2000, 1000, 1000).unwrap().setuid(1000).unwrap(),
    ] {
        assert!(!base.ptrace_may_access(&target, PtraceMode::Real, false, true));
    }
    let caller = Creds::root().setresgid(1000, 2000, 3000).unwrap().setresuid(1000, 2000, 3000).unwrap();
    assert!(caller.ptrace_may_access(&base, PtraceMode::Real, false, true));
    assert!(!caller.ptrace_may_access(&base, PtraceMode::Fs, false, true));
    let child = base.new_user_namespace(4).unwrap();
    let dropped = child.capset(0, 0, 0).unwrap();
    assert!(dropped.ptrace_may_access(&child, PtraceMode::Fs, false, true)); // stored sets, same ns identity
}

#[test]
fn policy_helpers_and_errno_order() {
    let u = user();
    let other = Creds::sandbox(2000, 2000, 0).unwrap();
    assert!(u.may_renice(&u) && u.may_prlimit(&u));
    assert!(!u.may_renice(&other) && !u.may_prlimit(&other));
    assert!(Creds::root().may_renice(&other) && Creds::root().may_prlimit(&other));
    assert_eq!(u.may_send_ucred(1000, 1000, true), Ok(()));
    assert_eq!(u.may_send_ucred(0, 1000, true), Err(Error::Permission));
    assert_eq!(u.may_send_ucred(1000, 0, true), Err(Error::Permission));
    assert_eq!(u.drop_bounding(99), Err(Error::Permission));
    assert_eq!(Creds::root().drop_bounding(99), Err(Error::Invalid));
    assert_eq!(u.ambient_is_set(64), Err(Error::Invalid));
    assert_eq!(u.ambient_is_set(CAP_NET_RAW), Ok(false));
    let child = Creds::root().set_securebits(SECBIT_KEEP_CAPS).unwrap().new_user_namespace(1).unwrap();
    assert_eq!(child.securebits(), 0);
    assert_eq!(child.may_setgroups(), Err(Error::Permission));
    assert_eq!(child.may_send_ucred(0, 0, true), Err(Error::Invalid));
    assert!(Creds::root().may_fork(999, 0));
    assert!(!u.may_fork(1, 1));
    assert!(u.may_fork(0, 1));
}
