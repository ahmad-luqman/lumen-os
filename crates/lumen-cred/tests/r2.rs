use lumen_cred::*;
fn plain() -> ExecFile {
    ExecFile { file_uid: 0, file_gid: 0, mode: 0o755, nosuid: false, interpreter: None }
}
fn user() -> Creds {
    Creds::root().setgid(1000).unwrap().setuid(1000).unwrap()
}
fn only(cap: u32, gid: u32) -> Creds {
    let c = Creds::root().setgid(gid).unwrap().set_keepcaps(1).unwrap().setuid(1000).unwrap();
    c.capset(1 << cap, 1 << cap, 0).unwrap()
}
#[test]
fn exec_dumpable_uses_old_ids_and_sgid_needs_group_execute() {
    assert!(!Creds::root().setresuid(1000, 2000, 2000).unwrap().exec(plain(), false, false).dumpable);
    assert!(
        !Creds::root()
            .setresgid(1000, 2000, 2000)
            .unwrap()
            .setresuid(1000, 1000, 1000)
            .unwrap()
            .exec(plain(), false, false)
            .dumpable
    );
    assert_eq!(user().exec(ExecFile { mode: 0o2705, ..plain() }, false, false).creds.gids(), Ids::all(1000));
}
#[test]
fn fsuid_change_between_nonzero_ids_keeps_fs_caps() {
    let k = Creds::root().set_keepcaps(1).unwrap().setresuid(1000, 1000, 1000).unwrap();
    let k = k.capset((1 << CAP_DAC_OVERRIDE) | (1 << CAP_SETUID), k.caps().permitted, 0).unwrap();
    assert!(k.setfsuid(2000).1.capable(CAP_DAC_OVERRIDE));
}
#[test]
fn policy_helpers_distinguish_each_id() {
    let r0 = Creds::root().setresuid(0, 1000, 0).unwrap();
    assert!(!r0.capable(CAP_SYS_RESOURCE) && r0.may_fork(1, 1));
    for cap in [CAP_SYS_RESOURCE, CAP_SYS_ADMIN] {
        assert!(only(cap, 1000).may_fork(1, 1));
    }
    let mixed = Creds::root().setresgid(1000, 2000, 2000).unwrap().setresuid(1000, 2000, 2000).unwrap();
    assert!(mixed.may_renice(&Creds::root().setresuid(2000, 3000, 3000).unwrap()));
    assert!(mixed.may_renice(&Creds::root().setresuid(3000, 2000, 2000).unwrap()));
    assert!(!mixed.may_renice(&user()));
    assert!(mixed.may_prlimit(&user()));
    assert_eq!(only(CAP_SETUID, 1000).may_send_ucred(0, 1000, true), Ok(()));
    assert_eq!(only(CAP_SETUID, 1000).may_send_ucred(1000, 0, true), Err(Error::Permission));
    assert_eq!(only(CAP_SETGID, 1000).may_send_ucred(1000, 0, true), Ok(()));
    let fs = Creds::root().setfsuid(1000).1.setfsgid(1000).1;
    let f = File { uid: 1000, gid: 0, mode: 0o644, directory: false };
    assert!(fs.owner_or_capable(f));
    assert_eq!(
        fs.init_owner(Some(File { uid: 0, gid: 0, mode: 0o755, directory: true }), 0o644, false),
        Owner { uid: 1000, gid: 1000, mode: 0o644 }
    );
    assert_eq!(user().mode_after_write(File { uid: 0, gid: 1000, mode: 0o2775, directory: false }), 0o775);
}

#[test]
fn real_root_without_caps_is_exempt_from_nproc() {
    assert!(Creds::root().capset(0, 0, 0).unwrap().may_fork(999, 0));
    assert!(!Creds::root().setresuid(1000, 0, 0).unwrap().capset(0, 0, 0).unwrap().may_fork(999, 0));
}

#[test]
fn ucred_invalid_ids_precede_permission_and_pid() {
    for c in [Creds::root(), user()] {
        assert_eq!(c.may_send_ucred(INVALID_ID, 0, false), Err(Error::Invalid));
        assert_eq!(c.may_send_ucred(0, INVALID_ID, false), Err(Error::Invalid));
    }
    assert_eq!(user().may_send_ucred(1000, 1000, false), Err(Error::Permission));
    assert_eq!(only(CAP_SYS_ADMIN, 1000).may_send_ucred(1000, 1000, false), Ok(()));
}

#[test]
fn interpreter_readability_and_secure_stack_limit() {
    let c = user();
    let interpreter = File { uid: 0, gid: 0, mode: 0o111, directory: false };
    assert!(c.exec(plain(), false, false).dumpable);
    assert!(!c.exec(ExecFile { interpreter: Some(interpreter), ..plain() }, false, false).dumpable);
    let secure = c.exec(ExecFile { mode: 0o4755, ..plain() }, false, false);
    assert_eq!(secure.stack_soft_limit(u64::MAX), 8 * 1024 * 1024);
    assert_eq!(secure.stack_soft_limit(4096), 4096);
    assert_eq!(c.exec(plain(), false, false).stack_soft_limit(u64::MAX), u64::MAX);
}

#[test]
fn namespace_identity_ignores_capability_changes() {
    let c = user().new_user_namespace(42).unwrap();
    assert_eq!(c.user_ns(), c.capset(0, 0, 0).unwrap().user_ns());
    assert_ne!(c.user_ns(), user().new_user_namespace(43).unwrap().user_ns());
}

#[test]
fn anonymous_inode_uses_fsids_without_parent() {
    let c = Creds::root().setfsuid(1234).1.setfsgid(4321).1;
    assert_eq!(c.init_owner(None, 0o777, false), Owner { uid: 1234, gid: 4321, mode: 0o777 });
}
