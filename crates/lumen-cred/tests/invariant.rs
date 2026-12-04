use lumen_cred::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn id(&mut self) -> u32 {
        [0, 1000, 2000, INVALID_ID][self.next() as usize % 4]
    }
}

fn check_sets(c: &Creds) {
    for caps in [c.caps(), c.stored_caps()] {
        assert_eq!(caps.effective & !caps.permitted, 0);
        assert_eq!(caps.ambient & !(caps.permitted & caps.inheritable), 0);
        assert_eq!(
            (caps.permitted | caps.effective | caps.inheritable | caps.ambient | caps.bounding) & !CAP_FULL_SET,
            0
        );
    }
    if c.user_ns() != UserNs::Initial {
        for cap in 0..=CAP_LAST_CAP {
            assert!(!c.capable(cap));
        }
    }
}

/// Fixed-seed sequences cover every credential transition. The invariants are
/// checked independently of the transition's implementation and include the
/// precise exec exceptions (root refill, ambient carry, and NNP cutback).
#[test]
fn capability_invariant_random_sequences() {
    let mut rng = Rng(0x0065_3651_dead_beef);
    let mut successes = [0usize; 19];
    let mut failures = [0usize; 19];
    for sequence in 0..2048 {
        let sandbox = sequence % 4 == 0;
        let grant = rng.next() & SANDBOX_CAPS;
        let mut c = if sandbox { Creds::sandbox(1000, 1000, grant).unwrap() } else { Creds::root() };
        let mut nnp = sandbox;
        for _ in 0..128 {
            let op = rng.next() as usize % successes.len();
            let cap = rng.next() as u32 % 44;
            let ids = [rng.id(), rng.id(), rng.id()];
            let old = c.clone();
            let caps = old.caps();
            let result = match op {
                0 => c.setuid(ids[0]),
                1 => c.setgid(ids[0]),
                2 => c.setreuid(ids[0], ids[1]),
                3 => c.setregid(ids[0], ids[1]),
                4 => c.setresuid(ids[0], ids[1], ids[2]),
                5 => c.setresgid(ids[0], ids[1], ids[2]),
                6 => Ok(c.setfsuid(ids[0]).1),
                7 => Ok(c.setfsgid(ids[0]).1),
                8 => {
                    let p = if rng.next() & 1 == 0 { rng.next() & caps.permitted } else { rng.next() & CAP_FULL_SET };
                    let e = rng.next() & p;
                    let i = rng.next() & (caps.inheritable | caps.bounding);
                    c.capset(e, p, i)
                }
                9 => c.drop_bounding(cap),
                10 => c.set_securebits(rng.next() as u32 & 0x1ff),
                11 => c.set_keepcaps(rng.next() as u32 % 3),
                12 => c.ambient(Ambient::Lower(cap)),
                13 => c.ambient(Ambient::Raise(cap)),
                14 => c.ambient(Ambient::Clear),
                15 => c.setgroups(vec![ids[0], ids[1]]),
                16 => c.new_user_namespace(sequence + 1, rng.next() & 7 == 0),
                17 => {
                    let f = Exec {
                        file_uid: ids[0],
                        file_gid: ids[1],
                        mode: rng.next() as u16 & 0o7777,
                        no_new_privs: nnp,
                        nosuid: rng.next() & 1 == 0,
                        shared_fs: rng.next() & 1 == 0,
                    };
                    Ok(c.exec(f).creds)
                }
                18 => {
                    nnp = true;
                    Ok(c.clone())
                }
                _ => unreachable!(),
            };
            match result {
                Err(_) => {
                    failures[op] += 1;
                    assert_eq!(c, old);
                }
                Ok(new) => {
                    successes[op] += 1;
                    check_sets(&new);
                    let after = new.caps();
                    if matches!(op, 0 | 2 | 4)
                        && old.securebits() & (SECBIT_NO_SETUID_FIXUP | SECBIT_KEEP_CAPS) == 0
                        && [old.uids().real, old.uids().effective, old.uids().saved].contains(&0)
                        && ![new.uids().real, new.uids().effective, new.uids().saved].contains(&0)
                    {
                        assert_eq!(new.stored_caps().permitted, 0);
                        assert_eq!(new.stored_caps().ambient, 0);
                    }
                    assert_eq!(new.stored_caps().bounding & !old.stored_caps().bounding, 0);
                    if op != 16 {
                        assert_eq!(after.bounding & !caps.bounding, 0);
                    }
                    assert_eq!(new.stored_caps().ambient & !old.stored_caps().ambient, 0);
                    if op != 16 {
                        assert_eq!(after.ambient & !caps.ambient, 0);
                        if op == 17
                            && !nnp
                            && new.user_ns() == UserNs::Initial
                            && (new.uids().real == 0 || new.uids().effective == 0)
                        {
                            // Exec gains can only come from root's B|I or old A.
                            assert_eq!(after.permitted & !(caps.bounding | caps.inheritable | caps.ambient), 0);
                        } else {
                            assert_eq!(after.permitted & !caps.permitted, 0, "op={op} nnp={nnp}");
                        }
                        if op == 8 {
                            let allowed = caps.inheritable
                                | if contains(caps.effective, CAP_SETPCAP) { caps.bounding } else { caps.permitted };
                            assert_eq!(after.inheritable & !allowed, 0);
                            assert_eq!(after.inheritable & !(caps.inheritable | caps.bounding), 0);
                        } else {
                            assert_eq!(after.inheritable & !caps.inheritable, 0);
                        }
                    }
                    if sandbox {
                        for cap in 0..=CAP_LAST_CAP {
                            if grant & (1 << cap) == 0 {
                                assert!(!new.capable(cap));
                            }
                        }
                        assert_eq!(new.stored_caps().permitted & !grant, 0);
                    }
                    c = new;
                }
            }
        }
    }
    for (op, success) in successes.into_iter().enumerate() {
        if op == 13 {
            assert_eq!(success, 0);
        } else {
            assert!(success > 0, "no successes for {op}");
        }
    }
    for op in [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 15, 16] {
        assert!(failures[op] > 0, "no refusals for {op}");
    }
}
