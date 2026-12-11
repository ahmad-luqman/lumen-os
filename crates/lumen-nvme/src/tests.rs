use super::*;

#[test]
fn ring_wrap_phase_and_completion_identity() {
    let mut r = Ring::default();
    assert_eq!(r.completion(7, 7), Ok(None));
    assert_eq!(r.completion(7 | (1 << 16), 8), Err(BadCompletion));
    assert_eq!(r.completion(7 | (1 << 16), 7), Ok(Some((0, 0))));
    assert_eq!(r.completion(7 | (1 << 16) | (2 << 25) | (129 << 17), 7), Ok(Some((2, 129))));
    for _ in 0..63 {
        r.submitted();
        r.completed();
    }
    assert_eq!((r.tail, r.head, r.phase), (63, 63, true));
    r.submitted();
    r.completed();
    assert_eq!((r.tail, r.head, r.phase), (0, 0, false));
    assert_eq!(r.completion(1 << 16, 0), Ok(None));
    assert_eq!(r.completion(0, 0), Ok(Some((0, 0))));
    for _ in 0..64 {
        r.submitted();
        r.completed();
    }
    assert!(r.phase);
}
#[test]
fn doorbells_honor_every_stride() {
    for stride in 0..16 {
        for q in 0..2 {
            for completion in [false, true] {
                assert_eq!(
                    doorbell(q, completion, stride),
                    0x1000 + (2 * q as usize + usize::from(completion)) * (4 << stride)
                );
            }
        }
    }
}
#[test]
fn command_allowlist_and_required_fields() {
    let commands = [
        Command::Identify(Identify::Namespace(13)),
        Command::Identify(Identify::Controller),
        Command::Identify(Identify::ActiveList),
        Command::NumberOfQueues,
        Command::CreateCq { vector: 7 },
        Command::CreateSq,
        Command::Read { nsid: 23, lba: 0x123456789abcdef0, blocks: 32 },
        Command::Write { nsid: 23, lba: 0x123456789abcdef0, blocks: 32 },
        Command::Flush { nsid: 23 },
    ];
    let opcodes = [6, 6, 6, 9, 5, 1, 2, 1, 0];
    for (i, c) in commands.into_iter().enumerate() {
        let w = c.encode(0xabcd, 0x123456789, 0x987654321).map(u32::from_le);
        assert_eq!(w[0], opcodes[i] | 0xabcd0000);
        assert_eq!(&w[6..10], &[0x23456789, 1, 0x87654321, 9]);
        assert_eq!(c.admin(), i < 6);
        match i {
            0 => {
                assert_eq!(w[1], 13);
                assert_eq!(w[10], 0);
            }
            1 | 2 => {
                assert_eq!(w[1], 0);
                assert_eq!(w[10], i as u32);
            }
            3 => {
                assert_eq!(w[10], 7);
                assert_eq!(w[11], 0);
            }
            4 => {
                assert_eq!(w[10], 63 << 16 | 1);
                assert_eq!(w[11], 7 << 16 | 3);
            }
            5 => {
                assert_eq!(w[10], 63 << 16 | 1);
                assert_eq!(w[11], 1 << 16 | 1);
            }
            6 | 7 => {
                assert_eq!(w[1], 23);
                assert_eq!(w[10], 0x9abcdef0);
                assert_eq!(w[11], 0x12345678);
                assert_eq!(w[12], 31);
            }
            8 => {
                assert_eq!(w[1], 23);
                assert_eq!(&w[10..], &[0; 6]);
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(ENABLE, 0x00460001);
}
#[test]
fn prps_cover_all_offsets_and_page_boundaries() {
    // Independent page walk: every byte range must reference exactly its covered pages.
    for offset in 0..PAGE {
        for len in [1, PAGE - offset, PAGE - offset + 1, 2 * PAGE - offset, 2 * PAGE - offset + 1, BOUNCE - offset] {
            let p = prps(0x100000, offset, len, 0x200000).unwrap();
            assert_eq!(p.first, 0x100000 + offset as u64);
            let last_page = (offset + len - 1) / PAGE;
            if last_page == 0 {
                assert_eq!(p.second, 0);
                assert_eq!(p.entries, 0);
            } else if last_page == 1 {
                assert_eq!(p.second, 0x101000);
                assert_eq!(p.entries, 0);
            } else {
                assert_eq!(p.second, 0x200000);
                assert_eq!(p.entries, last_page);
                for i in 0..last_page {
                    assert_eq!(u64::from_le(p.list[i]), 0x101000 + (i * PAGE) as u64);
                }
            }
        }
    }
    assert_eq!(prps(0x100000, BOUNCE - 1, 1, 0x200000).unwrap().first, 0x11ffff);
    for (base, off, len, list) in [
        (1, 0, 1, 4096),
        (4096, 0, 1, 1),
        (4096, 0, 0, 8192),
        (4096, BOUNCE, 1, 8192),
        (4096, usize::MAX, 2, 8192),
        (u64::MAX - 4095, 0, 1, 8192),
    ] {
        assert!(prps(base, off, len, list).is_none());
    }
}
#[test]
fn mdts_units_and_no_limit() {
    assert_eq!(transfer_limit(0), 128 * 1024);
    assert_eq!(transfer_limit(1), 8192);
    assert_eq!(transfer_limit(2), 16384);
    assert_eq!(transfer_limit(4), 65536);
    for mdts in 5..=255 {
        assert_eq!(transfer_limit(mdts), 128 * 1024);
    }
}
#[test]
fn identify_controller_fields_and_serial_trimming() {
    let mut b = [0; PAGE];
    b[4..24].fill(b' ');
    b[4..9].copy_from_slice(b"Ab 12");
    b[23] = 0;
    b[24..29].copy_from_slice(b"model");
    b[64..66].copy_from_slice(b"fw");
    b[77] = 2;
    b[516..520].copy_from_slice(&17u32.to_le_bytes());
    b[525] = 3;
    b[88..92].copy_from_slice(&123456u32.to_le_bytes());
    assert_eq!(
        controller(&b).unwrap(),
        Controller {
            serial: b"Ab 12",
            model: b"model",
            firmware: b"fw",
            mdts: 2,
            namespaces: 17,
            volatile_cache: true,
            rtd3e: 123456
        }
    );
    b[525] = 2;
    assert!(!controller(&b).unwrap().volatile_cache);
    assert!(controller(&b[..4095]).is_none());
}
#[test]
fn identify_namespace_formats_and_empty_namespace() {
    let mut b = [0; PAGE];
    b[..8].copy_from_slice(&1024u64.to_le_bytes());
    b[25] = 3;
    b[26] = 3;
    for (shift, metadata, supported) in [(9, 0u16, true), (12, 0, true), (9, 8, false), (10, 0, false), (32, 0, false)]
    {
        b[140..142].copy_from_slice(&metadata.to_le_bytes());
        b[142] = shift;
        let ns = namespace(&b).unwrap();
        assert_eq!(ns.sectors, 1024);
        assert_eq!(ns.metadata, metadata);
        assert_eq!(ns.supported(), supported);
    }
    b[142] = 9;
    b[..8].fill(0);
    assert!(!namespace(&b).unwrap().supported());
    b[26] = 4;
    assert!(namespace(&b).is_none());
    b[26] = 0x63;
    assert!(namespace(&b).is_none());
    assert!(namespace(&b[..4095]).is_none());
}
#[test]
fn version_and_namespace_fallback() {
    assert!(!supported_version(0xffff));
    assert!(supported_version(0x10000));
    assert!(!active_list_supported(0x100ff));
    assert!(active_list_supported(0x10100));
    assert!(active_list_supported(0x20000));
    assert_eq!(fallback_namespaces(0).count(), 0);
    assert_eq!(fallback_namespaces(2).count(), 2);
    assert_eq!(fallback_namespaces(u32::MAX).last(), Some(4));
    let mut b = [0; PAGE];
    for (i, id) in [2u32, 5, 9, 11, 17, 42].into_iter().enumerate() {
        b[i * 4..i * 4 + 4].copy_from_slice(&id.to_le_bytes());
    }
    assert_eq!(active_namespaces(&b), Some(([2, 5, 9, 11], 4, 2)));
    b[8..12].fill(0);
    assert_eq!(active_namespaces(&b), Some(([2, 5, 0, 0], 2, 0)));
    assert!(active_namespaces(&b[..4095]).is_none());
}
#[test]
fn writable_requires_a_whole_case_sensitive_nonempty_serial() {
    assert!(writable(Some("other,Ab12,last"), b"Ab12 \0 "));
    assert!(writable(Some("Ab 12"), b"Ab 12"));
    for value in [None, Some(""), Some(",,"), Some("ab12"), Some("Ab"), Some("Ab123"), Some(" Ab12"), Some("Ab12 ")] {
        assert!(!writable(value, b"Ab12"));
    }
    for serial in [b"".as_slice(), b" \0 "] {
        assert!(!writable(Some(",, "), serial));
    }
    assert!(!writable(Some("Ab12"), b" Ab12"));
}
#[test]
fn shutdown_deadline_default_units_and_cap() {
    assert_eq!(shutdown_ns(0), 1_000_000_000);
    assert_eq!(shutdown_ns(123), 123000);
    assert_eq!(shutdown_ns(u32::MAX), 10_000_000_000);
}

#[test]
fn ktest_guards_require_both_pci_id_and_serial() {
    for (role, serial, other) in
        [(KtestDisk::Writable, "lumen-ktest", "lumen-ktest-ro"), (KtestDisk::ReadOnly, "lumen-ktest-ro", "lumen-ktest")]
    {
        assert!(role.matches(0x1b36, 0x0010, serial));
        for (vendor, device) in [(0x1c5c, 0x1959), (0x1b36, 0x1959), (0x1c5c, 0x0010)] {
            assert!(!role.matches(vendor, device, serial));
        }
        for wrong in [other, "", "lumen-nvme0", "LUMEN-KTEST", "lumen-ktest-other"] {
            assert!(!role.matches(0x1b36, 0x0010, wrong));
        }
    }
}
