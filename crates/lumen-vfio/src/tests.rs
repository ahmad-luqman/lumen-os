use super::*;
use irq::*;

fn filter() -> ConfigFilter {
    let mut layout = [None; 6];
    layout[0] = Some(Bar::Memory { phys: 0x10000, size: 8192, prefetchable: false, is_64: false });
    layout[2] = Some(Bar::Memory { phys: 0x400000000, size: 0x200000000, prefetchable: true, is_64: true });
    ConfigFilter::new([0x10000, 0, 12, 4, 0, 0], &layout, Some(0x40), Some(0x70))
}

fn read(f: &mut ConfigFilter, at: u16, real: u32, irq: IrqState) -> u32 {
    let mut out = [0; 4];
    assert!(f.read(at, &mut out, irq, |_| real));
    u32::from_le_bytes(out)
}

#[test]
fn filter_register_table() {
    let mut f = filter();
    let irq = IrqState::default();
    for at in [0, 8, 12, 0x28, 0x2c, 0x34, 0x38, 0x50, 0x74, 0x78, 0x80, 0x84, 0xa8, 0x100, 0xffc] {
        assert_eq!(read(&mut f, at, 0xabcd1234, irq), 0xabcd1234);
        assert_eq!(f.write(at, &[255; 4], 0), None);
    }
    assert_eq!(read(&mut f, 0x30, u32::MAX, irq), 0);
    assert_eq!(read(&mut f, 0x3c, 0x12345678, irq), 0x12340078);
    for at in [0x30, 0x3c, 0x40, 0x44, 0x48, 0x4c, 0x70] {
        assert_eq!(f.write(at, &[255; 4], 0), None)
    }
    assert_eq!(read(&mut f, 4, 0xdead0004, irq), 0xdead0406);
    assert_eq!(f.write(4, &[0; 4], 0x507), Some(0x503));
    assert_eq!(f.write(4, &[255; 4], 0), Some(0xf9000406));
    assert_eq!(f.write(6, &[255], 0x406), None);
    assert_eq!(f.write(7, &[0xff], 0x406), Some(0xf9000406));
    assert_eq!(f.write(5, &[0], 0x406), None);
    assert_eq!(f.write(3, &[0, 4, 0, 0xff, 8, 0xff], 0), Some(0x08000406));
    let mut bytes = [0; 5];
    assert!(f.read(3, &mut bytes, irq, |_| 0x12340000));
    assert_eq!(bytes, [0x12, 2, 4, 0x34, 0x12]);
    assert!(!f.read(4095, &mut [0; 2], irq, |_| panic!()));
    assert_eq!(f.write(4, &[255; 4096], 0), None);
}

#[test]
fn bar_sizing_is_one_shot_and_never_writes_hardware() {
    let mut f = filter();
    let get = |f: &mut ConfigFilter, at| read(f, at, 0xdeadbeef, IrqState::default());
    assert_eq!(f.write(0xf, &[255; 5], 0), None);
    assert_eq!(get(&mut f, 16), 0xffffe000);
    assert_eq!(get(&mut f, 16), 0x10000);
    assert_eq!(f.write(24, &[255; 8], 0), None);
    assert_eq!(get(&mut f, 24), 12);
    assert_eq!(get(&mut f, 28), 0xfffffffe);
    assert_eq!(get(&mut f, 28), 4);
    f.write(16, &[255; 8], 0);
    f.write(17, &[0], 0);
    assert_eq!(get(&mut f, 16), 0x10000);
    assert_eq!(get(&mut f, 20), 0);
}

#[test]
fn irq_fields_follow_bindings() {
    let mut f = filter();
    let off = IrqState::default();
    let on = IrqState { msi: Some(msix::Message { address: 0x12345678_fee00000, data: 0xaa }), ..off };
    assert_eq!(read(&mut f, 0x40, 0x8f0005, off), 0x800005);
    assert_eq!(read(&mut f, 0x40, 0x8e0005, on), 0x810005);
    assert_eq!(read(&mut f, 0x44, 123, off), 0);
    assert_eq!(read(&mut f, 0x44, 123, on), 0xfee00000);
    assert_eq!(read(&mut f, 0x48, 0x800000, on), 0x12345678);
    assert_eq!(read(&mut f, 0x4c, 0x800000, on), 0x8000aa);
    assert_eq!(read(&mut f, 0x48, 0, on), 0xaa);
    assert_eq!(read(&mut f, 0x4c, 0x12, on), 0x12);
    assert_eq!(read(&mut f, 0x70, 0xc0400011, off), 0x70011);
    let x = IrqState { msix_enabled: true, function_mask: true, ..off };
    assert_eq!(read(&mut f, 0x70, 0x30011, x), 0xc0030011);
}

#[test]
fn argsz_minimums_accept_extensions() {
    use Request::*;
    for (request, size) in [(GroupStatus, 8), (Info, 16), (RegionInfo, 32), (IrqInfo, 16), (SetIrqs, 20)] {
        assert!(!request.accepts(size - 1));
        assert!(request.accepts(size));
        assert!(request.accepts(u32::MAX));
    }
}

const BIND: SetIrqs = SetIrqs { argsz: 32, flags: TRIGGER | DATA_EVENTFD, index: MSIX, start: 2, count: 3 };
const OFF: SetIrqs = SetIrqs { argsz: 20, flags: TRIGGER | DATA_NONE, index: MSIX, start: 0, count: 0 };

#[test]
fn irq_validation_edges() {
    for r in [
        SetIrqs { argsz: 31, ..BIND },
        SetIrqs { count: u32::MAX, ..BIND },
        SetIrqs { start: u32::MAX, ..BIND },
        SetIrqs { start: 6, ..BIND },
        SetIrqs { index: MSI, ..BIND },
        SetIrqs { index: 3, ..BIND },
        SetIrqs { count: 0, ..BIND },
        SetIrqs { flags: TRIGGER, ..BIND },
        SetIrqs { flags: DATA_EVENTFD, ..BIND },
        SetIrqs { flags: BIND.flags | MASK, ..BIND },
        SetIrqs { flags: BIND.flags | 64, ..BIND },
        SetIrqs { flags: BIND.flags | DATA_NONE, ..BIND },
        SetIrqs { flags: TRIGGER | DATA_BOOL, ..BIND },
        SetIrqs { flags: TRIGGER | DATA_NONE, ..BIND },
        OFF,
    ] {
        assert_eq!(r.prepare(8, None, &[0; 8], Ok), Err(Error::Invalid))
    }
    for action in [MASK, UNMASK] {
        assert_eq!(SetIrqs { flags: action | DATA_NONE, ..OFF }.prepare(8, None, &[], Ok), Err(Error::NotTy));
    }
    assert_eq!(BIND.prepare(8, None, &[0; 2], Ok), Err(Error::Fault));
    let active = SetIrqs { start: 5, ..BIND }.prepare(65, None, &[0; 3], Ok).unwrap().unwrap();
    assert_eq!(active.size, 8);
    assert_eq!(SetIrqs { start: 8, ..OFF }.prepare(8, Some(&active), &[], Ok), Err(Error::Invalid));
    assert_eq!(SetIrqs { start: 7, ..OFF }.prepare(8, Some(&active), &[], Ok), Ok(None));
}

#[test]
fn irq_holes_noresize_and_atomic_rebind() {
    let a = BIND.prepare(8, None, &[10, -1, 12], Ok).unwrap().unwrap();
    assert_eq!(a.size, 5);
    assert_eq!(a.bindings, [None, None, Some(10), None, Some(12), None, None, None]);
    let one = SetIrqs { start: 3, count: 1, ..BIND };
    let b = one.prepare(8, Some(&a), &[11], Ok).unwrap().unwrap();
    assert_eq!(&b.bindings[2..5], &[Some(10), Some(11), Some(12)]);
    assert_eq!(one.prepare(8, Some(&b), &[-1], Ok), Ok(Some(a.clone())));
    assert_eq!(one.prepare(8, Some(&b), &[-2], Ok), Err(Error::BadFd));
    assert_eq!(SetIrqs { start: 7, ..OFF }.prepare(8, Some(&b), &[], Ok), Ok(None));
    for err in [Error::BadFd, Error::Invalid] {
        assert_eq!(BIND.prepare(8, Some(&b), &[1, 2, 3], |fd| if fd == 3 { Err(err) } else { Ok(fd) }), Err(err));
        assert_eq!(&b.bindings[2..5], &[Some(10), Some(11), Some(12)]);
    }
    let msi = SetIrqs { index: MSI, start: 0, ..one };
    for r in [msi, SetIrqs { start: 5, ..one }] {
        assert_eq!(r.prepare(8, Some(&b), &[1], Ok), Err(Error::Invalid))
    }
    let off = OFF.prepare(8, Some(&b), &[], Ok).unwrap();
    assert_eq!(off, None);
    let larger = SetIrqs { start: 5, ..one }.prepare(8, off.as_ref(), &[2], Ok).unwrap().unwrap();
    assert_eq!(larger.size, 6);
    assert_eq!(msi.prepare(1, off.as_ref(), &[1], Ok).unwrap().unwrap().size, 1);
}

#[test]
fn release_stops_at_each_failure_and_keeps_the_block() {
    struct Fake {
        fail: u8,
        order: u32,
    }
    impl Fake {
        fn record(&mut self, step: u8) -> bool {
            self.order = self.order * 10 + u32::from(step);
            step != self.fail
        }
    }
    impl Function for Fake {
        fn stop_dma(&mut self) -> bool {
            self.record(1)
        }
        fn disable_irqs(&mut self) -> bool {
            self.record(2)
        }
        fn flr(&mut self) -> bool {
            self.record(3)
        }
        fn restore_bars(&mut self) -> bool {
            self.record(4)
        }
        fn enable_memory(&mut self) -> bool {
            self.record(5)
        }
    }
    for (fail, expected) in [12345, 1, 12, 123, 1234, 12345].into_iter().enumerate() {
        let mut f = Fake { fail: fail as u8, order: 0 };
        let state = Release::run(&mut f);
        assert_eq!(f.order, expected);
        assert_eq!(state.keeps_block(), fail != 0);
        assert_eq!(matches!(state, Release::Quarantined(_)), fail != 0);
    }
}

#[test]
fn sriov_walk_is_bounded_and_checks_num_vfs() {
    let check = |num, ctrl| {
        no_vfs(|at| match at {
            0x100 => 0x20010001,
            0x200 => 0x10010,
            0x210 => num,
            0x208 => ctrl,
            _ => panic!(),
        })
    };
    assert!(check(0, 0));
    assert!(!check(2, 0));
    assert!(!check(0, 1));
    assert!(!no_vfs(|_| 0x10010001));
    assert!(!no_vfs(|_| u32::MAX));
    assert!(!no_vfs(|_| 0xfff10001));
}

#[test]
fn selection_requires_the_complete_address_and_model() {
    let key = Selection::parse(3, "abcd:ff:1f.7@1B36:0010").unwrap();
    assert_eq!(key.addr, PciAddr::new(0xabcd, 255, 31, 7).unwrap());
    assert_eq!(key.id, (0x1b36, 0x10));
    for s in ["abcd:ff:1f.7@1b36:10", "abcd:ff:1f.7@1b36:0010@", "abcd:ff:1f.7@1b36:0010 ", "abcd:ff:1f.7@1b36:00é"] {
        assert_eq!(Selection::parse(0, s), None);
    }
    assert_eq!(memory_mib(Some("18446744073709551616")), None);
    assert_eq!(memory_mib(Some("0128")), Some(128));
}

#[test]
fn the_whole_hardware_table_must_fit_even_when_only_eight_vectors_are_visible() {
    let mut bars = [None; 6];
    bars[0] = Some(Bar::Memory { phys: 0x10000, size: 0x4000, prefetchable: false, is_64: false });
    let mut cap = msix::Capability {
        offset: 0x50,
        control: 255,
        table: msix::Location { bir: 0, offset: 0x2000 },
        pba: msix::Location { bir: 0, offset: 0x3000 },
    };
    assert!(dedicated_pages(cap, &bars));
    cap.control += 1; // Entry 256 now aliases the PBA.
    assert!(!dedicated_pages(cap, &bars));
    cap.pba.bir = 1;
    assert!(!dedicated_pages(cap, &bars));
    bars[1] = Some(Bar::Memory { phys: 0x20000, size: 0x4000, prefetchable: false, is_64: false });
    assert!(dedicated_pages(cap, &bars));
    cap.table.offset = 0x3000;
    assert!(!dedicated_pages(cap, &bars));
}
