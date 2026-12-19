extern crate std;

use super::*;
use irq::*;

fn filter() -> ConfigFilter {
    filter_with_msi(0x80)
}

fn filter_with_msi(control: u16) -> ConfigFilter {
    let mut layout = [None; 6];
    layout[0] = Some(Bar::Memory { phys: 0x10000, size: 8192, prefetchable: false, is_64: false });
    layout[2] = Some(Bar::Memory { phys: 0x400000000, size: 0x200000, prefetchable: true, is_64: true });
    layout[5] = Some(Bar::Io { port: 0x8000, size: 256 });
    let caps = InterruptCaps::new(Some((0x40, control)), Some(0x70)).unwrap();
    ConfigFilter::new([0x10000, 0, 12, 4, 0, 0x8001], &layout, caps)
}

fn read(f: &mut ConfigFilter, at: u16, real: u32, irq: IrqState) -> u32 {
    let mut out = [0; 4];
    assert!(f.read(at, &mut out, irq, |offset| {
        assert_eq!(offset, at);
        real
    }));
    u32::from_le_bytes(out)
}

#[test]
fn filter_register_table() {
    let mut f = filter();
    let irq = IrqState::default();
    for at in [0, 8, 12, 0x28, 0x2c, 0x34, 0x38, 0x50, 0x74, 0x78, 0x80, 0x84, 0xa8, 0x100, 0xffc] {
        assert_eq!(read(&mut f, at, 0xabcd1234, irq), 0xabcd1234);
        assert_eq!(f.write(at, &[255; 4], 0), Ok(None));
    }
    assert_eq!(read(&mut f, 0x30, u32::MAX, irq), 0);
    assert_eq!(read(&mut f, 0x3c, 0x12345678, irq), 0x12340078);
    for at in [0x30, 0x3c, 0x40, 0x44, 0x48, 0x4c, 0x70] {
        assert_eq!(f.write(at, &[255; 4], 0), Ok(None))
    }
    assert_eq!(read(&mut f, 4, 0xdead0004, irq), 0xdead0406);
    assert_eq!(f.write(4, &[0], 0x507), Ok(Some(0x503)));
    assert_eq!(f.write(4, &[0; 4], 0x507), Ok(Some(0x503)));
    assert_eq!(f.write(4, &[255; 4], 0), Ok(Some(0xf9000406)));
    assert_eq!(f.write(6, &[255], 0x406), Ok(None));
    assert_eq!(f.write(7, &[0xff], 0x406), Ok(Some(0xf9000406)));
    assert_eq!(f.write(5, &[0], 0x406), Ok(None));
    assert_eq!(f.write(3, &[0, 4, 0, 0xff, 8, 0xff], 0), Ok(Some(0x08000406)));
    let mut bytes = [0; 5];
    assert!(f.read(3, &mut bytes, irq, |_| 0x12340000));
    assert_eq!(bytes, [0x12, 2, 4, 0x34, 0x12]);
    assert!(!f.read(4095, &mut [0; 2], irq, |_| panic!()));
    assert_eq!(f.write(4, &[255; 4096], 0), Ok(None));
}

#[test]
fn unreadable_command_cannot_enable_dma() {
    let mut f = filter();
    assert_eq!(f.write(7, &[0x80], u16::MAX), Err(UnreadableCommand));
    assert_eq!(f.write(4, &[4], u16::MAX), Err(UnreadableCommand));
    assert_eq!(f.write(5, &[0], u16::MAX), Ok(None));
    assert_eq!(f.write(7, &[0x80], 0), Ok(Some(0x80000402)));
    assert_eq!(f.write(4, &[255; 16], u16::MAX), Err(UnreadableCommand));
    assert_eq!(read(&mut f, 16, 0, IrqState::Off), 0x10000);
}

#[test]
fn interrupt_capabilities_fit_conventional_config() {
    for (control, last) in [(0, 0xf4), (0x80, 0xf0), (0x100, 0xec), (0x180, 0xe8)] {
        for bad in [0x3c, 0x41, last + 4, 0xfc] {
            assert!(InterruptCaps::new(Some((bad, control)), None).is_none());
        }
        let caps = InterruptCaps::new(Some((last, control)), None).unwrap();
        assert_eq!(caps.msi(), Some((last, control)));
        let mut f = ConfigFilter::new([0; 6], &[None; 6], caps);
        assert_eq!(read(&mut f, 0x100, 0x10001, IrqState::Off), 0x10001);
    }
    assert!(InterruptCaps::new(None, Some(0xf4)).is_some());
    for bad in [0x3c, 0x41, 0xf8, 0xfc] {
        assert!(InterruptCaps::new(None, Some(bad)).is_none());
    }
}

#[test]
fn bar_sizing_is_one_shot_and_never_writes_hardware() {
    let mut f = filter();
    let get = |f: &mut ConfigFilter, at| read(f, at, 0xdeadbeef, IrqState::default());
    assert_eq!(f.write(0xf, &[255; 5], 0), Ok(None));
    assert_eq!(get(&mut f, 16), 0xffffe000);
    assert_eq!(get(&mut f, 16), 0x10000);
    assert_eq!(f.write(16, &[0; 4], 0), Ok(None));
    assert_eq!(get(&mut f, 16), 0x10000);
    assert_eq!(f.write(24, &[255; 8], 0), Ok(None));
    assert_eq!(get(&mut f, 24), 0xffe0000c);
    assert_eq!(get(&mut f, 24), 12);
    assert_eq!(get(&mut f, 28), 0xffffffff);
    assert_eq!(get(&mut f, 28), 4);
    assert_eq!(get(&mut f, 0x24), 0x8001);
    assert_eq!(f.write(0x24, &[255; 4], 0), Ok(None));
    assert_eq!(get(&mut f, 0x24), 0xffffff01);
    assert_eq!(get(&mut f, 0x24), 0x8001);
    assert_eq!(f.write(16, &[255; 4], 0), Ok(None));
    let mut byte = [0];
    assert!(f.read(17, &mut byte, IrqState::Off, |_| 0));
    assert_eq!(byte, [0xe0]);
    assert_eq!(get(&mut f, 16), 0x10000);
    f.write(16, &[255; 8], 0).unwrap();
    f.write(17, &[0], 0).unwrap();
    assert_eq!(get(&mut f, 16), 0x10000);
    assert_eq!(get(&mut f, 20), 0);
    // Above 4 GiB the upper sizing mask can itself have zero bits.
    let mut bars = [None; 6];
    bars[0] = Some(Bar::Memory { phys: 0x400000000, size: 0x200000000, prefetchable: true, is_64: true });
    let mut large = ConfigFilter::new([12, 4, 0, 0, 0, 0], &bars, InterruptCaps::new(None, None).unwrap());
    assert_eq!(large.write(16, &[255; 8], 0), Ok(None));
    assert_eq!(get(&mut large, 20), 0xfffffffe);
    assert_eq!(get(&mut large, 20), 4);
}

#[test]
fn irq_fields_follow_bindings() {
    let mut f = filter();
    let off = IrqState::default();
    let on = IrqState::Msi(msix::Message { address: 0x12345678_fee00000, data: 0xabcd });
    assert_eq!(read(&mut f, 0x40, 0x8f0005, off), 0x800005);
    assert_eq!(read(&mut f, 0x40, 0x8e0005, on), 0x810005);
    assert_eq!(read(&mut f, 0x44, 123, off), 0);
    assert_eq!(read(&mut f, 0x44, 123, on), 0xfee00000);
    let payload = |header, upper, state| {
        let mut f = filter_with_msi((header >> 16) as u16);
        let mut bytes = [0; 8];
        assert!(f.read(0x48, &mut bytes, state, |at| match at {
            0x40 => header,
            0x48 => upper,
            0x4c => 0x12340012,
            _ => panic!(),
        }));
        u64::from_le_bytes(bytes)
    };
    assert_eq!(payload(0x800005, 0, on), 0x1234abcd_12345678);
    let low = IrqState::Msi(msix::Message { address: 0xfee00000, data: 0xbb });
    assert_eq!(payload(0x800005, 0, low), 0x123400bb_00000000);
    assert_eq!(payload(5, 0x00800011, on), 0x12340012_0080abcd);
    assert_eq!(read(&mut f, 0x70, 0xc0400011, off), 0x70011);
    assert_eq!(read(&mut f, 0x70, 0xc0400011, on), 0x70011);
    let x = IrqState::MsiX { function_mask: true };
    assert_eq!(read(&mut f, 0x40, 0x8f0005, x), 0x800005);
    assert_eq!(read(&mut f, 0x70, 0x30011, x), 0xc0030011);
    assert_eq!(read(&mut f, 0x70, 0x40030011, IrqState::MsiX { function_mask: false }), 0x80030011);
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

fn fds(values: &[i32]) -> std::vec::Vec<u8> {
    values.iter().flat_map(|fd| fd.to_le_bytes()).collect()
}

const BIND: SetIrqs = SetIrqs { argsz: 32, flags: TRIGGER | DATA_EVENTFD, index: 2, start: 2, count: 3 };
const OFF: SetIrqs = SetIrqs { argsz: 20, flags: TRIGGER | DATA_NONE, index: 2, start: 0, count: 0 };

#[test]
fn irq_validation_edges() {
    for r in [
        SetIrqs { argsz: 31, ..BIND },
        SetIrqs { count: u32::MAX, ..BIND },
        SetIrqs { start: u32::MAX, ..BIND },
        SetIrqs { start: 6, ..BIND },
        SetIrqs { index: 1, ..BIND },
        SetIrqs { index: 3, ..BIND },
        SetIrqs { start: 0, count: 0, ..BIND },
        SetIrqs { flags: TRIGGER, ..BIND },
        SetIrqs { flags: DATA_EVENTFD, ..BIND },
        SetIrqs { flags: BIND.flags | MASK, ..BIND },
        SetIrqs { flags: BIND.flags | 64, ..BIND },
        SetIrqs { flags: BIND.flags | DATA_NONE, ..BIND },
        SetIrqs { flags: TRIGGER | DATA_BOOL, ..BIND },
        SetIrqs { flags: TRIGGER | DATA_NONE, ..BIND },
        OFF,
    ] {
        assert_eq!(r.prepare(8, None, &fds(&[0; 8]), Ok), Err(Error::Invalid))
    }
    assert_eq!((MSI, MSIX), (1, 2));
    assert_eq!((DATA_NONE, DATA_BOOL, DATA_EVENTFD, MASK, UNMASK, TRIGGER), (1, 2, 4, 8, 16, 32));
    for index in [1, 2] {
        for action in [MASK, UNMASK] {
            let request = SetIrqs { index, flags: action | DATA_NONE, ..OFF };
            assert_eq!(request.prepare(8, None, &[], Ok), Err(Error::NotTy));
        }
    }
    for (n, start) in [(4, 4), (65, 8)] {
        let request = SetIrqs { start, count: 1, ..BIND };
        assert_eq!(request.prepare(n, None, &fds(&[3]), Ok), Err(Error::Invalid));
    }
    assert_eq!(BIND.prepare(8, None, &fds(&[0; 2]), Ok), Err(Error::Fault));
    let active = SetIrqs { start: 5, ..BIND }.prepare(65, None, &fds(&[0; 3]), Ok).unwrap().unwrap().into_active();
    assert_eq!((active.index(), active.size()), (2, 8));
    for req in [SetIrqs { argsz: 19, ..OFF }, SetIrqs { index: 1, ..OFF }] {
        assert_eq!(req.prepare(8, Some(active.clone()), &[], Ok), Err(Error::Invalid));
    }
    assert_eq!(SetIrqs { start: 4, ..OFF }.prepare(4, Some(active.clone()), &[], Ok), Err(Error::Invalid));
    assert_eq!(SetIrqs { start: 8, ..OFF }.prepare(8, Some(active.clone()), &[], Ok), Err(Error::Invalid));
    assert_eq!(SetIrqs { start: 8, ..OFF }.prepare(65, Some(active.clone()), &[], Ok), Err(Error::Invalid));
    assert_eq!(SetIrqs { start: 7, ..OFF }.prepare(8, Some(active.clone()), &[], Ok), Ok(None));
}

#[test]
fn irq_payload_follows_header_and_precedes_dispatch() {
    let two = SetIrqs { flags: MASK | DATA_BOOL, argsz: 22, count: 2, ..BIND };
    assert_eq!(two.prepare(8, None, &[0], Ok), Err(Error::Fault));
    assert_eq!(two.prepare(8, None, &[0; 2], Ok), Err(Error::NotTy));
    let empty = SetIrqs { argsz: 20, count: 0, ..BIND };
    let a = empty.prepare(8, None, &[], Ok).unwrap().unwrap().into_active();
    assert_eq!((a.index(), a.size()), (2, 2));
    assert_eq!(a.bindings(), &[None; 8]);
    let one = SetIrqs { argsz: 24, count: 1, ..BIND };
    for r in [one, SetIrqs { index: 1, start: 0, ..one }] {
        assert_eq!(r.prepare(8, Some(a.clone()), &[0; 3], Ok), Err(Error::Fault));
        assert_eq!(r.prepare(8, Some(a.clone()), &[0; 4], Ok), Err(Error::Invalid));
    }
    for action in [MASK, UNMASK] {
        for (data, bytes) in [(DATA_EVENTFD, 4), (DATA_BOOL, 1)] {
            let r = SetIrqs { flags: action | data, argsz: 20 + bytes, ..one };
            assert_eq!(SetIrqs { argsz: 20, ..r }.prepare(8, None, &[], Ok), Err(Error::Invalid));
            assert_eq!(SetIrqs { argsz: 20, ..r }.prepare(8, None, &[0; 4], Ok), Err(Error::Invalid));
            assert_eq!(r.prepare(8, None, &[], Ok), Err(Error::Fault));
            assert_eq!(r.prepare(8, None, &[0; 4], Ok), Err(Error::NotTy));
        }
    }
}

#[test]
fn msi_binds_fd_zero_and_only_vector_zero() {
    let r = SetIrqs { argsz: 24, count: 1, start: 0, index: 1, ..BIND };
    let zero = 0i32.to_le_bytes();
    assert_eq!(r.prepare(0, None, &zero, Ok), Err(Error::Invalid));
    assert_eq!(SetIrqs { start: 1, ..r }.prepare(4, None, &zero, Ok), Err(Error::Invalid));
    let a = r.prepare(4, None, &zero, |fd| Ok(fd + 42)).unwrap().unwrap().into_active();
    assert_eq!((a.index(), a.size()), (1, 1));
    assert_eq!(a.bindings()[0], Some(42));
    let b = r.prepare(4, Some(a), &7i32.to_le_bytes(), Ok).unwrap().unwrap().into_active();
    assert_eq!(b.bindings()[0], Some(7));
}

#[test]
fn irq_holes_noresize_and_atomic_rebind() {
    let a = BIND.prepare(8, None, &fds(&[10, -1, 12]), Ok).unwrap().unwrap().into_active();
    assert_eq!(a.size(), 5);
    assert_eq!(a.bindings(), &[None, None, Some(10), None, Some(12), None, None, None]);
    let one = SetIrqs { start: 3, count: 1, ..BIND };
    let b = one.prepare(8, Some(a.clone()), &fds(&[11]), Ok).unwrap().unwrap().into_active();
    assert_eq!(&b.bindings()[2..5], &[Some(10), Some(11), Some(12)]);
    for fd in [-1, -2, i32::MIN] {
        assert_eq!(
            one.prepare(8, Some(b.clone()), &fds(&[fd]), |_| panic!()).map(|v| v.map(Prepared::into_active)),
            Ok(Some(a.clone()))
        );
    }
    let noop = SetIrqs { argsz: 20, count: 0, start: 7, ..one };
    assert_eq!(
        noop.prepare(8, Some(b.clone()), &[], |_| panic!()).map(|v| v.map(Prepared::into_active)),
        Ok(Some(b.clone()))
    );
    assert_eq!(SetIrqs { index: 1, start: 0, ..noop }.prepare(1, Some(b.clone()), &[], Ok), Err(Error::Invalid));
    assert_eq!(SetIrqs { start: 7, ..OFF }.prepare(8, Some(b.clone()), &[], Ok), Ok(None));
    for err in [Error::BadFd, Error::Invalid] {
        assert_eq!(
            BIND.prepare(8, Some(b.clone()), &fds(&[1, 2, 3]), |fd| if fd == 3 { Err(err) } else { Ok(fd) }),
            Err(err)
        );
        assert_eq!(&b.bindings()[2..5], &[Some(10), Some(11), Some(12)]);
    }
    let msi = SetIrqs { index: 1, start: 0, ..one };
    for r in [msi, SetIrqs { start: 5, ..one }] {
        assert_eq!(r.prepare(8, Some(b.clone()), &fds(&[1]), Ok), Err(Error::Invalid))
    }
    let off = OFF.prepare(8, Some(b), &[], Ok).unwrap().map(Prepared::into_active);
    assert_eq!(off, None);
    let larger = SetIrqs { start: 5, ..one }.prepare(8, off.clone(), &fds(&[2]), Ok).unwrap().unwrap().into_active();
    assert_eq!(larger.size(), 6);
    assert_eq!(msi.prepare(1, off, &fds(&[1]), Ok).unwrap().unwrap().active().size(), 1);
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
    let outcomes = [
        (12345, Release::Free),
        (1, Release::Quarantined("bus master")),
        (12, Release::Quarantined("interrupts")),
        (123, Release::Quarantined("FLR")),
        (1234, Release::Quarantined("BAR restore")),
        (12345, Release::Quarantined("command")),
    ];
    for (fail, (expected, outcome)) in outcomes.into_iter().enumerate() {
        let mut f = Fake { fail: fail as u8, order: 0 };
        let state = Release::run(&mut f);
        assert_eq!(f.order, expected);
        assert_eq!(state.keeps_block(), fail != 0);
        assert_eq!(state, outcome);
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
    assert_eq!(check(0, 0), Ok(true));
    assert_eq!(check(2, 0), Ok(false));
    assert_eq!(check(0, 1), Ok(false));
    for (num, ctrl) in [(u32::MAX, 0), (0, u32::MAX), (2, u32::MAX)] {
        assert_eq!(check(num, ctrl), Err(Quarantined("unreadable extended capability")));
    }
    assert!(no_vfs(|_| 0x10010001).is_err());
    assert!(no_vfs(|_| u32::MAX).is_err());
    assert!(no_vfs(|_| 0xfff10001).is_err());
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
    assert!(exclusive_pages(cap, &bars));
    cap.control += 1; // Entry 256 now aliases the PBA.
    assert!(!exclusive_pages(cap, &bars));
    cap.pba.bir = 1;
    assert!(!exclusive_pages(cap, &bars));
    bars[1] = Some(Bar::Memory { phys: 0x20000, size: 0x4000, prefetchable: false, is_64: false });
    assert!(exclusive_pages(cap, &bars));
    cap.table.offset = 0x3000;
    assert!(!exclusive_pages(cap, &bars));
}

#[test]
fn msix_pages_must_be_physically_exclusive() {
    let mut bars = [None; 6];
    let memory = |phys, size| Some(Bar::Memory { phys, size, prefetchable: false, is_64: false });
    bars[0] = memory(0x10000, 0x4000);
    bars[2] = bars[0];
    let mut cap = msix::Capability {
        offset: 0x40,
        control: 7,
        table: msix::Location { bir: 0, offset: 0 },
        pba: msix::Location { bir: 2, offset: 0 },
    };
    assert!(!exclusive_pages(cap, &bars));
    cap.table.offset = 0x2000;
    bars[2] = memory(0x12000, 4096);
    assert!(!exclusive_pages(cap, &bars));
    bars[2] = memory(0x14000, 4096);
    assert!(exclusive_pages(cap, &bars));
    for alias in [0x12f00, 0x14f00] {
        bars[4] = memory(alias, 256);
        assert!(!exclusive_pages(cap, &bars));
    }
    bars[4] = None;
    bars.swap(0, 2);
    cap.table.bir = 2;
    cap.pba.bir = 2;
    cap.pba.offset = 0x3000;
    assert!(exclusive_pages(cap, &bars));
    bars[0] = memory(0x12000, 4096);
    assert!(!exclusive_pages(cap, &bars));
}

#[test]
fn identity_header_and_overlapping_bar_policy() {
    let key = Selection::parse(0, "0000:00:05.0@1b36:0010").unwrap();
    let mut d = DeviceInfo {
        addr: key.addr,
        vendor: 0x1b36,
        device: 0x10,
        class: 1,
        subclass: 8,
        prog_if: 2,
        revision: 1,
        subsystem: (0, 0),
        bars: [None; 6],
        caps: lumen_pci::CapList::EMPTY,
        irq_pin: 0,
        buses: None,
    };
    assert_eq!(key.check(&d).unwrap().layout, Layout::Dedicated);
    assert_eq!(key.check(&DeviceInfo { subclass: 6, ..d }), Err("unvalidated class or layout"));
    struct Incomplete(PciAddr);
    impl lumen_pci::ConfigSpace for Incomplete {
        fn read(&mut self, addr: PciAddr, at: u16) -> u32 {
            if addr != self.0 {
                return u32::MAX;
            }
            match at {
                0 => 0x00101b36,
                4 => u32::from(lumen_pci::STATUS_CAP_LIST) << 16,
                0x34 => 0x20, // Points into the header.
                _ => 0,
            }
        }
        fn write(&mut self, _: PciAddr, _: u16, _: u32) {}
    }
    let mut incomplete = d;
    lumen_pci::enumerate(&mut Incomplete(d.addr), 0, 0..=0, |info| incomplete.caps = info.caps);
    assert_eq!(key.check(&incomplete), Err("incomplete capabilities"));
    assert_eq!(Selection { id: (0x1234, 0x10), ..key }.check(&d), Err("BDF or ID mismatch"));
    d.bars[0] = Some(Bar::Memory { phys: 0x10000, size: 0x8000, is_64: false, prefetchable: false });
    let cap = msix::Capability {
        offset: 0x40,
        control: 7,
        table: msix::Location { bir: 0, offset: 0x2000 },
        pba: msix::Location { bir: 0, offset: 0x3000 },
    };
    let check = |header| check_capabilities(Layout::Dedicated, header, 1 << 28, Ok(true), cap, &d.bars);
    assert_eq!(check(0), Ok(cap));
    assert_eq!(check(2), Err(Refused("not a type-0 header")));
    let mut other = DeviceInfo { addr: PciAddr::new(0, 0, 6, 0).unwrap(), ..d };
    other.bars[0] = Some(Bar::Memory { phys: 0x14000, size: 4096, is_64: false, prefetchable: false });
    assert_eq!(check_bars(&d, &[d, other], core::iter::empty()), Err("BAR overlaps another function"));
}

#[test]
// Measured QEMU 82576 layout from section 7.
fn igb_requires_the_validated_class_and_layout() {
    let key = Selection::parse(0, "0000:00:03.0@8086:10c9").unwrap();
    let d = DeviceInfo {
        addr: key.addr,
        vendor: 0x8086,
        device: 0x10c9,
        class: 2,
        subclass: 0,
        prog_if: 0,
        revision: 1,
        subsystem: (0, 0),
        bars: [
            Some(Bar::Memory { phys: 0x20000, size: 0x20000, is_64: false, prefetchable: false }),
            Some(Bar::Memory { phys: 0x40000, size: 0x20000, is_64: false, prefetchable: false }),
            Some(Bar::Io { port: 0x8000, size: 32 }),
            Some(Bar::Memory { phys: 0x60000, size: 0x4000, is_64: true, prefetchable: true }),
            None,
            None,
        ],
        caps: lumen_pci::CapList::EMPTY,
        irq_pin: 0,
        buses: None,
    };
    assert_eq!(key.check(&d).unwrap().layout, Layout::Dedicated);
    assert_eq!(key.check(&DeviceInfo { subclass: 1, ..d }), Err("unvalidated class or layout"));
    assert_eq!(key.check(&DeviceInfo { class: 4, ..d }), Err("unvalidated class or layout"));
    assert_eq!(key.check(&DeviceInfo { prog_if: 1, ..d }), Err("unvalidated class or layout"));
    let e1000e = DeviceInfo { device: 0x10d3, ..d };
    assert_eq!(key.check(&e1000e), Err("BDF or ID mismatch"));
    let other = Selection::parse(0, "0000:00:03.0@8086:10d3").unwrap();
    assert_eq!(other.check(&e1000e), Err("unvalidated model"));
    assert_eq!(check_bars(&d, &[d], core::iter::empty()), Ok(()));
    let cap = msix::Capability {
        offset: 0x70,
        control: 9,
        table: msix::Location { bir: 3, offset: 0 },
        pba: msix::Location { bir: 3, offset: 0x2000 },
    };
    let check = |bits, idle, cap| check_capabilities(Layout::Dedicated, 0, bits, Ok(idle), cap, &d.bars);
    assert_eq!(check(1 << 28, true, cap), Ok(cap));
    assert_eq!(check(0, true, cap), Err(Refused("no FLR")));
    assert_eq!(check(1 << 28, false, cap), Err(Refused("active VFs")));
    let overlap = msix::Capability { pba: cap.table, ..cap };
    assert_eq!(check(1 << 28, true, overlap), Err(Refused("invalid MSI-X pages")));
}

#[test]
fn bar_snapshot_must_match_enumeration() {
    let mut bars = [None; 6];
    bars[0] = Some(Bar::Memory { phys: 0x1_00010000, size: 0x8000, is_64: true, prefetchable: false });
    bars[2] = Some(Bar::Io { port: 0x80, size: 8 });
    let words = [0x10004, 1, 0x81, 0, 0, 0];
    assert_eq!(check_snapshot(Layout::Dedicated, &bars, &words), Ok(()));
    for (slot, value) in [(0, 0x1000c), (0, 0x18004), (0, 0x10000), (1, 0), (2, 0x89), (3, 0x1000), (5, u32::MAX)] {
        let mut changed = words;
        changed[slot] = value;
        assert!(matches!(check_snapshot(Layout::Dedicated, &bars, &changed), Err(Quarantined(_))));
    }
    bars[0] = Some(Bar::Memory { phys: 0x10000, size: 0x8000, is_64: false, prefetchable: false });
    for low in [0x10002, 0x10004, 0x10006, 0x10008] {
        assert_eq!(check_snapshot(Layout::Dedicated, &bars, &[low, 0, 0x81, 0, 0, 0]), Err(Quarantined("BAR changed")));
    }
}

#[test]
fn ax211_requires_exact_layout() {
    let key = Selection::parse(0, "0000:00:14.3@8086:7a70").unwrap();
    let memory = |size, is_64, prefetchable| Some(Bar::Memory { phys: 0x10000, size, is_64, prefetchable });
    let d = DeviceInfo {
        addr: key.addr,
        vendor: 0x8086,
        device: 0x7a70,
        class: 2,
        subclass: 0x80,
        prog_if: 0,
        revision: 0x11,
        subsystem: (0x8086, 0x94),
        bars: [memory(0x4000, true, false), None, None, None, None, None],
        caps: lumen_pci::CapList::EMPTY,
        irq_pin: 4,
        buses: None,
    };
    let layout = key.check(&d).unwrap().layout;
    assert!(matches!(layout, Layout::Mixed { bar: 0, live: &[(0x2800, 0x28c0)], .. }));
    for bad in [
        DeviceInfo { addr: PciAddr::new(0, 0, 20, 2).unwrap(), ..d },
        DeviceInfo { vendor: 0x8085, ..d },
        DeviceInfo { device: 0x7a71, ..d },
        DeviceInfo { class: 4, ..d },
        DeviceInfo { subclass: 0, ..d },
        DeviceInfo { prog_if: 1, ..d },
        DeviceInfo { revision: 0x10, ..d },
        DeviceInfo { subsystem: (0x8085, 0x94), ..d },
        DeviceInfo { subsystem: (0x8086, 0x95), ..d },
    ] {
        assert!(key.check(&bad).is_err());
    }
    for bar in [
        None,
        memory(0x8000, true, false),
        memory(0x4000, false, false),
        memory(0x4000, true, true),
        Some(Bar::Io { port: 0x1000, size: 32 }),
    ] {
        let mut bad = d;
        bad.bars[0] = bar;
        assert!(key.check(&bad).is_err());
    }
    let mut moved = d;
    moved.bars.swap(0, 2);
    assert!(key.check(&moved).is_err());
    for extra in [
        d.bars[0],
        Some(Bar::Io { port: 0x1000, size: 32 }),
        Some(Bar::Memory { phys: 0x20000, size: 4096, is_64: false, prefetchable: false }),
    ] {
        let mut bad = d;
        bad.bars[2] = extra;
        assert!(key.check(&bad).is_err());
    }
    let cap = msix::Capability {
        offset: 0x50,
        control: 15,
        table: msix::Location { bir: 0, offset: 0x2000 },
        pba: msix::Location { bir: 0, offset: 0x3000 },
    };
    let check = |bits, idle, cap| check_capabilities(layout, 0, bits, Ok(idle), cap, &d.bars);
    let flr = 1 << 28;
    assert_eq!(check(flr, true, cap), Ok(cap));
    assert_eq!(check(0, true, cap), Err(Refused("no FLR")));
    assert_eq!(check(flr, false, cap), Err(Refused("active VFs")));
    for bad in [
        msix::Capability { control: 7, ..cap },
        msix::Capability { control: 16, ..cap },
        msix::Capability { table: msix::Location { bir: 2, ..cap.table }, ..cap },
        msix::Capability { pba: msix::Location { bir: 2, ..cap.pba }, ..cap },
        msix::Capability { table: msix::Location { offset: 0x1000, ..cap.table }, ..cap },
        msix::Capability { pba: msix::Location { offset: 0, ..cap.pba }, ..cap },
    ] {
        assert_eq!(check(flr, true, bad), Err(Refused("unexpected MSI-X layout")));
    }
    let other = DeviceInfo { addr: PciAddr::new(0, 0, 5, 0).unwrap(), ..moved };
    assert_eq!(check_bars(&d, &[other], core::iter::empty()), Err("BAR overlaps another function"));
    assert_eq!(check_bars(&d, &[], [(0x13fff, 1)].into_iter()), Err("BAR overlaps boot memory"));
    assert_eq!(abi::Region::access(&d.bars, layout, 0, 0x4000, true), Err(abi::AccessError::Unmappable));
    assert_eq!(abi::Region::access(&d.bars, layout, 1, 4096, true), Err(abi::AccessError::Invalid));
    assert_eq!(abi::irq_count(MSIX, true, cap.table_size()), Some(8));
    assert_eq!(read(&mut filter(), 0x70, 0xf0011, IrqState::Off), 0x70011);

    // Start with all sixteen real entries live. Every guest message must
    // be programmed under a complete mask, even for an eight-vector bind.
    use core::cell::Cell;
    struct Table {
        cap: msix::Capability,
        masked: Cell<u16>,
        programmed: Cell<u16>,
    }
    impl MsixTable for Table {
        fn entry_count(&self) -> u16 {
            self.cap.table_size()
        }
        fn disable_msi(&self) -> bool {
            true
        }
        fn control(&self, _: bool, _: bool) -> bool {
            true
        }
        fn mask(&self, index: u16, masked: bool) -> bool {
            let bit = 1 << index;
            let old = self.masked.get();
            self.masked.set(if masked { old | bit } else { old & !bit });
            true
        }
        fn program_and_verify(&self, index: u16) -> bool {
            assert_eq!(self.masked.get(), 0xffff);
            self.programmed.set(self.programmed.get() | (1 << index));
            true
        }
    }
    let table = Table { cap, masked: Cell::new(0), programmed: Cell::new(0) };
    let bind = SetIrqs { argsz: 52, start: 0, count: 8, ..BIND };
    let next = bind.prepare(8, None, &fds(&[1; 8]), Ok).unwrap().unwrap();
    assert_eq!(enable_msix(&table, next.active()), Ok(()));
    assert_eq!(table.programmed.get(), 0x00ff);
    assert_eq!(table.masked.get(), 0xff00);
}
