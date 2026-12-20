//! Trusted no-IOMMU VFIO descriptions. The hardware lease outlives both
//! the final descriptor and the final device VMA's TLB shootdown.
use crate::{
    linux::{
        errno, general,
        process::{self, AnonObj, KernelFile, Process},
    },
    mm::user_vm::{DeviceHandle, DeviceObject, DevicePage, MapLock, map_place},
    pci::passthrough::{self, Device, Lease},
    sched,
    sync::{SleepMutex, SpinLock},
    user::{CopyError, copy_cstr_from_user, copy_from_user, copy_to_user},
};
use alloc::{sync::Arc, vec};
use core::sync::atomic::Ordering;
use lumen_cred::{CAP_SYS_RAWIO, Creds};
use lumen_mm::{PhysFrame, paging::Cache};
use lumen_vfio::{
    Layout,
    abi::*,
    irq::{self, Request, SetIrqs},
};
use lumen_vfs::{AccessMode, VfsError};
use lumen_vm::{DeviceKind, Prot};

/// Serializes the sharer snapshot through VMA installation with credential
/// publication and the final child check through linkage into PROCS.
pub(crate) static MAPPING: SleepMutex<()> = SleepMutex::new(());

pub(crate) fn authorized(p: &Process, c: &Creds) -> bool {
    c.uids().effective == 0 && c.capable(CAP_SYS_RAWIO) && !p.sandboxed.load(Ordering::Acquire)
}

pub(crate) fn check() -> Result<(), u32> {
    let caller = process::try_current_thread().ok_or(errno::EPERM)?;
    let p = caller.process();
    if authorized(p, &p.creds()) { Ok(()) } else { Err(errno::EPERM) }
}

struct State {
    groups: usize,
    typed: bool,
    lease: Option<Arc<Lease>>,
}

struct Container {
    state: SpinLock<State>,
    selection: SleepMutex<()>,
    #[cfg(feature = "ktest")]
    selection_held: core::sync::atomic::AtomicBool,
}
impl Container {
    fn new() -> Self {
        Self {
            state: SpinLock::new(State { groups: 0, typed: false, lease: None }),
            selection: SleepMutex::new(()),
            #[cfg(feature = "ktest")]
            selection_held: core::sync::atomic::AtomicBool::new(false),
        }
    }
    fn block(&self) -> Result<Arc<Lease>, u32> {
        let state = self.state.lock();
        if !state.typed {
            return Err(errno::EINVAL);
        }
        let lease = state.lease.as_ref().filter(|b| b.valid()).ok_or(errno::EIO)?;
        Ok(lease.clone())
    }
    fn set(&self, kind: u64) -> Result<u64, u32> {
        // A second SET_IOMMU must observe the first selection after zeroing.
        let _selection = self.selection.lock();
        {
            let mut s = self.state.lock();
            if s.typed || s.groups == 0 {
                return Err(errno::EINVAL);
            }
            if kind != NOIOMMU {
                return Err(errno::ENODEV);
            }
            if let Some(lease) = &s.lease {
                if !lease.valid() {
                    return Err(errno::EIO);
                }
                s.typed = true;
                return Ok(0);
            }
        }
        // Zeroing can take many ticks. No spin lock spans it.
        let lease = Arc::new(Lease::take()?);
        // Probe the second selector's acquisition at the exact point the
        // block is held but the type is still unpublished. No timing race.
        #[cfg(feature = "ktest")]
        self.selection_held.store(self.selection.try_lock().is_none(), Ordering::Relaxed);
        let mut state = self.state.lock();
        if state.groups == 0 {
            return Err(errno::EINVAL);
        }
        state.lease = Some(lease);
        state.typed = true;
        Ok(0)
    }
    fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64, u32> {
        match cmd {
            API_VERSION => Ok(0),
            CHECK_EXTENSION => Ok(u64::from(arg == NOIOMMU)),
            SET_IOMMU => self.set(arg),
            DMA_INFO => {
                let (phys, len) = self.block()?.extent();
                put(arg, [phys as u32, (phys >> 32) as u32, len as u32, (len >> 32) as u32])
            }
            _ if !self.state.lock().typed => Err(errno::EINVAL),
            _ => Err(errno::ENOTTY),
        }
    }
}

// SAFETY: registration follows successful type selection. The immutable
// physical extent stays leased by this Arc even across the last detach.
// Quarantine permanently leaks the run and never invalidates existing pages.
unsafe impl DeviceObject for Lease {
    fn kind(&self) -> DeviceKind {
        DeviceKind::DmaBlock
    }
    fn len(&self) -> u64 {
        self.extent().1
    }
    fn page_at(&self, off: u64) -> Option<DevicePage> {
        let (base, len) = self.extent();
        if off >= len {
            return None;
        }
        Some(DevicePage { phys: PhysFrame::from_u64(base + off)?, cache: Cache::WriteBack, msix_shadow: false })
    }
}

// SAFETY: the claim owns the UC BARs and WB shadow frames permanently.
// Each VMA holds the session through shootdown. Only full memory pages
// with no conflicting aliases are returned. Dedicated table and PBA pages
// use the same shadow as positional I/O, including padding. Mixed BARs
// are excluded at admission and lookup, so only positional I/O can reach
// their exact shadow extents and live register windows.
unsafe impl DeviceObject for Device {
    fn kind(&self) -> DeviceKind {
        DeviceKind::Bar
    }
    fn len(&self) -> u64 {
        6 << SHIFT
    }
    fn page_at(&self, off: u64) -> Option<DevicePage> {
        let (phys, shadow) = self.page(off)?;
        Some(DevicePage { phys, msix_shadow: shadow, cache: if shadow { Cache::WriteBack } else { Cache::Uncached } })
    }
}

struct GroupState {
    attached: Option<Arc<Container>>,
    busy: bool,
}
impl GroupState {
    fn attach(&mut self, c: Arc<Container>) -> Result<(), u32> {
        if self.attached.is_some() {
            return Err(errno::EINVAL);
        }
        c.state.lock().groups += 1;
        self.attached = Some(c);
        Ok(())
    }
    fn detach(&mut self) -> Result<Arc<Container>, u32> {
        if self.busy {
            return Err(errno::EBUSY);
        }
        self.retire().ok_or(errno::EINVAL)
    }

    // Retire the group count under the group lock so a concurrent reattach
    // cannot inherit the previous type. The caller releases the reference
    // outside the lock because the last container reference can wipe DMA.
    fn retire(&mut self) -> Option<Arc<Container>> {
        let retired = self.attached.take()?;
        {
            let mut s = retired.state.lock();
            s.groups -= 1;
            if s.groups == 0 {
                s.typed = false;
            }
        }
        Some(retired)
    }
}

impl Drop for GroupState {
    fn drop(&mut self) {
        // Closing the group without UNSET_CONTAINER also detaches it.
        drop(self.retire());
    }
}

struct Group {
    // Drop the attachment before publishing the group as free.
    state: SpinLock<GroupState>,
    claim: passthrough::Group,
}

/// Only created while setting busy under the group lock. No detach or
/// second start can succeed until the release worker drops this token.
pub(crate) struct SessionToken(Arc<Group>);
impl SessionToken {
    pub(crate) fn claim(&self) -> &passthrough::Group {
        &self.0.claim
    }
}
impl Drop for SessionToken {
    fn drop(&mut self) {
        self.0.state.lock().busy = false;
    }
}

impl Group {
    fn ioctl(self: &Arc<Self>, cmd: u32, arg: u64) -> Result<u64, u32> {
        match cmd {
            GROUP_STATUS => {
                let [size, _] = header(arg, Request::GroupStatus)?;
                let attached = self.state.lock().attached.is_some();
                put(arg, [size, 1 | (u32::from(attached) << 1)])
            }
            SET_CONTAINER => {
                let mut raw = [0; 4];
                copy_from_user(&mut raw, arg).map_err(|_| errno::EFAULT)?;
                let other = process::current_io_file(i32::from_le_bytes(raw)).ok_or(errno::EBADF)?;
                if other.is_path() {
                    return Err(errno::EBADF);
                }
                let mut state = self.state.lock();
                if state.attached.is_some() {
                    return Err(errno::EINVAL);
                }
                let vfio = other.vfio().ok_or(errno::EBADFD)?;
                let Object::Container(c) = &vfio.0 else { return Err(errno::EBADFD) };
                state.attach(c.clone())?;
                Ok(0)
            }
            UNSET_CONTAINER => {
                let retired = self.state.lock().detach()?;
                drop(retired);
                Ok(0)
            }
            GET_DEVICE_FD => {
                let name = copy_cstr_from_user(arg, 12).map_err(|e| match e {
                    CopyError::TooLong => errno::ENODEV,
                    _ => errno::EFAULT,
                })?;
                let expected = alloc::format!("{}", self.claim.addr());
                if name != expected.as_bytes() {
                    return Err(errno::ENODEV);
                }
                {
                    let mut s = self.state.lock();
                    if s.busy {
                        return Err(errno::EBUSY);
                    }
                    s.attached.as_ref().ok_or(errno::EINVAL)?.block()?;
                    s.busy = true;
                }
                let token = SessionToken(self.clone());
                let slot = process::reserve_current_fd().map_err(VfsError::to_errno)?;
                let device = passthrough::Group::start(token)?;
                let opened =
                    KernelFile::vfio_device(File(Object::Device(Arc::new(device)))).map_err(VfsError::to_errno)?;
                Ok(slot.install(opened, true) as u64)
            }
            _ => Err(errno::ENOTTY),
        }
    }
}

enum Object {
    Container(Arc<Container>),
    Group(Arc<Group>),
    Device(Arc<Device>),
}

pub(crate) struct File(Object);
impl File {
    pub fn open(index: Option<usize>) -> Result<Self, VfsError> {
        check().map_err(|_| VfsError::Perm)?;
        Ok(Self(match index {
            None => Object::Container(Arc::new(Container::new())),
            Some(i) => Object::Group(Arc::new(Group {
                state: SpinLock::new(GroupState { attached: None, busy: false }),
                claim: passthrough::Group::open(i)?,
            })),
        }))
    }
    pub fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64, u32> {
        check()?;
        match &self.0 {
            Object::Container(c) => c.ioctl(cmd, arg),
            Object::Group(g) => g.ioctl(cmd, arg),
            Object::Device(d) => device_ioctl(d, cmd, arg),
        }
    }

    pub fn transfer(&self, off: u64, ptr: u64, len: u64, write: bool) -> Result<u64, u32> {
        check()?;
        let Object::Device(device) = &self.0 else { return Err(errno::EINVAL) };
        device.check_transfer(off, len, ptr)?;
        // Config transfers are bounded by the ECAM page, BAR transfers by 8.
        let mut bytes = vec![0; len as usize];
        if write {
            copy_from_user(&mut bytes, ptr).map_err(|_| errno::EFAULT)?;
        }
        device.transfer(off, &mut bytes, write, |out| copy_to_user(ptr, out).map_err(|_| errno::EFAULT))?;
        Ok(len)
    }

    pub fn mmap(&self, addr: u64, len: u64, prot: Prot, flags: u64, off: u64, mode: AccessMode) -> Result<u64, u32> {
        let _gate = MAPPING.lock();
        check()?;
        let space = sched::current_address_space().ok_or(errno::ENOMEM)?;
        if !process::vfio_sharers_authorized(&space) {
            return Err(errno::EPERM);
        }
        if mode != AccessMode::ReadWrite {
            return Err(errno::EACCES);
        }
        let (object, lock, device): (Arc<dyn DeviceObject>, MapLock, Option<&Device>) = match &self.0 {
            Object::Container(c) => {
                let lease = c.block()?;
                if off != 0
                    || flags != u64::from(general::MAP_SHARED)
                    || prot != (Prot::READ | Prot::WRITE)
                    || len != lease.len()
                {
                    return Err(errno::EINVAL);
                }
                (lease, MapLock::UNLIMITED, None)
            }
            Object::Device(d) => {
                let lock = crate::linux::syscall::bar_map_lock(flags)?;
                admit_bar_map(d.bars(), d.layout(), off, len, flags)?;
                (d.clone(), lock, Some(d))
            }
            _ => return Err(errno::EINVAL),
        };
        let handle = DeviceHandle::register(object).map_err(|e| e.to_errno())?;
        let mapped = space
            .mmap_device_with_limits(
                map_place(addr, flags),
                len,
                prot,
                &handle,
                off,
                process::current_process().vm_limits(),
                lock,
            )
            .map_err(|e| e.to_errno())?;
        if let Some(device) = device {
            device.record_bar_map();
        }
        Ok(mapped)
    }
}

/// After bar_map_lock validates shared flags and captures the limit, reject
/// MAP_HUGETLB, MAP_GROWSDOWN, invalid BAR indices, sub-page BARs, bad bounds
/// and unaligned offsets with EINVAL. Only then can a mixed BAR give ENODEV.
/// Memlock admission follows registration in mmap_device_with_limits.
fn admit_bar_map(
    bars: &[Option<lumen_pci::Bar>; 6],
    layout: Layout,
    off: u64,
    len: u64,
    flags: u64,
) -> Result<(), u32> {
    if flags & u64::from(general::MAP_HUGETLB | general::MAP_GROWSDOWN) != 0 {
        return Err(errno::EINVAL);
    }
    Region::access(bars, layout, off, len, true).map(|_| ()).map_err(|error| match error {
        AccessError::Invalid => errno::EINVAL,
        AccessError::Unmappable => errno::ENODEV,
    })
}

crate::ktest!(
    fn mixed_bar_mmap() {
        use crate::kassert_eq;
        use lumen_pci::Bar;
        let layout = lumen_vfio::AX211;
        let mut bars = [None; 6];
        bars[0] = Some(Bar::Memory { phys: 0x10000, size: 0x4000, is_64: true, prefetchable: false });
        let shared = u64::from(general::MAP_SHARED);
        kassert_eq!(Region::new(0, &bars, layout).ok_or("region")?.words(32), [32, 3, 0, 0, 0x4000, 0, 0, 0]);
        for (off, len) in [(0, 0x4000), (0, PAGE), (PAGE, PAGE), (2 * PAGE, PAGE), (3 * PAGE, PAGE)] {
            kassert_eq!(admit_bar_map(&bars, layout, off, len, shared), Err(errno::ENODEV));
            kassert_eq!(admit_bar_map(&bars, Layout::Dedicated, off, len, shared), Ok(()));
        }
        for (off, len) in [
            (0, 0),
            (1, PAGE),
            (PAGE, 0x4000),
            (0x4000, 1),
            (0, u64::MAX),
            (1 << SHIFT, PAGE),
            (7 << SHIFT, PAGE),
            (9 << SHIFT, PAGE),
        ] {
            kassert_eq!(admit_bar_map(&bars, layout, off, len, shared), Err(errno::EINVAL));
        }
        for flag in [general::MAP_GROWSDOWN, general::MAP_HUGETLB] {
            kassert_eq!(admit_bar_map(&bars, layout, 0, PAGE, shared | u64::from(flag)), Err(errno::EINVAL));
        }
        bars[0] = Some(Bar::Memory { phys: 0x10000, size: 256, is_64: false, prefetchable: false });
        kassert_eq!(admit_bar_map(&bars, layout, 0, 256, shared), Err(errno::EINVAL));
        Ok(())
    }
);

/// Copy only the fixed ABI prefix. Extensions stay untouched.
fn header<const N: usize>(ptr: u64, request: Request) -> Result<[u32; N], u32> {
    let mut raw = [[0; 4]; N];
    copy_from_user(raw.as_flattened_mut(), ptr).map_err(|_| errno::EFAULT)?;
    let words = raw.map(u32::from_le_bytes);
    if !request.accepts(words[0]) {
        return Err(errno::EINVAL);
    }
    Ok(words)
}
fn put<const N: usize>(ptr: u64, words: [u32; N]) -> Result<u64, u32> {
    copy_to_user(ptr, words.map(u32::to_le_bytes).as_flattened()).map_err(|_| errno::EFAULT)?;
    Ok(0)
}

fn get_info(arg: u64) -> Result<u64, u32> {
    let [size, ..] = header::<4>(arg, Request::Info)?;
    let words = info(size).map(u32::to_le_bytes);
    let bytes = words.as_flattened();
    copy_to_user(arg, &bytes[..bytes.len().min(size as usize)]).map_err(|_| errno::EFAULT)?;
    Ok(0)
}

fn device_ioctl(device: &Device, cmd: u32, arg: u64) -> Result<u64, u32> {
    match cmd {
        GET_INFO => get_info(arg),
        GET_REGION_INFO => {
            let [size, _, index, ..] = header::<8>(arg, Request::RegionInfo)?;
            put(arg, Region::new(index, device.bars(), device.layout()).ok_or(errno::EINVAL)?.words(size))
        }
        GET_IRQ_INFO => {
            let [size, _, index, _] = header(arg, Request::IrqInfo)?;
            put(arg, device.irq_info(size, index)?)
        }
        SET_IRQS => {
            let [argsz, flags, index, start, count] = header(arg, Request::SetIrqs)?;
            let request = SetIrqs { argsz, flags, index, start, count };
            let len = request.payload_len(device.irq_count(index)?).map_err(|_| errno::EINVAL)?;
            let mut bytes = [0; 4 * lumen_vfio::VECTORS];
            if len > 0 {
                copy_from_user(&mut bytes[..len], arg + u64::from(irq::SET_IRQS_HEADER_SIZE))
                    .map_err(|_| errno::EFAULT)?;
            }
            device.set_irqs(request, &bytes[..len], |fd| {
                let file = process::current_io_file(fd).ok_or(irq::Error::BadFd)?;
                if file.is_path() {
                    return Err(irq::Error::BadFd);
                }
                match file.anon() {
                    Some(AnonObj::EventFd(ev)) => Ok(ev.clone()),
                    _ => Err(irq::Error::Invalid),
                }
            })?;
            Ok(0)
        }
        RESET => Err(errno::EINVAL),
        _ => Err(errno::ENOTTY),
    }
}

crate::ktest!(
    fn container_and_group_state() {
        use crate::{kassert, kassert_eq};
        let c = Arc::new(Container::new());
        kassert_eq!(c.ioctl(API_VERSION, 0), Ok(0));
        kassert_eq!(c.ioctl(CHECK_EXTENSION, 8), Ok(1));
        kassert_eq!(c.ioctl(CHECK_EXTENSION, 1), Ok(0));
        kassert_eq!(c.ioctl(SET_IOMMU, 8), Err(errno::EINVAL));
        kassert_eq!(c.ioctl(DMA_INFO, 0), Err(errno::EINVAL));
        kassert_eq!(c.ioctl(0x3b70, 0), Err(errno::EINVAL));
        let mut group = GroupState { attached: None, busy: false };
        kassert_eq!(group.detach().err(), Some(errno::EINVAL));
        kassert_eq!(group.attach(c.clone()), Ok(()));
        kassert_eq!(group.attach(c.clone()), Err(errno::EINVAL));
        kassert_eq!(c.ioctl(SET_IOMMU, 1), Err(errno::ENODEV));
        // The saved ktest boot has no hardware. Model a successful selection
        // to exercise last-detach and the error paths without borrowing DMA.
        c.state.lock().typed = true;
        kassert_eq!(c.ioctl(SET_IOMMU, 8), Err(errno::EINVAL));
        kassert_eq!(c.ioctl(0x3b70, 0), Err(errno::ENOTTY));
        group.busy = true;
        kassert_eq!(group.detach().err(), Some(errno::EBUSY));
        kassert!(c.state.lock().typed);
        group.busy = false;
        let retired = group.detach().map_err(|_| "detach")?;
        kassert!(!c.state.lock().typed);
        kassert_eq!(c.state.lock().groups, 0);
        group.attach(c.clone()).map_err(|_| "reattach")?;
        drop(retired);
        kassert_eq!(c.state.lock().groups, 1);
        drop(group);
        kassert_eq!(c.state.lock().groups, 0);
        Ok(())
    }
);

crate::ktest!(
    fn ioctl_copy_prefix_and_faults() {
        use crate::kassert_eq;
        process::in_test_process(|_| {
            let at = process::KTEST_USER_VA + process::KTEST_USER_LEN - 16;
            put(at, [15, 0, 2, 0]).map_err(|_| "write header")?;
            kassert_eq!(header::<4>(at, Request::IrqInfo), Err(errno::EINVAL));
            put(at, [64, 0, 2, 0]).map_err(|_| "write extended header")?;
            kassert_eq!(header::<4>(at, Request::IrqInfo), Ok([64, 0, 2, 0]));
            kassert_eq!(header::<5>(at, Request::SetIrqs), Err(errno::EFAULT));
            kassert_eq!(put(at + 16, [1]), Err(errno::EFAULT));
            put(at, [24, 0, 0, 0]).map_err(|_| "info header")?;
            kassert_eq!(get_info(at), Err(errno::EFAULT));
            for size in [16, 17, 23, 24, 32] {
                put(at - 16, [size, u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX, u32::MAX])
                    .map_err(|_| "prefill")?;
                kassert_eq!(get_info(at - 16), Ok(0));
                let mut bytes = [0; 32];
                copy_from_user(&mut bytes, at - 16).map_err(|_| "info reply")?;
                let end = size.min(24) as usize;
                kassert_eq!(&bytes[..end], &info(size).map(u32::to_le_bytes).as_flattened()[..end]);
                kassert_eq!(&bytes[end..], &[255; 32][end..]);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn kernel_signal_saturates_and_reports_pollerr() {
        use crate::{kassert, kassert_eq};
        use lumen_vfs::{PollMask, Pollable};
        let event = crate::linux::evfd::EventFd::new(2, false);
        let poll = || event.poll(AccessMode::ReadWrite, None).0;
        event.signal(4);
        kassert_eq!(event.read_u64(true), Ok(6));
        event.signal(u64::MAX - 1);
        kassert!(!poll().contains(PollMask::ERR));
        event.signal(5);
        kassert_eq!(poll(), PollMask::IN | PollMask::ERR);
        kassert_eq!(event.read_u64(true), Ok(u64::MAX));
        kassert_eq!(poll(), PollMask::OUT);
        Ok(())
    }
);

crate::ktest!(
    fn caller_and_mapping_authority() {
        use crate::mm;
        use crate::net::sock::ktest_support::syscall;
        use crate::{kassert, kassert_eq};
        struct Shadow(PhysFrame);
        // SAFETY: the test owns a zeroed WB page until the final reference.
        unsafe impl DeviceObject for Shadow {
            fn len(&self) -> u64 {
                PAGE
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::Bar
            }
            fn page_at(&self, off: u64) -> Option<DevicePage> {
                (off == 0).then_some(DevicePage { phys: self.0, cache: Cache::WriteBack, msix_shadow: true })
            }
        }
        impl Drop for Shadow {
            fn drop(&mut self) {
                // SAFETY: VM references outlive every translation of this page.
                unsafe { mm::frame::free(self.0) }.expect("test frame");
            }
        }
        process::in_test_process(|_| {
            let p = process::current_process();
            let root = Creds::root();
            let reduced =
                root.capset(root.caps().effective & !(1 << 17), root.caps().permitted, 0).map_err(|_| "drop")?;
            kassert!(authorized(&p, &root));
            kassert!(!authorized(&p, &reduced));
            kassert!(!authorized(&p, &root.new_user_namespace(123).map_err(|_| "namespace")?));
            let file = File::open(None).map_err(|_| "open")?;
            let space = p.address_space().ok_or("missing mm")?;
            let object = Arc::new(Shadow(mm::frame::alloc_zeroed().ok_or("allocate shadow")?));
            let handle = DeviceHandle::register(object).map_err(|_| "register shadow")?;
            let va = space
                .mmap_device(lumen_vm::MapPlace::Hint(None), PAGE, Prot::READ, &handle, 0)
                .map_err(|_| "map shadow")?;
            kassert_eq!(mm::user_vm::ktest_any_leaf(&space, va)?.cache(), Some(Cache::WriteBack));
            kassert_eq!(p.update_creds(|_| Ok((reduced.clone(), ()))), Err(errno::EPERM));
            for (nr, arg) in [
                (general::__NR_setuid, 1000),
                (general::__NR_setfsuid, 1000),
                (general::__NR_unshare, general::CLONE_NEWUSER),
                (general::__NR_clone, general::CLONE_NEWUSER | general::SIGCHLD),
                (general::__NR_clone, general::CLONE_NEWUSER | general::CLONE_VM | general::SIGCHLD),
            ] {
                kassert_eq!(syscall(nr, [u64::from(arg), 0, 0, 0, 0, 0]), (-(errno::EPERM as i64)) as u64);
            }
            space.munmap(va, PAGE).map_err(|_| "unmap")?;
            p.update_creds(|_| Ok((reduced.clone(), ()))).map_err(|_| "drop after unmap")?;
            kassert_eq!(file.ioctl(API_VERSION, 0), Err(errno::EPERM));
            kassert_eq!(file.transfer(0, 0, 4, false), Err(errno::EPERM));
            kassert_eq!(file.transfer(0, 0, 4, true), Err(errno::EPERM));
            kassert_eq!(file.mmap(0, PAGE, Prot::READ, 1, 0, AccessMode::ReadWrite), Err(errno::EPERM));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn set_iommu_excludes_another_selector_until_publication() {
        passthrough::with_test_block(|| {
            let c = Arc::new(Container::new());
            let mut group = GroupState { attached: None, busy: false };
            group.attach(c.clone()).map_err(|_| "attach")?;
            crate::kassert_eq!(c.set(NOIOMMU), Ok(0));
            crate::kassert!(c.selection_held.load(Ordering::Relaxed));
            crate::kassert_eq!(c.set(NOIOMMU), Err(errno::EINVAL));
            Ok(())
        })
    }
);

crate::ktest!(
    fn dma_mapping_pins_and_reuse_zeroes_the_block() {
        use crate::net::sock::ktest_support::syscall;
        use crate::{kassert, kassert_eq};
        passthrough::with_test_block(|| {
            process::in_test_process(|_| {
                let group = |c: &Arc<Container>| {
                    let mut g = GroupState { attached: None, busy: false };
                    g.attach(c.clone()).map_err(|_| "attach")?;
                    Ok::<_, &'static str>(g)
                };
                let c = Arc::new(Container::new());
                let attached = group(&c)?;
                let other = Arc::new(Container::new());
                let _second = group(&other)?;
                // The synthetic description has the same counted file lifetime
                // as GET_DEVICE_FD. No boot device or devfs VFIO node is needed.
                let opened = KernelFile::vfio_device(File(Object::Container(c))).map_err(|_| "description")?;
                let fd = process::install_current_fd(opened, false).map_err(|_| "install")?;
                let ioctl = |cmd, arg| syscall(general::__NR_ioctl, [fd as u64, u64::from(cmd), arg, 0, 0, 0]);
                kassert_eq!(ioctl(SET_IOMMU, NOIOMMU), 0);
                kassert_eq!(ioctl(DMA_INFO, process::KTEST_USER_VA), 0);
                let mut buf = [0; 16];
                copy_from_user(&mut buf, process::KTEST_USER_VA).map_err(|_| "info")?;
                kassert_eq!(&buf[8..], &PAGE.to_le_bytes());
                let va = syscall(general::__NR_mmap, [0, PAGE, 3, 1, fd as u64, 0]);
                let space = sched::current_address_space().ok_or("mm")?;
                kassert!(space.has_device_mappings());
                kassert_eq!(
                    crate::mm::user_vm::ktest_any_leaf(&space, va)?.phys.as_u64(),
                    u64::from_le_bytes(buf[..8].try_into().unwrap())
                );
                put(va, [0xdeadbeef]).map_err(|_| "dirty DMA memory")?;
                drop(attached);
                // Exercise the fd-closing step independently of replacing the mm.
                process::finish_exec();
                kassert!(process::current_io_file(fd).is_none());
                kassert_eq!(other.set(NOIOMMU), Err(errno::EBUSY));
                space.munmap(va, PAGE).map_err(|_| "unmap block")?;
                kassert_eq!(other.set(NOIOMMU), Ok(0));
                let file = File(Object::Container(other));
                let next =
                    file.mmap(0, PAGE, Prot::READ | Prot::WRITE, 1, 0, AccessMode::ReadWrite).map_err(|_| "remap")?;
                copy_from_user(&mut buf, next).map_err(|_| "read reused block")?;
                kassert_eq!(buf, [0; 16]);
                Ok(())
            })?
        })
    }
);
