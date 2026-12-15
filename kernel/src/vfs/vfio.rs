//! Trusted no-IOMMU VFIO descriptions. The hardware lease outlives both
//! the final descriptor and the final device VMA's TLB shootdown.
use crate::{
    linux::{
        errno, general,
        process::{self, AnonObj, KernelFile, Process},
    },
    mm::user_vm::{DeviceHandle, DeviceObject, DevicePage, map_place},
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
    lease: Option<Lease>,
}

struct Container(SpinLock<State>);
impl Container {
    fn new() -> Self {
        Self(SpinLock::new(State { groups: 0, typed: false, lease: None }))
    }
    fn block(&self) -> Result<(u64, u64), u32> {
        let state = self.0.lock();
        if !state.typed {
            return Err(errno::EINVAL);
        }
        let lease = state.lease.as_ref().filter(|b| b.valid()).ok_or(errno::EIO)?;
        Ok(lease.extent())
    }
    fn set(&self, kind: u64) -> Result<u64, u32> {
        {
            let mut s = self.0.lock();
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
        let lease = Lease::take()?;
        let mut state = self.0.lock();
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
                let (phys, len) = self.block()?;
                put(arg, [phys as u32, (phys >> 32) as u32, len as u32, (len >> 32) as u32])
            }
            _ if !self.0.lock().typed => Err(errno::EINVAL),
            _ => Err(errno::ENOTTY),
        }
    }
}

// SAFETY: registration follows successful type selection. The immutable
// physical extent stays leased by this Arc even across the last detach.
// Quarantine permanently leaks the run and never invalidates existing pages.
unsafe impl DeviceObject for Container {
    fn kind(&self) -> DeviceKind {
        DeviceKind::DmaBlock
    }
    fn len(&self) -> u64 {
        self.0.lock().lease.as_ref().map_or(0, |l| l.extent().1)
    }
    fn page_at(&self, off: u64) -> Option<DevicePage> {
        let state = self.0.lock();
        let (base, len) = state.lease.as_ref()?.extent();
        if off >= len {
            return None;
        }
        Some(DevicePage { phys: PhysFrame::from_u64(base + off)?, cache: Cache::WriteBack })
    }
}

// SAFETY: the PCI claim owns all BAR and shadow frames permanently. Access
// excludes I/O, absent and sub-page BARs. Both aliases and positional I/O
// use the same substitution for every byte of every table and PBA page.
unsafe impl DeviceObject for Device {
    fn kind(&self) -> DeviceKind {
        DeviceKind::Bar
    }
    fn len(&self) -> u64 {
        6 << SHIFT
    }
    fn is_msix_shadow(&self, off: u64) -> bool {
        self.page(off).is_some_and(|(_, shadow)| shadow)
    }
    fn page_at(&self, off: u64) -> Option<DevicePage> {
        let (phys, shadow) = self.page(off)?;
        Some(DevicePage { phys, cache: if shadow { Cache::WriteBack } else { Cache::Uncached } })
    }
}

struct Attachment(Arc<Container>);
impl Drop for Attachment {
    fn drop(&mut self) {
        let mut s = self.0.0.lock();
        s.groups -= 1;
        if s.groups == 0 {
            s.typed = false;
        }
    }
}

struct GroupState {
    attached: Option<Attachment>,
    busy: bool,
}
impl GroupState {
    fn attach(&mut self, c: Arc<Container>) -> Result<(), u32> {
        if self.attached.is_some() {
            return Err(errno::EINVAL);
        }
        c.0.lock().groups += 1;
        self.attached = Some(Attachment(c));
        Ok(())
    }
    fn detach(&mut self) -> Result<(), u32> {
        if self.busy {
            return Err(errno::EBUSY);
        }
        // Retire the attachment under the same lock so a concurrent
        // reattach cannot inherit the previous type on last detach.
        drop(self.attached.take().ok_or(errno::EINVAL)?);
        Ok(())
    }
}

struct Group {
    // Drop the attachment before publishing the group as free.
    state: SpinLock<GroupState>,
    claim: passthrough::Group,
}

impl Group {
    fn ioctl(self: &Arc<Self>, file: &KernelFile, cmd: u32, arg: u64) -> Result<u64, u32> {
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
                let vfio = other.vfio().ok_or(errno::EBADFD)?;
                let Object::Container(c) = &vfio.0 else { return Err(errno::EBADFD) };
                self.state.lock().attach(c.clone())?;
                Ok(0)
            }
            UNSET_CONTAINER => {
                self.state.lock().detach()?;
                Ok(0)
            }
            GET_DEVICE_FD => {
                let name = copy_cstr_from_user(arg, 12).map_err(|e| match e {
                    CopyError::TooLong => errno::ENODEV,
                    _ => errno::EFAULT,
                })?;
                let expected = alloc::format!("{}", self.claim.addr());
                {
                    let mut s = self.state.lock();
                    if s.busy {
                        return Err(errno::EBUSY);
                    }
                    s.attached.as_ref().ok_or(errno::EINVAL)?.0.block()?;
                    if name != expected.as_bytes() {
                        return Err(errno::ENODEV);
                    }
                    s.busy = true;
                }
                let slot = process::reserve_current_fd().map_err(|e| {
                    self.state.lock().busy = false;
                    e.to_errno()
                })?;
                let group = self.clone();
                let device = self
                    .claim
                    .start(move || group.state.lock().busy = false)
                    .inspect_err(|_| self.state.lock().busy = false)?;
                let opened = file.vfio_device(File(Object::Device(Arc::new(device)))).map_err(VfsError::to_errno)?;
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
    pub fn ioctl(&self, file: &KernelFile, cmd: u32, arg: u64) -> Result<u64, u32> {
        match &self.0 {
            Object::Container(c) => c.ioctl(cmd, arg),
            Object::Group(g) => g.ioctl(file, cmd, arg),
            Object::Device(d) => device_ioctl(d, cmd, arg),
        }
    }

    pub fn transfer(&self, off: u64, ptr: u64, len: u64, write: bool) -> Result<u64, u32> {
        check()?;
        let Object::Device(device) = &self.0 else { return Err(errno::EINVAL) };
        Region::access(device.bars(), off, len, false).ok_or(errno::EINVAL)?;
        // Config transfers are bounded by the ECAM page, BAR transfers by 8.
        let mut bytes = vec![0; len as usize];
        if write {
            copy_from_user(&mut bytes, ptr).map_err(|_| errno::EFAULT)?;
        }
        device.transfer(off, &mut bytes, write)?;
        if !write {
            copy_to_user(ptr, &bytes).map_err(|_| errno::EFAULT)?;
        }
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
        let object: Arc<dyn DeviceObject> = match &self.0 {
            Object::Container(c) => {
                if off != 0
                    || flags != u64::from(general::MAP_SHARED)
                    || prot != (Prot::READ | Prot::WRITE)
                    || len != c.block()?.1
                {
                    return Err(errno::EINVAL);
                }
                c.clone()
            }
            Object::Device(d) => {
                if flags & u64::from(general::MAP_TYPE) != u64::from(general::MAP_SHARED)
                    || flags & u64::from(general::MAP_HUGETLB | general::MAP_GROWSDOWN) != 0
                    || Region::access(d.bars(), off, len, true).is_none()
                {
                    return Err(errno::EINVAL);
                }
                d.clone()
            }
            _ => return Err(errno::EINVAL),
        };
        let handle = DeviceHandle::register(object).map_err(|e| e.to_errno())?;
        space
            .mmap_device_with_limits(
                map_place(addr, flags),
                len,
                prot,
                &handle,
                off,
                process::current_process().vm_limits(),
            )
            .map_err(|e| e.to_errno())
    }
}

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

fn device_ioctl(device: &Device, cmd: u32, arg: u64) -> Result<u64, u32> {
    match cmd {
        GET_INFO => {
            let [size, ..] = header::<4>(arg, Request::Info)?;
            put(arg, info(size))
        }
        GET_REGION_INFO => {
            let [size, _, index, ..] = header::<8>(arg, Request::RegionInfo)?;
            put(arg, Region::new(index, device.bars()).ok_or(errno::EINVAL)?.words(size))
        }
        GET_IRQ_INFO => {
            let [size, _, index, _] = header(arg, Request::IrqInfo)?;
            put(arg, device.irq_info(size, index)?)
        }
        SET_IRQS => {
            let [argsz, flags, index, start, count] = header(arg, Request::SetIrqs)?;
            let request = SetIrqs { argsz, flags, index, start, count };
            let len = request.payload_len(device.irq_info(16, index)?[3]).map_err(|_| errno::EINVAL)?;
            let mut bytes = [0; 4 * lumen_vfio::VECTORS];
            if len > 0 {
                copy_from_user(&mut bytes[..len], arg + 20).map_err(|_| errno::EFAULT)?;
            }
            device.set_irqs(request, &bytes[..len], |fd| {
                let file = process::current_io_file(fd).ok_or(irq::Error::BadFd)?;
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
        c.0.lock().typed = true;
        kassert_eq!(c.ioctl(SET_IOMMU, 8), Err(errno::EINVAL));
        kassert_eq!(c.ioctl(0x3b70, 0), Err(errno::ENOTTY));
        group.busy = true;
        kassert_eq!(group.detach().err(), Some(errno::EBUSY));
        kassert!(c.0.lock().typed);
        group.busy = false;
        group.detach().map_err(|_| "detach")?;
        kassert!(!c.0.lock().typed);
        kassert_eq!(c.0.lock().groups, 0);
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
            fn is_msix_shadow(&self, off: u64) -> bool {
                off == 0
            }
            fn page_at(&self, off: u64) -> Option<DevicePage> {
                (off == 0).then_some(DevicePage { phys: self.0, cache: Cache::WriteBack })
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
            p.sandboxed.store(true, Ordering::Release);
            kassert_eq!(File::open(None).err(), Some(VfsError::Perm));
            p.sandboxed.store(false, Ordering::Release);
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
            kassert_eq!(file.transfer(0, 0, 4, false), Err(errno::EPERM));
            kassert_eq!(file.transfer(0, 0, 4, true), Err(errno::EPERM));
            kassert_eq!(file.mmap(0, PAGE, Prot::READ, 1, 0, AccessMode::ReadWrite), Err(errno::EPERM));
            Ok(())
        })?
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
                let inode = process::open_kernel_file(b"/dev/null", general::O_RDWR, 0).map_err(|_| "inode")?;
                let opened = inode.vfio_device(File(Object::Container(c))).map_err(|_| "description")?;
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
