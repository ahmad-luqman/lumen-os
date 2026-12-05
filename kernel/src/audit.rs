//! Durable audit log: one FIFO writer, allocation-free producers, and trusted shell inspection.

use crate::blk::SnapDevice;
use crate::sched::{self, WaitQueue};
use crate::sync::{SleepMutex, SpinLock};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use lumen_audit::{CAPACITY, Hash, Head, Hex, Kind, Record, Scan};
use lumen_bcache::BlockError;

const QUEUE_SIZE: usize = 256;
// Payload envelope: LE u64 queue-drop count followed by the producer's bytes.
// The envelope is inside the record hash, including when the count is zero.
pub const MAX_PAYLOAD: usize = lumen_audit::MAX_PAYLOAD - 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    WrongKind,
    QueueFull,
    Format(lumen_audit::Error),
    Device(BlockError),
}

impl From<lumen_audit::Error> for Error {
    fn from(e: lumen_audit::Error) -> Self {
        Self::Format(e)
    }
}
impl From<BlockError> for Error {
    fn from(e: BlockError) -> Self {
        Self::Device(e)
    }
}

#[derive(Clone, Copy)]
struct Request {
    time: u64,
    kind: Kind,
    agent: u32,
    len: usize,
    payload: [u8; MAX_PAYLOAD],
    synchronous: bool,
}

impl Request {
    fn new(kind: Kind, agent: u32, payload: &[u8], synchronous: bool) -> Result<Self, Error> {
        if payload.len() > MAX_PAYLOAD {
            return Err(lumen_audit::Error::PayloadTooLong.into());
        }
        let mut request = Self {
            time: crate::time::now_ns(),
            kind,
            agent,
            len: payload.len(),
            payload: [0; MAX_PAYLOAD],
            synchronous,
        };
        request.payload[..payload.len()].copy_from_slice(payload);
        Ok(request)
    }
}

#[derive(Clone, Copy)]
#[expect(clippy::large_enum_variant, reason = "preallocated inline requests keep producers allocation-free")]
enum Slot {
    Free,
    Queued(Request),
    Running,
    Done(Result<Head, Error>),
}

struct Ring {
    slots: Vec<Slot>,
    fifo: VecDeque<usize>,
    dropped: u64,
}

impl Ring {
    fn new() -> Self {
        Self { slots: alloc::vec![Slot::Free; QUEUE_SIZE], fifo: VecDeque::with_capacity(QUEUE_SIZE), dropped: 0 }
    }

    fn enqueue(&mut self, request: Request) -> Result<usize, Error> {
        let Some(index) = self.slots.iter().position(|slot| matches!(slot, Slot::Free)) else {
            if !request.synchronous {
                self.dropped = self.dropped.saturating_add(1);
            }
            return Err(Error::QueueFull);
        };
        self.slots[index] = Slot::Queued(request);
        self.fifo.push_back(index); // at most QUEUE_SIZE, reserved before publication
        Ok(index)
    }

    fn take(&mut self) -> Option<(usize, Request, u64)> {
        let index = self.fifo.pop_front()?;
        let Slot::Queued(request) = core::mem::replace(&mut self.slots[index], Slot::Running) else {
            unreachable!("FIFO contains only queued slots");
        };
        Some((index, request, core::mem::take(&mut self.dropped)))
    }
}

/// This control mutex is taken with no filesystem/network lock held and precedes
/// N1's Lock 7a. The queue lock is a 10c leaf and is never held over I/O or waking.
struct Log {
    device: Arc<SnapDevice>,
    head: Head,
    failed: Option<Error>,
    capacity: u64,
}

impl Log {
    fn open(device: Arc<SnapDevice>) -> Result<Self, Error> {
        let capacity = (device.audit_region().1 * lumen_snap::SECTORS_PER_BLOCK).min(CAPACITY);
        let mut log = Self { device, head: Head::default(), failed: None, capacity };
        let scan = log.scan()?;
        log.head = scan.head;
        // Never overwrite a nonzero torn slot or append beyond corrupted history.
        // Inspection still works and reports the original first damaged sequence.
        log.failed = scan.damaged_slot().map(|seq| lumen_audit::Error::Corrupt { seq }.into());
        Ok(log)
    }

    fn scan(&self) -> Result<Scan, Error> {
        let mut scan = Scan::default();
        // Batch inspection reads; the device may split at its DMA boundary.
        // Writes remain one sector. Allocate before acquiring N1's Lock 7a.
        const READ_SLOTS: usize = 128;
        let mut bytes = alloc::vec![0; READ_SLOTS * 512];
        for slot in (0..self.capacity).step_by(READ_SLOTS) {
            let count = (self.capacity - slot).min(READ_SLOTS as u64) as usize;
            let bytes = &mut bytes[..count * 512];
            self.device.read_audit_sectors(slot, bytes)?;
            for sector in bytes.as_chunks::<512>().0 {
                scan.push(sector);
            }
        }
        Ok(scan)
    }

    fn append(&mut self, request: Request, dropped: u64) -> Result<Head, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.head.seq >= self.capacity {
            return Err(lumen_audit::Error::Full.into());
        }
        let mut payload = [0; lumen_audit::MAX_PAYLOAD];
        payload[..8].copy_from_slice(&dropped.to_le_bytes());
        payload[8..8 + request.len].copy_from_slice(&request.payload[..request.len]);
        let record = self.head.build(request.time, request.agent, request.kind, &payload[..8 + request.len])?;
        if let Err(error) = self.device.write_audit_sector(self.head.seq, &record.encode()) {
            // The sector may have reached the disk even if flush failed. Latch
            // the error until reboot, rather than reusing a possibly durable slot.
            self.failed = Some(error.into());
            return Err(error.into());
        }
        self.head.accept(&record)?;
        log::info!(target: "audit", "record {} head {}", self.head.seq, Hex(self.head.hash));
        Ok(self.head)
    }
}

struct Service {
    ring: SpinLock<Ring>,
    pending: AtomicUsize,
    wake: WaitQueue,
    log: SleepMutex<Log>,
}

impl Service {
    fn new(device: Arc<SnapDevice>) -> Result<Self, Error> {
        Ok(Self {
            ring: SpinLock::new(Ring::new()),
            pending: AtomicUsize::new(0),
            wake: WaitQueue::new(),
            log: SleepMutex::new(Log::open(device)?),
        })
    }

    fn enqueue(&self, request: Request) -> Result<usize, Error> {
        let result = {
            let mut ring = self.ring.lock();
            let result = ring.enqueue(request);
            self.pending.store(ring.fifo.len(), Ordering::Release);
            result
        };
        if result.is_ok() {
            self.wake.wake_one();
        }
        result
    }

    fn drain_one(&self) -> bool {
        let next = {
            let mut ring = self.ring.lock();
            let next = ring.take();
            self.pending.store(ring.fifo.len(), Ordering::Release);
            next
        };
        let Some((index, request, dropped)) = next else {
            return false;
        };
        let result = self.log.lock().append(request, dropped);
        self.ring.lock().slots[index] = if request.synchronous { Slot::Done(result) } else { Slot::Free };
        true
    }

    fn append(&self, kind: Kind, agent: u32, payload: &[u8]) -> Result<Head, Error> {
        if kind == Kind::DeniedConnect {
            return Err(Error::WrongKind);
        }
        let request = Request::new(kind, agent, payload, true)?;
        let index = loop {
            match self.enqueue(request) {
                Err(Error::QueueFull) => sched::yield_now(),
                result => break result?,
            }
        };
        // Uninterruptible ownership of this preallocated completion slot. Yield
        // instead of growing a WaitQueue on the producer path: no allocations.
        loop {
            let done = {
                let mut ring = self.ring.lock();
                match ring.slots[index] {
                    Slot::Done(result) => {
                        ring.slots[index] = Slot::Free;
                        Some(result)
                    }
                    _ => None,
                }
            };
            if let Some(result) = done {
                return result;
            }
            sched::yield_now();
        }
    }

    fn queue(&self, kind: Kind, agent: u32, payload: &[u8]) {
        if kind == Kind::DeniedConnect
            && let Ok(request) = Request::new(kind, agent, payload, false)
        {
            let _ = self.enqueue(request);
        }
    }
}

// Published once at boot; allocation and thread creation precede publication.
static SERVICE: SpinLock<Option<&'static Service>> = SpinLock::new(None);

pub fn init() {
    let Some(device) = crate::vfs::root_ext4().and_then(|fs| fs.snap_device().cloned()) else {
        return;
    };
    let service = match Service::new(device) {
        Ok(service) => alloc::boxed::Box::leak(alloc::boxed::Box::new(service)),
        Err(error) => {
            log::error!(target: "audit", "cannot recover log: {error:?}");
            return;
        }
    };
    let service: &'static Service = service;
    if let Err(error) = sched::spawn("audit", move || {
        loop {
            service.wake.wait_until(|| service.pending.load(Ordering::Acquire) != 0);
            while service.drain_one() {}
        }
    }) {
        log::error!(target: "audit", "cannot start worker: {error:?}");
        return;
    }
    *SERVICE.lock() = Some(service);
}

fn service() -> Result<&'static Service, Error> {
    SERVICE.lock().ok_or(Error::Unavailable)
}

/// Append a synchronous kind and wait for its flushed result. Producer payloads
/// may contain up to 392 bytes; the first eight on-disk payload bytes count drops.
/// Call with no lock below Lock 0 held.
#[cfg_attr(not(feature = "ktest"), expect(dead_code, reason = "C2 synchronous producers"))]
pub fn append(kind: Kind, agent: u32, payload: &[u8]) -> Result<Head, Error> {
    service()?.append(kind, agent, payload)
}

/// Queue a rate-limited denied connect without allocating or waiting. May run
/// under network Lock 9b; a full ring counts the loss in the next written record.
pub fn queue(kind: Kind, agent: u32, payload: &[u8]) {
    if let Ok(service) = service() {
        service.queue(kind, agent, payload);
    }
}

pub fn head() -> Result<Head, Error> {
    Ok(service()?.log.lock().head)
}

/// Read the on-disk chain afresh, reporting its first bad sequence or anchor mismatch.
pub fn verify(anchor: Option<Hash>) -> Result<Head, Error> {
    service()?.log.lock().scan()?.verify(anchor).map_err(Into::into)
}

/// Read committed records starting at a one-based sequence.
/// Allocation happens only on this inspection path, never on append or queue.
pub fn records(from: u64) -> Result<Vec<Record>, Error> {
    let log = service()?.log.lock();
    let mut records = Vec::new();
    for seq in from.max(1)..=log.head.seq {
        let mut sector = [0; 512];
        log.device.read_audit_sector(seq - 1, &mut sector)?;
        let record = Record::decode(&sector)?.ok_or(lumen_audit::Error::Corrupt { seq })?;
        records.push(record);
    }
    Ok(records)
}

crate::ktest!(
    fn sha256_matches_nist_vectors() {
        // #659: link the software SHA-256 implementation into the ktest ELF
        // for `make audit`. black_box keeps LLVM from replacing the hashes
        // with constant results.
        use core::hint::black_box;

        // NIST SHA256.pdf / FIPS 180-2 appendix B (also host-tested in lumen-audit).
        crate::kassert_eq!(
            lumen_audit::sha256(black_box(b"abc")),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0,
                0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
        crate::kassert_eq!(
            lumen_audit::sha256(black_box(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            [
                0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39, 0xa3,
                0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
            ]
        );
        Ok(())
    }
);

/// Format a denial into bounded stack storage; no allocator is entered under 9b.
pub fn denied_connect(agent: u32, args: core::fmt::Arguments<'_>) {
    struct Text {
        bytes: [u8; MAX_PAYLOAD],
        len: usize,
    }
    impl core::fmt::Write for Text {
        fn write_str(&mut self, text: &str) -> core::fmt::Result {
            let end = self.len.checked_add(text.len()).filter(|end| *end <= MAX_PAYLOAD).ok_or(core::fmt::Error)?;
            self.bytes[self.len..end].copy_from_slice(text.as_bytes());
            self.len = end;
            Ok(())
        }
    }
    use core::fmt::Write;
    let mut text = Text { bytes: [0; MAX_PAYLOAD], len: 0 };
    if text.write_fmt(args).is_ok() {
        queue(Kind::DeniedConnect, agent, &text.bytes[..text.len]);
    }
}

#[cfg(feature = "ktest")]
struct TestStore {
    base: Arc<lumen_bcache::MemBlockDevice>,
    store: Arc<lumen_bcache::MemBlockDevice>,
    device: Arc<SnapDevice>,
}

#[cfg(feature = "ktest")]
fn test_store(audit_blocks: u64) -> Result<TestStore, &'static str> {
    use lumen_bcache::{BlockDevice, MemBlockDevice};
    let base = Arc::new(MemBlockDevice::new(512, 64));
    base.seed(1024 + 56, &0xef53u16.to_le_bytes());
    let blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 8 + audit_blocks;
    let store = Arc::new(MemBlockDevice::new(512, blocks * 8));
    lumen_snap::format_store(&*store, [66; 16], audit_blocks).map_err(|_| "format")?;
    let (device, _) =
        SnapDevice::open_and_recover(base.clone() as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
            .map_err(|_| "open")?;
    Ok(TestStore { base, store, device })
}

#[cfg(feature = "ktest")]
fn with_test_worker(
    service: Arc<Service>,
    check: impl FnOnce(&Service) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    use core::sync::atomic::AtomicBool;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let worker_service = service.clone();
    let worker = sched::spawn("audit-test", move || {
        while !stopped.load(Ordering::Acquire) {
            if !worker_service.drain_one() {
                sched::yield_now();
            }
        }
    })
    .map_err(|_| "spawn")?;
    let result = check(&service);
    stop.store(true, Ordering::Release);
    worker.join();
    result
}

crate::ktest!(
    fn audit_appends_across_store_reboot() {
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockDevice;
        let TestStore { base, store, device } = test_store(1)?;
        let service = Arc::new(Service::new(device.clone()).map_err(|_| "service")?);
        store.clear_logs();
        with_test_worker(service.clone(), |service| {
            let first = service.append(Kind::SessionStart, 4, b"before").map_err(|_| "first")?;
            kassert_eq!(first.seq, 1);
            Ok(())
        })?;
        let first = service.log.lock().head;
        drop(service);
        drop(device);
        kassert_eq!(store.flush_calls(), 1);
        kassert_eq!(store.write_log().len(), 1);
        kassert_eq!(store.write_log()[0].1, 512);
        kassert!(store.read_log().is_empty());
        store.simulate_power_loss();
        let (reopened, _) =
            SnapDevice::open_and_recover(base as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
                .map_err(|_| "reopen")?;
        let service = Arc::new(Service::new(reopened).map_err(|_| "recover")?);
        kassert_eq!(service.log.lock().head, first);
        with_test_worker(service.clone(), |service| {
            let second = service.append(Kind::SessionEnd, 4, b"after").map_err(|_| "second")?;
            kassert_eq!(second.seq, 2);
            kassert_eq!(service.log.lock().scan().map_err(|_| "scan")?.verify(Some(second.hash)), Ok(second));
            Ok(())
        })?;
        store.simulate_power_loss();
        let mut sector = [0; 512];
        service.log.lock().device.read_audit_sector(1, &mut sector).map_err(|_| "read")?;
        kassert_eq!(Record::decode(&sector).map_err(|_| "decode")?.ok_or("record")?.prev, first.hash);
        Ok(())
    }
);

crate::ktest!(
    fn audit_queue_fifo_and_full_ring_drop_count() {
        use crate::{kassert, kassert_eq};
        let TestStore { device, .. } = test_store(33)?;
        let service = Service::new(device).map_err(|_| "service")?;
        let capacity = service.ring.lock().fifo.capacity();
        // Alternate synchronous and asynchronous requests through the same FIFO.
        for n in 0..QUEUE_SIZE {
            let kind = if n % 2 == 0 { Kind::Step } else { Kind::DeniedConnect };
            let request = Request::new(kind, n as u32, &(n as u32).to_le_bytes(), n % 2 == 0).map_err(|_| "request")?;
            kassert_eq!(service.enqueue(request), Ok(n));
        }
        service.queue(Kind::DeniedConnect, 999, b"lost");
        service.queue(Kind::DeniedConnect, 999, b"lost again");
        kassert_eq!(service.ring.lock().dropped, 2);
        for n in 0..QUEUE_SIZE {
            kassert!(service.drain_one());
            let mut bytes = [0; 512];
            service.log.lock().device.read_audit_sector(n as u64, &mut bytes).map_err(|_| "read")?;
            let record = Record::decode(&bytes).map_err(|_| "decode")?.ok_or("empty")?;
            kassert_eq!(record.seq, n as u64 + 1);
            kassert_eq!(record.agent, n as u32);
            kassert_eq!(record.kind, if n % 2 == 0 { Kind::Step } else { Kind::DeniedConnect });
            kassert_eq!(&record.payload()[8..], &(n as u32).to_le_bytes());
            kassert_eq!(u64::from_le_bytes(record.payload()[..8].try_into().unwrap()), if n == 0 { 2 } else { 0 });
            if n % 2 == 0 {
                let mut ring = service.ring.lock();
                kassert!(matches!(ring.slots[n], Slot::Done(Ok(head)) if head.seq == n as u64 + 1));
                ring.slots[n] = Slot::Free;
            }
        }
        kassert!(!service.drain_one());
        kassert_eq!(service.ring.lock().fifo.capacity(), capacity);
        service.queue(Kind::DeniedConnect, 777, b"wrapped");
        kassert!(service.drain_one());
        kassert_eq!(service.log.lock().head.seq, 257);
        Ok(())
    }
);

crate::ktest!(
    fn audit_append_fails_closed_on_full_region_and_device_errors() {
        use crate::kassert_eq;
        let TestStore { store, device, .. } = test_store(1)?;
        let service = Arc::new(Service::new(device).map_err(|_| "service")?);
        with_test_worker(service.clone(), |service| {
            for seq in 1..=8 {
                kassert_eq!(service.append(Kind::Step, 1, b"x").map_err(|_| "append")?.seq, seq);
            }
            store.clear_logs();
            kassert_eq!(service.append(Kind::Undo, 1, b"full"), Err(Error::Format(lumen_audit::Error::Full)));
            kassert_eq!(store.write_log().len(), 0);
            kassert_eq!(service.log.lock().head.seq, 8);
            Ok(())
        })?;
        for flush in [false, true] {
            let TestStore { store, device, .. } = test_store(1)?;
            let service = Arc::new(Service::new(device).map_err(|_| "service")?);
            with_test_worker(service.clone(), |service| {
                service.append(Kind::Step, 1, b"good").map_err(|_| "good")?;
                let head = service.log.lock().head;
                if flush {
                    store.inject_flush_error(BlockError::Io);
                } else {
                    store.inject_write_error(BlockError::Io);
                }
                kassert_eq!(service.append(Kind::Grant, 1, b"failed"), Err(Error::Device(BlockError::Io)));
                kassert_eq!(service.log.lock().head, head);
                store.clear_logs();
                kassert_eq!(service.append(Kind::Grant, 1, b"retry"), Err(Error::Device(BlockError::Io)));
                kassert_eq!(store.write_log().len(), 0);
                Ok(())
            })?;
        }
        // Also exercise the public API without granting denied_connect a sync path.
        if self::service().is_ok() {
            kassert_eq!(append(Kind::DeniedConnect, 0, b""), Err(Error::WrongKind));
        } else {
            kassert_eq!(append(Kind::Step, 0, b""), Err(Error::Unavailable));
        }
        Ok(())
    }
);

crate::ktest!(
    fn audit_append_waits_for_flush_completion() {
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicBool;
        use lumen_bcache::{BlockDevice, BlockInfo};
        struct GatedStore {
            inner: Arc<lumen_bcache::MemBlockDevice>,
            entered: AtomicBool,
            release: AtomicBool,
            wait: WaitQueue,
        }
        impl BlockDevice for GatedStore {
            fn info(&self) -> BlockInfo {
                self.inner.info()
            }
            fn read_sectors(&self, lba: u64, bytes: &mut [u8]) -> Result<(), BlockError> {
                self.inner.read_sectors(lba, bytes)
            }
            fn write_sectors(&self, lba: u64, bytes: &[u8]) -> Result<(), BlockError> {
                self.inner.write_sectors(lba, bytes)
            }
            fn flush(&self) -> Result<(), BlockError> {
                self.entered.store(true, Ordering::Release);
                self.wait.wait_until(|| self.release.load(Ordering::Acquire));
                self.inner.flush()
            }
        }
        let TestStore { base, store, device } = test_store(1)?;
        drop(device);
        let gate = Arc::new(GatedStore {
            inner: store.clone(),
            entered: AtomicBool::new(false),
            release: AtomicBool::new(false),
            wait: WaitQueue::new(),
        });
        let (device, _) =
            SnapDevice::open_and_recover(base as Arc<dyn BlockDevice>, gate.clone() as Arc<dyn BlockDevice>)
                .map_err(|_| "open gated store")?;
        let service = Arc::new(Service::new(device).map_err(|_| "service")?);
        let output = Arc::new(SpinLock::new(None));
        let returned = Arc::new(AtomicBool::new(false));
        let caller_service = service.clone();
        let caller_output = output.clone();
        let caller_returned = returned.clone();
        let caller = sched::spawn("audit-caller", move || {
            *caller_output.lock() = Some(caller_service.append(Kind::Grant, 7, b"durable"));
            caller_returned.store(true, Ordering::Release);
        })
        .map_err(|_| "caller")?;
        let writer_service = service.clone();
        let writer = sched::spawn("audit-writer", move || {
            while !writer_service.drain_one() {
                sched::yield_now();
            }
        })
        .map_err(|_| "writer")?;
        while !gate.entered.load(Ordering::Acquire) {
            sched::yield_now();
        }
        // Snapshot before releasing the gate, but always release and join before
        // asserting so a failed assertion cannot strand either test thread.
        let early = returned.load(Ordering::Acquire);
        let writes = store.write_log();
        let durable = store.durable_snapshot();
        let lba = writes.last().ok_or("no write")?.0 as usize;
        let persisted_early = durable[lba * 512..(lba + 1) * 512].iter().any(|b| *b != 0);
        gate.release.store(true, Ordering::Release);
        gate.wait.wake_one();
        writer.join();
        caller.join();
        kassert!(!early);
        kassert!(!persisted_early);
        kassert_eq!(output.lock().ok_or("no result")?.map_err(|_| "append")?.seq, 1);
        store.simulate_power_loss();
        kassert_eq!(service.log.lock().scan().map_err(|_| "scan")?.verify(None).map_err(|_| "verify")?.seq, 1);
        Ok(())
    }
);

crate::ktest!(
    fn audit_synchronous_kinds_payload_limit_and_torn_tail() {
        use crate::{kassert, kassert_eq};
        let TestStore { store, device, .. } = test_store(1)?;
        let service = Arc::new(Service::new(device.clone()).map_err(|_| "service")?);
        with_test_worker(service.clone(), |service| {
            for kind in Kind::ALL.into_iter().filter(|kind| *kind != Kind::DeniedConnect) {
                let head = service.append(kind, 42, kind.as_str().as_bytes()).map_err(|_| "kind")?;
                let mut bytes = [0; 512];
                device.read_audit_sector(head.seq - 1, &mut bytes).map_err(|_| "read")?;
                let record = Record::decode(&bytes).map_err(|_| "decode")?.ok_or("empty")?;
                kassert_eq!(record.kind, kind);
                kassert_eq!(&record.payload()[8..], kind.as_str().as_bytes());
            }
            kassert_eq!(service.append(Kind::DeniedConnect, 0, b""), Err(Error::WrongKind));
            store.clear_logs();
            kassert_eq!(
                service.append(Kind::Step, 0, &[0; MAX_PAYLOAD + 1]),
                Err(Error::Format(lumen_audit::Error::PayloadTooLong))
            );
            kassert!(store.write_log().is_empty());
            let head = service.append(Kind::Step, 42, &[0x55; MAX_PAYLOAD]).map_err(|_| "max payload")?;
            kassert_eq!(head.seq, 8);
            Ok(())
        })?;
        drop(service);
        let offset = (device.audit_region().0 * 4096 + 7 * 512 + 24) as usize;
        store.seed(offset, &[0xff]);
        let service = Arc::new(Service::new(device).map_err(|_| "recover torn")?);
        kassert_eq!(service.log.lock().head.seq, 7);
        kassert_eq!(
            service.log.lock().scan().map_err(|_| "scan")?.verify(None),
            Err(lumen_audit::Error::Corrupt { seq: 8 })
        );
        store.clear_logs();
        with_test_worker(service, |service| {
            kassert_eq!(
                service.append(Kind::Step, 42, b"preserve evidence"),
                Err(Error::Format(lumen_audit::Error::Corrupt { seq: 8 }))
            );
            kassert!(store.write_log().is_empty());
            Ok(())
        })?;
        Ok(())
    }
);
