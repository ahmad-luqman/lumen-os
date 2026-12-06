//! Durable audit log: one FIFO writer, allocation-free producers, and trusted shell inspection.

use crate::blk::SnapDevice;
use crate::sched::{self, WaitQueue};
use crate::sync::{SleepMutex, SpinLock};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use lumen_audit::{Hash, Head, Hex, Kind, MAX_BODY, MAX_PAYLOAD, Record, Scan, SyncKind};
use lumen_bcache::BlockError;

const QUEUE_SIZE: usize = 256;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    QueueFull,
    NoFlush,
    Full { capacity: u64 },
    Format(lumen_audit::Error),
    Device(BlockError),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use lumen_audit::Error as Format;
        match self {
            Self::Unavailable => f.write_str("no snapshot store attached"),
            Self::QueueFull => f.write_str("queue full"),
            Self::NoFlush => f.write_str("store has no flush; appends refused"),
            Self::Full { capacity } => write!(f, "region full ({capacity} records)"),
            Self::Device(error) => write!(f, "device error ({error:?})"),
            Self::Format(Format::Full) => f.write_str("region full"),
            Self::Format(Format::Corrupt { seq }) => write!(f, "corrupt seq {seq}"),
            Self::Format(Format::AnchorMismatch) => f.write_str("head mismatch"),
            Self::Format(Format::InvalidRecord) => f.write_str("invalid record"),
            Self::Format(Format::PayloadTooLong) => write!(f, "body exceeds {MAX_BODY} bytes"),
        }
    }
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
}

impl Request {
    fn new(kind: Kind, agent: u32, payload: &[u8]) -> Result<Self, Error> {
        if payload.len() > MAX_BODY {
            return Err(lumen_audit::Error::PayloadTooLong.into());
        }
        let mut request = Self { time: 0, kind, agent, len: 8 + payload.len(), payload: [0; MAX_PAYLOAD] };
        request.payload[8..8 + payload.len()].copy_from_slice(payload);
        Ok(request)
    }
    fn synchronous(&self) -> bool {
        self.kind != Kind::DeniedConnect
    }

    fn dropped(&self) -> u64 {
        u64::from_le_bytes(self.payload[..8].try_into().unwrap())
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

    fn enqueue(&mut self, mut request: Request) -> Result<usize, Error> {
        let Some(index) = self.slots.iter().position(|slot| matches!(slot, Slot::Free)) else {
            if !request.synchronous() {
                self.dropped = self.dropped.saturating_add(1);
            }
            return Err(Error::QueueFull);
        };
        request.time = crate::time::now_ns();
        request.payload[..8].copy_from_slice(&core::mem::take(&mut self.dropped).to_le_bytes());
        self.slots[index] = Slot::Queued(request);
        self.fifo.push_back(index); // at most QUEUE_SIZE, reserved before publication
        Ok(index)
    }

    fn take(&mut self) -> Option<(usize, Request)> {
        let index = self.fifo.pop_front()?;
        let Slot::Queued(request) = core::mem::replace(&mut self.slots[index], Slot::Running) else {
            unreachable!("FIFO contains only queued slots");
        };
        Some((index, request))
    }
}

struct Log {
    device: Arc<SnapDevice>,
    head: Head,
    failed: Option<Error>,
    capacity: u64,
}

impl Log {
    fn open(device: Arc<SnapDevice>) -> Self {
        let capacity = lumen_audit::capacity(device.audit_region().1 * lumen_snap::SECTORS_PER_BLOCK);
        let mut log = Self { device, head: Head::default(), failed: None, capacity };
        match log.scan() {
            Ok(scan) => {
                log.head = scan.head;
                if let Err(error) = scan.verify(None) {
                    log.fail(error.into(), format_args!("at seq {}", log.head.seq + 1));
                } else if let Some(seq) = scan.torn_sequence() {
                    log::warn!(target: "audit", "torn slot {seq} ignored");
                }
            }
            Err((error, seq)) => {
                log.fail(error, format_args!("reading from seq {seq}"));
            }
        }
        if log.failed.is_none() && !log.device.audit_flush_supported() {
            log.fail(Error::NoFlush, format_args!(""));
        }
        log
    }

    fn scan(&self) -> Result<Scan, (Error, u64)> {
        let mut scan = Scan::default();
        // Batch inspection reads; the device may split at its DMA boundary.
        // Writes remain one sector. Allocate before acquiring N1's Lock 7a.
        const READ_SLOTS: usize = 128;
        let mut bytes = alloc::vec![0; READ_SLOTS * 512];
        for slot in (0..self.capacity).step_by(READ_SLOTS) {
            let count = (self.capacity - slot).min(READ_SLOTS as u64) as usize;
            let bytes = &mut bytes[..count * 512];
            self.device.read_audit_sectors(slot, bytes).map_err(|e| (e.into(), slot + 1))?;
            for sector in bytes.as_chunks::<512>().0 {
                scan.push(sector);
            }
        }
        Ok(scan)
    }

    /// Set the append refusal once, retaining the original cause.
    fn fail(&mut self, error: Error, location: core::fmt::Arguments<'_>) -> Error {
        if self.failed.is_none() {
            self.failed = Some(error);
            match error {
                Error::Format(lumen_audit::Error::Corrupt { .. }) | Error::NoFlush => {
                    log::error!(target: "audit", "appends disabled: {error}");
                }
                _ => log::error!(target: "audit", "appends disabled: {error} {location}"),
            }
        }
        self.failed.unwrap()
    }

    fn append(&mut self, request: Request) -> Result<Head, Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let record = self
            .head
            .build(self.capacity, request.time, request.agent, request.kind, &request.payload[..request.len])
            .map_err(|e| {
                let error =
                    if e == lumen_audit::Error::Full { Error::Full { capacity: self.capacity } } else { e.into() };
                self.fail(error, format_args!("at seq {}", self.head.seq + 1))
            })?;
        if let Err(error) = self.device.write_audit_sector(self.head.seq, &record.encode()) {
            // The sector may be durable despite a failed flush: do not reuse it
            // until recovery on reboot determines the committed prefix.
            return Err(self.fail(error.into(), format_args!("at seq {}", self.head.seq + 1)));
        }
        self.head.accept(&record)?;
        log::info!(target: "audit", "record {} head {}", self.head.seq, Hex(self.head.hash));
        Ok(self.head)
    }

    fn records_last(&self, n: usize) -> Result<Vec<Record>, Error> {
        let from = self.head.seq.saturating_sub(n as u64) + 1;
        let mut records = Vec::new();
        for seq in from..=self.head.seq {
            let mut sector = [0; 512];
            self.device.read_audit_sectors(seq - 1, &mut sector)?;
            let record = Record::decode(&sector)
                .map_err(|_| lumen_audit::Error::Corrupt { seq })?
                .ok_or(lumen_audit::Error::Corrupt { seq })?;
            records.push(record);
        }
        Ok(records)
    }
}

/// The log control mutex is taken with no lock below Lock 0 held (Lock 0/00 at most) and
/// precedes BlockCache (7) and N1's Lock 7a. The queue lock is a 10c leaf and is never held over I/O or waking.
struct Service {
    ring: SpinLock<Ring>,
    pending: AtomicUsize,
    wake: WaitQueue,
    changed: WaitQueue,
    // Predicates run under WaitQueue's 10f lock, so they must not take ring (10c).
    generation: AtomicU64,
    log: SleepMutex<Log>,
}

impl Service {
    fn new(device: Arc<SnapDevice>) -> Self {
        Self {
            ring: SpinLock::new(Ring::new()),
            pending: AtomicUsize::new(0),
            wake: WaitQueue::new(),
            changed: WaitQueue::new(),
            generation: AtomicU64::new(0),
            log: SleepMutex::new(Log::open(device)),
        }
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
        let Some((index, request)) = next else {
            return false;
        };
        let result = self.log.lock().append(request);
        {
            let mut ring = self.ring.lock();
            if result.is_err() {
                let dropped = request.dropped();
                ring.dropped = ring.dropped.saturating_add(dropped);
                if !request.synchronous() {
                    ring.dropped = ring.dropped.saturating_add(1);
                }
            }
            ring.slots[index] = if request.synchronous() { Slot::Done(result) } else { Slot::Free };
            self.generation.fetch_add(1, Ordering::Release);
        }
        self.changed.wake_all();
        true
    }

    fn append(&self, kind: SyncKind, agent: u32, payload: &[u8]) -> Result<Head, Error> {
        let request = Request::new(kind.into(), agent, payload)?;
        let index = loop {
            let generation = self.generation.load(Ordering::Acquire);
            match self.enqueue(request) {
                Err(Error::QueueFull) => self.wait_for_change(generation),
                result => break result?,
            }
        };
        loop {
            let generation = self.generation.load(Ordering::Acquire);
            let done = {
                let mut ring = self.ring.lock();
                match ring.slots[index] {
                    Slot::Done(result) => {
                        ring.slots[index] = Slot::Free;
                        self.generation.fetch_add(1, Ordering::Release);
                        Some(result)
                    }
                    _ => None,
                }
            };
            if let Some(result) = done {
                self.changed.wake_all();
                return result;
            }
            self.wait_for_change(generation);
        }
    }

    fn wait_for_change(&self, generation: u64) {
        self.changed.wait_until(|| self.generation.load(Ordering::Acquire) != generation);
    }

    fn queue_denied_connect(&self, agent: u32, payload: &[u8]) {
        match Request::new(Kind::DeniedConnect, agent, payload) {
            Ok(request) => {
                let _ = self.enqueue(request);
            }
            Err(_) => {
                let mut ring = self.ring.lock();
                ring.dropped = ring.dropped.saturating_add(1);
            }
        }
    }
}

// Published once at boot; allocation and thread creation precede publication.
static SERVICE: AtomicPtr<Service> = AtomicPtr::new(core::ptr::null_mut());

pub fn init() {
    let Some(device) = crate::vfs::root_ext4().and_then(|fs| fs.snap_device().cloned()) else {
        return;
    };
    let service: &'static Service = Box::leak(Box::new(Service::new(device)));
    if let Err(error) = sched::spawn("audit", move || {
        loop {
            service.wake.wait_until(|| service.pending.load(Ordering::Acquire) != 0);
            while service.drain_one() {}
        }
    }) {
        log::error!(target: "audit", "cannot start worker: {error:?}");
        return;
    }
    assert!(
        SERVICE
            .compare_exchange(
                core::ptr::null_mut(),
                core::ptr::from_ref(service).cast_mut(),
                Ordering::Release,
                Ordering::Relaxed
            )
            .is_ok(),
        "audit service initialized twice"
    );
}

fn service() -> Result<&'static Service, Error> {
    // SAFETY: init publishes only a fully initialized, leaked Service with release
    // ordering. It is never replaced or freed; acquire makes its state visible.
    unsafe { SERVICE.load(Ordering::Acquire).as_ref() }.ok_or(Error::Unavailable)
}

/// Append a synchronous kind and wait for its flushed result. Producer payloads
/// may contain up to 392 bytes; the first eight on-disk payload bytes count drops.
/// Call with no lock below Lock 0 held.
#[cfg_attr(not(feature = "ktest"), expect(dead_code, reason = "C2 synchronous producers"))]
pub fn append(kind: SyncKind, agent: u32, payload: &[u8]) -> Result<Head, Error> {
    service()?.append(kind, agent, payload)
}

/// Queue a rate-limited denied connect without allocating or waiting. May run
/// under network Lock 9b; losses are counted in the next successful enqueue.
pub fn queue_denied_connect(agent: u32, payload: &[u8]) {
    if let Ok(service) = service() {
        service.queue_denied_connect(agent, payload);
    }
}

pub fn head() -> Result<(Head, Option<Error>), Error> {
    let log = service()?.log.lock();
    Ok((log.head, log.failed))
}

/// Read the on-disk chain afresh, reporting its first bad sequence or anchor mismatch.
pub fn verify(anchor: Option<Hash>) -> Result<Head, Error> {
    service()?.log.lock().scan().map_err(|(e, _)| e)?.verify(anchor).map_err(Into::into)
}

/// Read at most n committed records ending at the current head, under one log lock.
pub fn records_last(n: usize) -> Result<Vec<Record>, Error> {
    service()?.log.lock().records_last(n)
}

struct Text {
    bytes: [u8; MAX_BODY],
    len: usize,
}
impl core::fmt::Write for Text {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let count = text.len().min(MAX_BODY - self.len);
        self.bytes[self.len..self.len + count].copy_from_slice(&text.as_bytes()[..count]);
        self.len += count;
        Ok(())
    }
}

/// Format a denial into bounded stack storage, truncating to MAX_BODY bytes.
pub fn denied_connect(agent: u32, args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let mut text = Text { bytes: [0; MAX_BODY], len: 0 };
    let _ = text.write_fmt(args);
    queue_denied_connect(agent, &text.bytes[..text.len]);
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

#[cfg(feature = "ktest")]
struct TestStore {
    base: Arc<lumen_bcache::MemBlockDevice>,
    store: Arc<lumen_bcache::MemBlockDevice>,
    device: Arc<SnapDevice>,
}

#[cfg(feature = "ktest")]
fn test_store(audit_blocks: u64) -> Result<TestStore, &'static str> {
    test_store_with_flush(audit_blocks, true)
}

#[cfg(feature = "ktest")]
fn test_store_with_flush(audit_blocks: u64, flush: bool) -> Result<TestStore, &'static str> {
    use lumen_bcache::{BlockDevice, MemBlockDevice};
    let base = Arc::new(MemBlockDevice::new(512, 64));
    base.seed(1024 + 56, &0xef53u16.to_le_bytes());
    let blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 8 + audit_blocks;
    let store = Arc::new(MemBlockDevice::with_options(512, blocks * 8, false, flush));
    lumen_snap::format_store(&*store, [66; 16], audit_blocks).map_err(|_| "format")?;
    let (device, _) =
        SnapDevice::open_and_recover(base.clone() as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
            .map_err(|_| "open")?;
    Ok(TestStore { base, store, device })
}

#[cfg(feature = "ktest")]
fn record_at(device: &SnapDevice, seq: u64) -> Result<Record, &'static str> {
    let mut sector = [0; 512];
    device.read_audit_sectors(seq - 1, &mut sector).map_err(|_| "read record")?;
    Record::decode(&sector).map_err(|_| "decode record")?.ok_or("empty record")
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
        let service = Arc::new(Service::new(device.clone()));
        store.clear_logs();
        with_test_worker(service.clone(), |service| {
            let first = service.append(SyncKind::SessionStart, 4, b"before").map_err(|_| "first")?;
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
        let service = Arc::new(Service::new(reopened));
        kassert_eq!(service.log.lock().head, first);
        with_test_worker(service.clone(), |service| {
            let second = service.append(SyncKind::SessionEnd, 4, b"after").map_err(|_| "second")?;
            kassert_eq!(second.seq, 2);
            kassert_eq!(service.log.lock().scan().map_err(|_| "scan")?.verify(Some(second.hash)), Ok(second));
            Ok(())
        })?;
        store.simulate_power_loss();
        kassert_eq!(record_at(&service.log.lock().device, 2)?.prev(), first.hash);
        Ok(())
    }
);

crate::ktest!(
    fn audit_queue_fifo_and_full_ring_drop_count() {
        use crate::{kassert, kassert_eq};
        let TestStore { device, .. } = test_store(33)?;
        let service = Service::new(device);
        let capacity = service.ring.lock().fifo.capacity();
        // Alternate synchronous and asynchronous requests through the same FIFO.
        for n in 0..QUEUE_SIZE {
            let kind = if n % 2 == 0 { Kind::Step } else { Kind::DeniedConnect };
            let mut request = Request::new(kind, n as u32, &(n as u32).to_le_bytes()).map_err(|_| "request")?;
            // An enqueue must replace this synthetic pre-lock timestamp.
            request.time = u64::MAX;
            kassert_eq!(service.enqueue(request), Ok(n));
        }
        service.queue_denied_connect(999, b"lost");
        service.queue_denied_connect(999, b"lost again");
        kassert_eq!(service.ring.lock().dropped, 2);
        for n in 0..QUEUE_SIZE {
            kassert!(service.drain_one());
            let record = record_at(&service.log.lock().device, n as u64 + 1)?;
            kassert_eq!(record.seq(), n as u64 + 1);
            kassert!(record.time() != u64::MAX);
            kassert_eq!(record.agent(), n as u32);
            kassert_eq!(record.kind(), if n % 2 == 0 { Kind::Step } else { Kind::DeniedConnect });
            kassert_eq!(record.body(), &(n as u32).to_le_bytes());
            kassert_eq!(record.dropped(), 0);
            if n % 2 == 0 {
                let mut ring = service.ring.lock();
                kassert!(matches!(ring.slots[n], Slot::Done(Ok(head)) if head.seq == n as u64 + 1));
                ring.slots[n] = Slot::Free;
            }
        }
        kassert!(!service.drain_one());
        kassert_eq!(service.ring.lock().fifo.capacity(), capacity);
        service.queue_denied_connect(777, b"wrapped");
        kassert!(service.drain_one());
        kassert_eq!(service.log.lock().head.seq, 257);
        let records = service.log.lock().records_last(1).map_err(|_| "wrapped record")?;
        kassert_eq!(records[0].body(), b"wrapped");
        kassert_eq!(records[0].dropped(), 2);
        kassert_eq!(service.ring.lock().dropped, 0);
        Ok(())
    }
);

crate::ktest!(
    fn audit_append_fails_closed_on_full_region_and_device_errors() {
        use crate::kassert_eq;
        let TestStore { store, device, .. } = test_store(1)?;
        let service = Arc::new(Service::new(device));
        with_test_worker(service.clone(), |service| {
            for seq in 1..=8 {
                kassert_eq!(service.append(SyncKind::Step, 1, b"x").map_err(|_| "append")?.seq, seq);
            }
            store.clear_logs();
            kassert_eq!(service.append(SyncKind::Undo, 1, b"full"), Err(Error::Full { capacity: 8 }));
            kassert_eq!(store.write_log().len(), 0);
            kassert_eq!(service.log.lock().head.seq, 8);
            kassert_eq!(service.log.lock().failed, Some(Error::Full { capacity: 8 }));
            kassert_eq!(service.append(SyncKind::Step, 1, b"still full"), Err(Error::Full { capacity: 8 }));
            kassert_eq!(store.write_log().len(), 0);
            Ok(())
        })?;
        for flush in [false, true] {
            let TestStore { store, device, .. } = test_store(1)?;
            let service = Arc::new(Service::new(device));
            with_test_worker(service.clone(), |service| {
                service.append(SyncKind::Step, 1, b"good").map_err(|_| "good")?;
                let head = service.log.lock().head;
                if flush {
                    store.inject_flush_error(BlockError::Io);
                } else {
                    store.inject_write_error(BlockError::Io);
                }
                kassert_eq!(service.append(SyncKind::Grant, 1, b"failed"), Err(Error::Device(BlockError::Io)));
                kassert_eq!(service.log.lock().head, head);
                store.clear_logs();
                kassert_eq!(service.append(SyncKind::Grant, 1, b"retry"), Err(Error::Device(BlockError::Io)));
                kassert_eq!(store.write_log().len(), 0);
                Ok(())
            })?;
        }
        let TestStore { store, device, .. } = test_store(1)?;
        store.inject_read_error(BlockError::Io);
        let service = Arc::new(Service::new(device));
        store.clear_logs();
        with_test_worker(service, |service| {
            kassert_eq!(service.append(SyncKind::Step, 0, b"boot failure"), Err(Error::Device(BlockError::Io)));
            kassert_eq!(store.write_log().len(), 0);
            Ok(())
        })?;
        let TestStore { store, device, .. } = test_store_with_flush(1, false)?;
        let service = Arc::new(Service::new(device));
        kassert_eq!(service.log.lock().failed, Some(Error::NoFlush));
        kassert_eq!(alloc::format!("{}", Error::NoFlush), "store has no flush; appends refused");
        store.clear_logs();
        with_test_worker(service, |service| {
            kassert_eq!(service.append(SyncKind::Step, 0, b"no flush"), Err(Error::NoFlush));
            kassert_eq!(store.write_log().len(), 0);
            kassert_eq!(store.flush_calls(), 0);
            Ok(())
        })?;
        if self::service().is_err() {
            kassert_eq!(append(SyncKind::Step, 0, b""), Err(Error::Unavailable));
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
        let service = Arc::new(Service::new(device));
        let output = Arc::new(SpinLock::new(None));
        let returned = Arc::new(AtomicBool::new(false));
        let caller_service = service.clone();
        let caller_output = output.clone();
        let caller_returned = returned.clone();
        let caller = sched::spawn("audit-caller", move || {
            *caller_output.lock() = Some(caller_service.append(SyncKind::Grant, 7, b"durable"));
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
        while !service.changed.has_blocked_waiter(caller.thread()) && !caller.is_finished() {
            sched::yield_now();
        }
        let sleeping = service.changed.has_blocked_waiter(caller.thread());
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
        kassert!(sleeping);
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
        let service = Arc::new(Service::new(device.clone()));
        with_test_worker(service.clone(), |service| {
            for kind in SyncKind::ALL {
                let head = service.append(kind, 42, Kind::from(kind).as_str().as_bytes()).map_err(|_| "kind")?;
                let record = record_at(&device, head.seq)?;
                kassert_eq!(record.kind(), Kind::from(kind));
                kassert_eq!(record.body(), Kind::from(kind).as_str().as_bytes());
            }
            store.clear_logs();
            kassert_eq!(
                service.append(SyncKind::Step, 0, &[0; MAX_BODY + 1]),
                Err(Error::Format(lumen_audit::Error::PayloadTooLong))
            );
            kassert!(store.write_log().is_empty());
            let head = service.append(SyncKind::Step, 42, &[0x55; MAX_BODY]).map_err(|_| "max payload")?;
            kassert_eq!(head.seq, 8);
            Ok(())
        })?;
        drop(service);
        let offset = (device.audit_region().0 * 4096 + 7 * 512 + 24) as usize;
        store.seed(offset, &[0xff]);
        let service = Arc::new(Service::new(device));
        kassert_eq!(service.log.lock().head.seq, 7);
        kassert_eq!(service.log.lock().failed, None);
        kassert_eq!(service.log.lock().scan().map_err(|_| "scan")?.verify(None).map_err(|_| "verify torn")?.seq, 7);
        store.clear_logs();
        with_test_worker(service, |service| {
            let head = service.append(SyncKind::Step, 42, b"recovered").map_err(|_| "append after torn")?;
            kassert_eq!(head.seq, 8);
            kassert_eq!(store.write_log().len(), 1);
            kassert_eq!(service.log.lock().scan().map_err(|_| "scan")?.verify(Some(head.hash)), Ok(head));
            Ok(())
        })?;
        Ok(())
    }
);

crate::ktest!(
    fn audit_sync_append_sleeps_when_ring_full() {
        use crate::{kassert, kassert_eq};
        let TestStore { device, .. } = test_store(33)?;
        let service = Arc::new(Service::new(device));
        for n in 0..QUEUE_SIZE {
            service.queue_denied_connect(n as u32, b"queued");
        }
        let output = Arc::new(SpinLock::new(None));
        let caller_output = output.clone();
        let caller_service = service.clone();
        let caller = sched::spawn("audit-full", move || {
            *caller_output.lock() = Some(caller_service.append(SyncKind::Step, 999, b"after full"));
        })
        .map_err(|_| "caller")?;
        // Wait for an actual WaitQueue block, not elapsed time or a yield count.
        while !service.changed.has_blocked_waiter(caller.thread()) && !caller.is_finished() {
            sched::yield_now();
        }
        let sleeping = service.changed.has_blocked_waiter(caller.thread());
        let dropped = service.ring.lock().dropped;
        let early = *output.lock();
        with_test_worker(service.clone(), |_| {
            caller.join();
            Ok(())
        })?;
        kassert!(sleeping);
        kassert_eq!(early, None);
        kassert_eq!(dropped, 0);
        kassert_eq!(output.lock().ok_or("result")?.map_err(|_| "append")?.seq, 257);
        let log = service.log.lock();
        let records = log.records_last(16).map_err(|_| "records")?;
        kassert_eq!(records.len(), 16);
        kassert_eq!(records[0].seq(), 242);
        kassert_eq!(records[15].seq(), 257);
        kassert_eq!(records[15].body(), b"after full");
        kassert_eq!(records[15].dropped(), 0);
        kassert!(records.windows(2).all(|pair| pair[0].time() <= pair[1].time()));
        kassert!(log.records_last(0).map_err(|_| "empty range")?.is_empty());
        Ok(())
    }
);

crate::ktest!(
    fn audit_denial_truncation_and_failed_append_preserve_drops() {
        use crate::{kassert, kassert_eq};
        use core::fmt::Write;
        let TestStore { store, device, .. } = test_store(1)?;
        let service = Service::new(device);
        let mut text = Text { bytes: [0; MAX_BODY], len: 0 };
        write!(text, "{}tail", "x".repeat(MAX_BODY + 20)).map_err(|_| "format")?;
        kassert_eq!(text.len, MAX_BODY);
        kassert_eq!(text.bytes, [b'x'; MAX_BODY]);
        service.queue_denied_connect(7, &text.bytes[..text.len]);
        kassert!(service.drain_one());
        let records = service.log.lock().records_last(1).map_err(|_| "record")?;
        kassert_eq!(records[0].body(), &[b'x'; MAX_BODY]);
        service.queue_denied_connect(7, &[0; MAX_BODY + 1]);
        kassert_eq!(service.ring.lock().dropped, 1);
        service.queue_denied_connect(7, b"with losses");
        kassert_eq!(service.ring.lock().dropped, 0);
        store.inject_flush_error(BlockError::Io);
        kassert!(service.drain_one());
        // The lost count is returned, plus this failed asynchronous record.
        kassert_eq!(service.ring.lock().dropped, 2);
        kassert_eq!(service.log.lock().failed, Some(Error::Device(BlockError::Io)));
        with_test_worker(Arc::new(service), |service| {
            kassert_eq!(service.append(SyncKind::Step, 7, b"failed sync"), Err(Error::Device(BlockError::Io)));
            kassert_eq!(service.ring.lock().dropped, 2);
            Ok(())
        })?;
        Ok(())
    }
);

crate::ktest!(
    fn audit_io_errors_trip_volume_device_latch() {
        use crate::vfs::ext4::{Ext4FileSystem, TripCause};
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, MemBlockDevice};
        use lumen_vfs::{DevId, FileSystem, VfsError};
        let before = crate::mm::heap::stats();
        for (flush, error) in [(false, BlockError::Io), (true, BlockError::Io), (false, BlockError::OutOfRange)] {
            let img = crate::vfs::build_minimal_ext4_image_blocks(64);
            let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
            base.seed(0, &img);
            // The kernel heap never shrinks. Keep this fault-only fixture small
            // and release staging bytes before allocating the store/cache.
            drop(img);
            let blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 8 + 1;
            let store = Arc::new(MemBlockDevice::new(512, blocks * 8));
            lumen_snap::format_store(&*store, [67; 16], 1).map_err(|_| "format")?;
            let (device, _) =
                SnapDevice::open_and_recover(base as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
                    .map_err(|_| "open")?;
            let cache = Arc::new(SleepMutex::new(
                BlockCache::new(device.clone() as Arc<dyn BlockDevice>, 64).map_err(|_| "cache")?,
            ));
            let fs = Ext4FileSystem::mount_with_snap(cache, DevId::makedev(0, 237), false, Some(device.clone()))
                .map_err(|_| "mount")?;
            fs.sync().map_err(|_| "sync")?;
            kassert_eq!(device.write_audit_sector(8, &[0; 512]), Err(BlockError::OutOfRange));
            kassert_eq!(fs.trip_cause(), None);
            if flush {
                store.inject_flush_error(error);
            } else {
                store.inject_write_error(error);
            }
            kassert_eq!(device.write_audit_sector(0, &[1; 512]), Err(error));
            kassert!(fs.read_only());
            kassert_eq!(fs.trip_cause(), Some(TripCause::Device));
            store.clear_logs();
            kassert_eq!(fs.root_inode().create(b"after-audit-failure", 0o644).err(), Some(VfsError::RoFs));
            kassert!(store.write_log().is_empty());
        }
        {
            use crate::vfs::ext4::ktest_util::{prepare_store_full_fixtures, snap_ext4_on, trip_store_full};
            use crate::vfs::ext4::{LiveUndoError, RefuseReason};
            let img = crate::vfs::build_minimal_ext4_image_blocks(256);
            let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
            base.seed(0, &img);
            drop(img);
            let blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 12 + 1;
            let store = Arc::new(MemBlockDevice::new(512, blocks * 8));
            lumen_snap::format_store(&*store, [68; 16], 1).map_err(|_| "format full store")?;
            let (device, fs, _root) = snap_ext4_on(
                base as Arc<dyn BlockDevice>,
                store.clone() as Arc<dyn BlockDevice>,
                4,
                |cache| Arc::new(SleepMutex::new(cache)),
                238,
                true,
            )?;
            let fixtures = prepare_store_full_fixtures(&fs, 12)?;
            device.take_snapshot("audit-full", 0).map_err(|_| "snapshot")?;
            trip_store_full(&fs, &device, &fixtures, 12)?;
            let service = Arc::new(Service::new(device.clone()));
            with_test_worker(service, |service| {
                kassert_eq!(service.append(SyncKind::Step, 7, b"pool full").map_err(|_| "audit while full")?.seq, 1);
                kassert_eq!(fs.trip_cause(), Some(TripCause::StoreFull));
                store.inject_write_error(BlockError::Io);
                kassert_eq!(service.append(SyncKind::Step, 7, b"device failed"), Err(Error::Device(BlockError::Io)));
                kassert_eq!(fs.trip_cause(), Some(TripCause::Device));
                kassert!(matches!(
                    fs.live_undo(&device, lumen_snap::UndoTarget::Latest),
                    Err(LiveUndoError::Refused(RefuseReason::ReadOnly))
                ));
                Ok(())
            })?;
        }
        // The weak volume association must not retain a mounted filesystem,
        // its cache, or the store after the last owner is dropped.
        let after = crate::mm::heap::stats();
        kassert_eq!((after.used, after.live), (before.used, before.live));
        Ok(())
    }
);
