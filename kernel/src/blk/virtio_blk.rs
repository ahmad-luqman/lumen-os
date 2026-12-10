//! `virtio-blk` PCI driver (`BlockDevice` implementation over `VirtQueue` + MSI-X).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use log::{info, warn};
use lumen_bcache::{
    BLOCK_SIZE, BlockCache, BlockCacheStats, BlockDevice, BlockError, BlockInfo, DEFAULT_CAPACITY, SECTOR_SIZE,
};
use lumen_pci::PciAddr;
use virtio_drivers::queue::VirtQueue;
use virtio_drivers::transport::{DeviceStatus, Transport};
use zerocopy::IntoBytes;

use crate::drivers::Driver;
use crate::pci::{self, DeviceInfo, DeviceResources};
use crate::sync::{SleepMutex, SpinLock};
use crate::virtio::{self, Doorbell, MissedRule, ProbeError, StatusHandle, VirtioHal, VirtioTransport, WaitError};

/// Maximum number of bound `virtio-blk` devices (each holds one static MSI-X [`Doorbell`]).
#[allow(dead_code)]
pub const MAX_BLK_DEVICES: usize = 4;

/// Driver table row for [`crate::drivers::DRIVERS`].
pub const DRIVER: Driver = Driver { name: "virtio-blk", matches, probe };

const VIRTIO_BLK: u16 = 2;
const QUEUE: u16 = 0;
const QUEUE_SIZE: usize = 16;
const BLK_REQUEST_WARN_NS: u64 = 5_000_000_000;
const BLK_REQUEST_TIMEOUT_NS: u64 = 120_000_000_000;

// virtio 1.2 §5.2.3 & §6 feature bits.
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_F_VERSION_1: u64 = 1 << 32;

// virtio 1.2 §5.2.4 config space byte offsets.
const CFG_CAPACITY_LOW: usize = 0;
const CFG_CAPACITY_HIGH: usize = 4;
const CFG_BLK_SIZE: usize = 20;

// virtio 1.2 §5.2.6 request types and status bytes.
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_NOT_READY: u8 = 3;

#[repr(C)]
#[derive(Clone, Copy, zerocopy::Immutable, zerocopy::IntoBytes)]
struct BlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

const _: () = assert!(core::mem::size_of::<BlkReqHeader>() == 16);

#[cfg(feature = "ktest")]
type WaitRecord = (&'static str, u64, (u64, u64));
#[cfg(feature = "ktest")]
static LAST_WAIT: SpinLock<Option<WaitRecord>> = SpinLock::new(None);
#[cfg(feature = "ktest")]
static LAST_LEAKED: SpinLock<Option<usize>> = SpinLock::new(None);

static BELLS: [Doorbell; MAX_BLK_DEVICES] = [const { Doorbell::new() }; MAX_BLK_DEVICES];

fn on_irq<const I: usize>() {
    BELLS[I].ring();
}

const IRQ_HANDLERS: [fn(); MAX_BLK_DEVICES] = [on_irq::<0>, on_irq::<1>, on_irq::<2>, on_irq::<3>];

/// Registered block device entry (driver + its 4 KiB [`BlockCache`]).
#[derive(Clone)]
pub struct BlkEntry {
    pub id: usize,
    pub dev: Arc<VirtioBlkDevice>,
    /// Reached only through [`Self::stats`] and [`Self::into_cache`]: a
    /// volume mounted on it reaches it through its own seam (`ext4`'s
    /// `LatchedCache`, #349), never through the registry. Uses trait-object
    /// backing (`Arc<dyn BlockDevice>`) so `SnapDevice` can wrap the root
    /// device between `BlockCache` and `VirtioBlkDevice` (#655).
    cache: Arc<SleepMutex<BlockCache<Arc<dyn BlockDevice>>>>,
}

impl BlkEntry {
    /// Its block cache's statistics, for `blk`.
    pub fn stats(&self) -> BlockCacheStats {
        self.cache.lock().stats()
    }

    /// Its block cache, for `vfs::init` alone, which mounts it behind the
    /// volume's seam.
    pub fn into_cache(self) -> Arc<SleepMutex<BlockCache<Arc<dyn BlockDevice>>>> {
        self.cache
    }
}

#[derive(Clone)]
enum SlotState {
    Free,
    Probing,
    Bound(BlkEntry),
}

static SLOTS: SpinLock<[SlotState; MAX_BLK_DEVICES]> = SpinLock::new([const { SlotState::Free }; MAX_BLK_DEVICES]);

struct SlotGuard {
    slot: Option<usize>,
}

impl SlotGuard {
    fn defuse(&mut self) {
        self.slot = None;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            let mut slots = SLOTS.lock();
            if matches!(slots[slot], SlotState::Probing) {
                slots[slot] = SlotState::Free;
            }
        }
    }
}

/// Snapshot of all bound `virtio-blk` devices in slot order.
pub fn devices() -> Vec<BlkEntry> {
    let slots = SLOTS.lock();
    slots
        .iter()
        .filter_map(|s| match s {
            SlotState::Bound(entry) => Some(entry.clone()),
            _ => None,
        })
        .collect()
}

/// Look up a bound `virtio-blk` device by logical id (`0..MAX_BLK_DEVICES`).
pub fn device(id: usize) -> Option<Arc<VirtioBlkDevice>> {
    let slots = SLOTS.lock();
    match slots.get(id) {
        Some(SlotState::Bound(entry)) => Some(entry.dev.clone()),
        _ => None,
    }
}

/// Replace the registered [`BlockCache`] for bound device `id` (used by
/// `vfs::init` when wrapping the root volume in [`crate::blk::SnapDevice`]).
pub fn replace_cache(id: usize, cache: Arc<SleepMutex<BlockCache<Arc<dyn BlockDevice>>>>) {
    let mut slots = SLOTS.lock();
    if let Some(SlotState::Bound(entry)) = slots.get_mut(id) {
        entry.cache = cache;
    }
}

fn matches(d: &DeviceInfo) -> bool {
    d.virtio_type() == Some(VIRTIO_BLK)
}

fn probe(res: DeviceResources) -> Result<(), ProbeError> {
    let slot = {
        let mut slots = SLOTS.lock();
        match slots.iter().position(|s| matches!(s, SlotState::Free)) {
            Some(idx) => {
                slots[idx] = SlotState::Probing;
                Some(idx)
            }
            None => None,
        }
    };
    let Some(slot) = slot else {
        info!(
            target: "blk",
            "{}: already {MAX_BLK_DEVICES} block devices bound; declining",
            res.info().addr
        );
        return Err(ProbeError::NotMine);
    };
    let mut guard = SlotGuard { slot: Some(slot) };
    let entry = bring_up(slot, res)?;
    {
        let mut slots = SLOTS.lock();
        slots[slot] = SlotState::Bound(entry);
    }
    guard.defuse();
    Ok(())
}

fn bring_up(slot: usize, res: DeviceResources) -> Result<BlkEntry, ProbeError> {
    let mut transport = virtio::transport(res, IRQ_HANDLERS[slot])?;
    let status = transport.status();
    let addr = transport.info().addr;

    transport.set_status(DeviceStatus::empty());
    transport.set_status(DeviceStatus::ACKNOWLEDGE | DeviceStatus::DRIVER);

    let offered = transport.read_device_features();
    let supported = VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_RO | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH;
    let negotiated = offered & supported;
    transport.write_driver_features(negotiated);
    transport.set_status(DeviceStatus::ACKNOWLEDGE | DeviceStatus::DRIVER | DeviceStatus::FEATURES_OK);
    if !status.get().contains(DeviceStatus::FEATURES_OK) {
        return Err(ProbeError::NotReady { status: status.raw() });
    }
    transport.set_guest_page_size(lumen_mm::FRAME_SIZE as u32);

    let sector_count = transport
        .read_consistent(|| {
            let lo: u32 = transport.read_config_space(CFG_CAPACITY_LOW)?;
            let hi: u32 = transport.read_config_space(CFG_CAPACITY_HIGH)?;
            Ok((u64::from(hi) << 32) | u64::from(lo))
        })
        .map_err(ProbeError::Device)?;
    if sector_count == 0 {
        return Err(ProbeError::Unusable(String::from("zero block capacity")));
    }

    let sector_size = if negotiated & VIRTIO_BLK_F_BLK_SIZE != 0 {
        transport.read_config_space::<u32>(CFG_BLK_SIZE).map_err(ProbeError::Device)?
    } else {
        SECTOR_SIZE as u32
    };
    if sector_size != SECTOR_SIZE as u32 {
        return Err(ProbeError::Unusable(format!("unsupported sector size {sector_size} (expected {SECTOR_SIZE})")));
    }

    if transport.max_queue_size(QUEUE) < QUEUE_SIZE as u32 {
        return Err(ProbeError::Unusable(format!(
            "virtqueue 0 max size {} < {QUEUE_SIZE}",
            transport.max_queue_size(QUEUE)
        )));
    }

    let queue =
        VirtQueue::<VirtioHal, QUEUE_SIZE>::new(&mut transport, QUEUE, false, false).map_err(ProbeError::Device)?;
    // Wrap `(transport, queue)` in `Inner` BEFORE `finish_init()` sets
    // `DRIVER_OK` so any subsequent `?` resets the transport before freeing
    // queue DMA frames.
    let mut inner = Inner { transport, queue };
    inner.transport.finish_init();
    virtio::check_device(&status)?;

    let info = BlockInfo {
        sector_size,
        sector_count,
        read_only: (negotiated & VIRTIO_BLK_F_RO) != 0,
        flush_supported: (negotiated & VIRTIO_BLK_F_FLUSH) != 0,
    };

    let dev = Arc::new(VirtioBlkDevice {
        slot,
        addr,
        info,
        status,
        failed: AtomicBool::new(false),
        reads: AtomicU64::new(0),
        writes: AtomicU64::new(0),
        flushes: AtomicU64::new(0),
        state: SleepMutex::new(Some(inner)),
        #[cfg(feature = "ktest")]
        wait_bounds: None,
        #[cfg(feature = "ktest")]
        wait_clock: None,
        #[cfg(feature = "ktest")]
        wait_bell: None,
    });
    let blk_dyn: Arc<dyn BlockDevice> = dev.clone();
    let cache = BlockCache::new(blk_dyn, DEFAULT_CAPACITY)
        .map_err(|e| ProbeError::Unusable(format!("block cache init: {e}")))?;
    let cache = Arc::new(SleepMutex::new(cache));

    let total_bytes = sector_count * u64::from(sector_size);
    info!(
        target: "blk",
        "{addr}: blk{slot} virtio-blk, {} sectors ({} KiB), ro={}, flush={}",
        info.sector_count,
        total_bytes / 1024,
        info.read_only,
        info.flush_supported
    );

    Ok(BlkEntry { id: slot, dev, cache })
}

/// Field order matters: `transport` drops (resetting the device and freeing
/// `DeviceResources`) before `queue` frees its DMA rings.
struct Inner {
    transport: VirtioTransport,
    queue: VirtQueue<VirtioHal, QUEUE_SIZE>,
}

/// Bound `virtio-blk` device implementing [`BlockDevice`].
pub struct VirtioBlkDevice {
    slot: usize,
    addr: PciAddr,
    info: BlockInfo,
    status: StatusHandle,
    failed: AtomicBool,
    reads: AtomicU64,
    writes: AtomicU64,
    flushes: AtomicU64,
    state: SleepMutex<Option<Inner>>,
    #[cfg(feature = "ktest")]
    wait_bounds: Option<(u64, u64)>,
    #[cfg(feature = "ktest")]
    wait_clock: Option<fn() -> u64>,
    #[cfg(feature = "ktest")]
    wait_bell: Option<&'static Doorbell>,
}

impl VirtioBlkDevice {
    /// PCI address of this block device.
    pub fn addr(&self) -> PciAddr {
        self.addr
    }

    /// Logical block device index (`0..MAX_BLK_DEVICES`).
    #[allow(dead_code)]
    pub fn id(&self) -> usize {
        self.slot
    }

    /// Whether the device has been retired after a fatal error or timeout.
    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Completed request counters `(reads, writes, flushes)`.
    #[allow(dead_code)]
    pub fn io_counts(&self) -> (u64, u64, u64) {
        (self.reads.load(Ordering::Relaxed), self.writes.load(Ordering::Relaxed), self.flushes.load(Ordering::Relaxed))
    }

    fn retire(&self, guard: &mut Option<Inner>, leaked: usize, why: &str) {
        // Drop `VirtioTransport` (resetting device & releasing DeviceResources)
        // BEFORE calling `pci::failed_after_bind`.
        drop(guard.take());
        self.failed.store(true, Ordering::Release);
        let msg = format!("{why} ({leaked} DMA runs leaked)");
        warn!(target: "blk", "{}: {msg}; device retired", self.addr);
        let _ = pci::failed_after_bind(self.addr, DRIVER.name, msg);
    }

    /// Warns once, polling at absolute sub-deadlines until completion or retirement.
    /// `ready` and `indices` describe the same queue, held by the caller.
    fn wait_request(
        &self,
        kind: &'static str,
        sector: u64,
        mut ready: impl FnMut() -> bool,
        indices: impl FnOnce() -> Option<(u16, u16)>,
    ) -> Result<(), WaitError> {
        let bounds = (BLK_REQUEST_WARN_NS, BLK_REQUEST_TIMEOUT_NS);
        #[cfg(feature = "ktest")]
        let bounds = self.wait_bounds.unwrap_or(bounds);
        #[cfg(feature = "ktest")]
        {
            *LAST_WAIT.lock() = Some((kind, sector, bounds));
        }
        let (warn_ns, timeout_ns) = bounds;
        let now = crate::time::now_ns as fn() -> u64;
        #[cfg(feature = "ktest")]
        let now = self.wait_clock.unwrap_or(now);
        let start = now();
        let bell = &BELLS[self.slot];
        #[cfg(feature = "ktest")]
        let bell = self.wait_bell.unwrap_or(bell);
        // Every stage shares the clock, bell, absolute start and missed-interrupt history.
        let mut rule = MissedRule::default();
        let mut wait_stage = |deadline, ready: &mut dyn FnMut() -> bool| {
            self.status.wait_for_deadline(bell, &mut rule, start, deadline, ready, now)
        };
        let timeout = start.saturating_add(timeout_ns);
        let mut deadline = start.saturating_add(warn_ns).min(timeout);
        match wait_stage(deadline, &mut ready) {
            Err(WaitError::Timeout { status, .. }) => {
                let indices = indices();
                if ready() {
                    return Ok(());
                }
                let avail = indices.as_ref().map_or(&"?" as &dyn core::fmt::Display, |(a, _)| a);
                let used = indices.as_ref().map_or(&"?" as &dyn core::fmt::Display, |(_, u)| u);
                let addr = self.addr;
                let warn_ms = warn_ns / 1_000_000;
                let missed = bell.missed();
                warn!(target: "blk", "{addr}: request {kind} sector {sector} still waiting after {warn_ms} ms (avail {avail}, used {used}, status {status:#04x}, missed interrupts {missed})");
                loop {
                    deadline = deadline.saturating_add(warn_ns).min(timeout);
                    match wait_stage(deadline, &mut ready) {
                        Err(WaitError::Timeout { waited_ns, .. }) if waited_ns < timeout_ns => continue,
                        Ok(()) => {
                            let ms = now().saturating_sub(start) / 1_000_000;
                            info!(target: "blk", "{addr}: request {kind} sector {sector} completed after {ms} ms");
                            return Ok(());
                        }
                        result => return result,
                    }
                }
            }
            result => result,
        }
    }

    /// Returns the live queue after waiting, or retires it before returning an error.
    fn await_used<'a>(
        &self,
        guard: &'a mut Option<Inner>,
        kind: &'static str,
        sector: u64,
        leaked: usize,
    ) -> Result<&'a mut Inner, BlockError> {
        let inner = guard.as_mut().expect("caller posted buffers on the live queue under this guard");
        let result = self.wait_request(kind, sector, || inner.queue.can_pop(), || inner.transport.queue_indices(QUEUE));
        self.finish_wait(guard, leaked, result)?;
        // Only an error takes the inner out of the guard.
        Ok(guard.as_mut().expect("successful wait preserves the live queue"))
    }

    fn finish_wait(
        &self,
        guard: &mut Option<Inner>,
        leaked: usize,
        result: Result<(), WaitError>,
    ) -> Result<(), BlockError> {
        #[cfg(feature = "ktest")]
        {
            *LAST_LEAKED.lock() = Some(leaked);
        }
        result.map_err(|e| {
            self.retire(guard, leaked, &format!("{e}"));
            match e {
                WaitError::Timeout { .. } => BlockError::Timeout,
                WaitError::NeedsReset { .. } | WaitError::Failed { .. } => BlockError::DeviceFailed,
            }
        })
    }

    fn validate_range(&self, lba: u64, len: usize) -> Result<(), BlockError> {
        if len == 0 || !len.is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::Unaligned);
        }
        let sectors = (len / SECTOR_SIZE) as u64;
        let end = lba.checked_add(sectors).ok_or(BlockError::OutOfRange)?;
        if end > self.info.sector_count {
            return Err(BlockError::OutOfRange);
        }
        Ok(())
    }
}

impl BlockDevice for VirtioBlkDevice {
    fn info(&self) -> BlockInfo {
        self.info
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.validate_range(lba, buf.len())?;
        let mut guard = self.state.lock();
        if guard.is_none() {
            return Err(BlockError::DeviceFailed);
        }

        let mut cur_lba = lba;
        for chunk in buf.chunks_mut(BLOCK_SIZE) {
            let hdr = BlkReqHeader { req_type: VIRTIO_BLK_T_IN.to_le(), reserved: 0, sector: cur_lba.to_le() };
            let mut status_byte = [VIRTIO_BLK_S_NOT_READY; 1];
            let expected_len = chunk.len() + 1;

            let inner = guard.as_mut().ok_or(BlockError::DeviceFailed)?;
            let inputs = [hdr.as_bytes()];
            let mut outputs = [&mut *chunk, &mut status_byte[..]];
            // SAFETY: `inputs` and `outputs` stay alive and untouched until
            // `pop_used` succeeds with `token`, or the device is retired
            // (resetting it before these buffers go out of scope).
            let token = unsafe { inner.queue.add(&inputs, &mut outputs) }.map_err(|_| BlockError::Io)?;
            if inner.queue.should_notify() {
                inner.transport.notify(QUEUE);
            }

            let inner = self.await_used(&mut guard, "read", cur_lba, 3)?;

            // SAFETY: same buffers passed to `add` for `token`.
            let used_len = match unsafe { inner.queue.pop_used(token, &inputs, &mut outputs) } {
                Ok(n) => n,
                Err(e) => {
                    let why = format!("virtqueue pop_used: {e}");
                    self.retire(&mut guard, 3, &why);
                    return Err(BlockError::Io);
                }
            };

            if used_len as usize != expected_len || status_byte[0] != VIRTIO_BLK_S_OK {
                return Err(BlockError::Io);
            }
            cur_lba += (chunk.len() / SECTOR_SIZE) as u64;
        }

        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.info.read_only {
            return Err(BlockError::ReadOnly);
        }
        self.validate_range(lba, buf.len())?;
        let mut guard = self.state.lock();
        if guard.is_none() {
            return Err(BlockError::DeviceFailed);
        }

        let mut cur_lba = lba;
        for chunk in buf.chunks(BLOCK_SIZE) {
            let hdr = BlkReqHeader { req_type: VIRTIO_BLK_T_OUT.to_le(), reserved: 0, sector: cur_lba.to_le() };
            let mut status_byte = [VIRTIO_BLK_S_NOT_READY; 1];

            let inner = guard.as_mut().ok_or(BlockError::DeviceFailed)?;
            let inputs = [hdr.as_bytes(), chunk];
            let mut outputs = [&mut status_byte[..]];
            // SAFETY: `inputs` and `outputs` stay alive and untouched until
            // `pop_used` succeeds with `token`, or the device is retired
            // (resetting it before these buffers go out of scope).
            let token = unsafe { inner.queue.add(&inputs, &mut outputs) }.map_err(|_| BlockError::Io)?;
            if inner.queue.should_notify() {
                inner.transport.notify(QUEUE);
            }

            let inner = self.await_used(&mut guard, "write", cur_lba, 3)?;

            // SAFETY: same buffers passed to `add` for `token`.
            let used_len = match unsafe { inner.queue.pop_used(token, &inputs, &mut outputs) } {
                Ok(n) => n,
                Err(e) => {
                    let why = format!("virtqueue pop_used: {e}");
                    self.retire(&mut guard, 3, &why);
                    return Err(BlockError::Io);
                }
            };

            if used_len < 1 || status_byte[0] != VIRTIO_BLK_S_OK {
                return Err(BlockError::Io);
            }
            cur_lba += (chunk.len() / SECTOR_SIZE) as u64;
        }

        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        if self.failed.load(Ordering::Acquire) {
            return Err(BlockError::DeviceFailed);
        }
        if self.info.read_only || !self.info.flush_supported {
            return Ok(());
        }
        let mut guard = self.state.lock();
        let inner = guard.as_mut().ok_or(BlockError::DeviceFailed)?;

        let hdr = BlkReqHeader { req_type: VIRTIO_BLK_T_FLUSH.to_le(), reserved: 0, sector: 0 };
        let mut status_byte = [VIRTIO_BLK_S_NOT_READY; 1];
        let inputs = [hdr.as_bytes()];
        let mut outputs = [&mut status_byte[..]];
        // SAFETY: `inputs` and `outputs` stay alive and untouched until `pop_used`
        // succeeds or the device is retired (reset).
        let token = unsafe { inner.queue.add(&inputs, &mut outputs) }.map_err(|_| BlockError::Io)?;
        if inner.queue.should_notify() {
            inner.transport.notify(QUEUE);
        }

        let inner = self.await_used(&mut guard, "flush", 0, 2)?;

        // SAFETY: same buffers passed to `add` for `token`.
        let used_len = match unsafe { inner.queue.pop_used(token, &inputs, &mut outputs) } {
            Ok(n) => n,
            Err(e) => {
                let why = format!("virtqueue pop_used: {e}");
                self.retire(&mut guard, 2, &why);
                return Err(BlockError::Io);
            }
        };

        if used_len < 1 || status_byte[0] != VIRTIO_BLK_S_OK {
            return Err(BlockError::Io);
        }
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

// Synthetic devices exercise the production wait and retirement paths without
// retiring a mounted disk or handing any buffers to DMA.
#[cfg(feature = "ktest")]
mod wait_tests {
    use super::*;
    use core::sync::atomic::AtomicU8;

    pub static CLOCK: AtomicU64 = AtomicU64::new(0);
    pub static STATUS: AtomicU8 = AtomicU8::new(0x0f);
    pub const TICK: u64 = 1_000_000;
    pub const BASE: u64 = 1000 * TICK;

    fn now() -> u64 {
        CLOCK.fetch_add(TICK, Ordering::Relaxed)
    }

    pub fn device(function: u8) -> VirtioBlkDevice {
        CLOCK.store(BASE, Ordering::Relaxed);
        STATUS.store(0x0f, Ordering::Relaxed);
        VirtioBlkDevice {
            slot: MAX_BLK_DEVICES - 1,
            addr: PciAddr::new(0, 0x80, 30, function).expect("test PCI address"),
            info: BlockInfo { sector_size: 512, sector_count: 1, read_only: false, flush_supported: true },
            status: StatusHandle::ktest_reading(&STATUS, None),
            failed: AtomicBool::new(false),
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
            state: SleepMutex::new(None),
            wait_bounds: Some((5 * TICK, 120 * TICK)),
            wait_clock: Some(now),
            wait_bell: None,
        }
    }

    pub fn log() -> String {
        let mut bytes = alloc::vec![0; crate::klog::RING_BYTES];
        let (n, _) = crate::klog::copy_recent(&mut bytes);
        String::from_utf8(bytes[..n].to_vec()).expect("UTF-8 log")
    }
}

crate::ktest!(
    fn blk_slow_request_warns_and_completes() {
        use crate::{kassert, kassert_eq};
        use wait_tests::*;
        // The diagnostic reads the actual split-ring indices, including
        // wrapping counters, rather than descriptor tokens or queue size.
        let real = crate::blk::device(0).ok_or("no blk device")?;
        let indices =
            || real.state.lock().as_mut().expect("live device").transport.queue_indices(QUEUE).expect("live DMA");
        let before = indices();
        let bounds = (5_000_000_000, 120_000_000_000);
        let mut sector = [0; SECTOR_SIZE];
        *LAST_WAIT.lock() = None;
        *LAST_LEAKED.lock() = None;
        real.read_sectors(5, &mut sector).map_err(|_| "read for queue indices")?;
        kassert_eq!(*LAST_WAIT.lock(), Some(("read", 5, bounds)));
        kassert_eq!(*LAST_LEAKED.lock(), Some(3));
        kassert_eq!(indices(), (before.0.wrapping_add(1), before.1.wrapping_add(1)));
        *LAST_WAIT.lock() = None;
        *LAST_LEAKED.lock() = None;
        real.write_sectors(5, &sector).map_err(|_| "write for wait wiring")?;
        kassert_eq!(*LAST_WAIT.lock(), Some(("write", 5, bounds)));
        kassert_eq!(*LAST_LEAKED.lock(), Some(3));
        *LAST_WAIT.lock() = None;
        *LAST_LEAKED.lock() = None;
        real.flush().map_err(|_| "flush for wait wiring")?;
        kassert_eq!(*LAST_WAIT.lock(), Some(("flush", 0, bounds)));
        kassert_eq!(*LAST_LEAKED.lock(), Some(2));
        // Mutants: pass lba instead of cur_lba to either chunk's wait.
        let mut chunks = alloc::vec![0; 2 * BLOCK_SIZE];
        *LAST_WAIT.lock() = None;
        real.read_sectors(5, &mut chunks).map_err(|_| "two-chunk read for wait wiring")?;
        kassert_eq!(*LAST_WAIT.lock(), Some(("read", 13, bounds)));
        *LAST_WAIT.lock() = None;
        real.write_sectors(5, &chunks).map_err(|_| "two-chunk write for wait wiring")?;
        kassert_eq!(*LAST_WAIT.lock(), Some(("write", 13, bounds)));
        // Pin production policy; the injected clock scales seconds to ms.
        kassert_eq!(BLK_REQUEST_WARN_NS, 5_000_000_000);
        kassert_eq!(BLK_REQUEST_TIMEOUT_NS, 120_000_000_000);
        for (function, kind) in ["read", "write", "flush"].into_iter().enumerate() {
            let dev = wait_tests::device(function as u8);
            // Mutants: warning/completion log on the fast path; constant missed count.
            kassert_eq!(dev.wait_request(kind, 16, || true, || panic!("completed request warned")), Ok(()));
            kassert!(!wait_tests::log().contains(&format!("{}: request {kind} sector 16", dev.addr)));
            BELLS[dev.slot].ktest_set_missed(2);
            CLOCK.store(BASE, Ordering::Relaxed);
            let mut warned = 0;
            let mut warned_at = 0;
            // Mutants: start = 0, drop start from either deadline, or log
            // uptime / the sub-deadline instead of elapsed completion time.
            let result = dev.wait_request(
                kind,
                17,
                || CLOCK.load(Ordering::Relaxed) >= BASE + 18 * TICK,
                || {
                    warned += 1;
                    warned_at = CLOCK.load(Ordering::Relaxed);
                    Some((7, 6))
                },
            );
            kassert_eq!(result, Ok(()));
            kassert_eq!(dev.finish_wait(&mut dev.state.lock(), 0, result), Ok(()));
            kassert!(!dev.is_failed());
            kassert_eq!(warned, 1);
            kassert_eq!(warned_at, BASE + 6 * TICK); // one tick past the 5 ms clock read
            let log = wait_tests::log();
            let line = format!(
                "WARN  blk: {}: request {kind} sector 17 still waiting after 5 ms (avail 7, used 6, status 0x0f, missed interrupts 2)\n",
                dev.addr
            );
            kassert_eq!(log.matches(line.as_str()).count(), 1);
            kassert_eq!(log.matches(&format!("{}: request {kind} sector 17 still waiting", dev.addr)).count(), 1);
            kassert_eq!(
                log.matches(&format!("INFO  blk: {}: request {kind} sector 17 completed after 18 ms\n", dev.addr))
                    .count(),
                1
            );
            kassert!(!log.contains(&format!("{}: the device didn't answer", dev.addr)));
        }
        Ok(())
    }
);

crate::ktest!(
    fn blk_unanswered_request_retires_at_the_bound() {
        use crate::{kassert, kassert_eq};
        use wait_tests::*;
        let dev = wait_tests::device(3);
        let mut warned_at = 0;
        let result = dev.wait_request(
            "flush",
            0,
            || false,
            || {
                warned_at = CLOCK.load(Ordering::Relaxed);
                // Time spent producing the warning must not extend the final deadline.
                CLOCK.store(BASE + 40 * TICK, Ordering::Relaxed);
                Some((8, 7))
            },
        );
        kassert_eq!(warned_at, BASE + 6 * TICK);
        kassert_eq!(result, Err(WaitError::Timeout { waited_ns: 120 * TICK, status: 0x0f }));
        // Mutant: restarting both stage 2's start and budget after the warning.
        kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + 121 * TICK);
        kassert_eq!(dev.finish_wait(&mut dev.state.lock(), 0, result), Err(BlockError::Timeout));
        kassert!(dev.is_failed());
        kassert_eq!(dev.flush(), Err(BlockError::DeviceFailed));
        kassert_eq!(dev.read_sectors(0, &mut [0; SECTOR_SIZE]), Err(BlockError::DeviceFailed));
        kassert_eq!(dev.write_sectors(0, &[0; SECTOR_SIZE]), Err(BlockError::DeviceFailed));
        let log = wait_tests::log();
        kassert_eq!(log.matches(&format!("WARN  blk: {}: request flush sector 0 still waiting", dev.addr)).count(), 1);
        kassert_eq!(
            log.matches(&format!(
                "WARN  blk: {}: the device didn't answer in 120 ms (status 0x0f) (0 DMA runs leaked); device retired\n",
                dev.addr
            ))
            .count(),
            1
        );

        // Mutant: omit min(timeout) when the budget is not a whole number
        // of poll intervals; the last poll must end at 12T, not 15T.
        let mut capped = wait_tests::device(3);
        capped.wait_bounds = Some((5 * TICK, 12 * TICK));
        kassert_eq!(
            capped.wait_request("read", 25, || false, || None),
            Err(WaitError::Timeout { waited_ns: 12 * TICK, status: 0x0f })
        );
        kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + 13 * TICK);

        // Fault bits terminate on the next look in either stage.
        for status in [0x8f, 0x4f] {
            for fault_at in [0, 20 * TICK] {
                let dev = wait_tests::device(4);
                let mut warnings = 0;
                let result = dev.wait_request(
                    "read",
                    0,
                    || {
                        if CLOCK.load(Ordering::Relaxed) >= BASE + fault_at {
                            STATUS.store(status, Ordering::Relaxed);
                        }
                        false
                    },
                    || {
                        warnings += 1;
                        Some((1, 0))
                    },
                );
                let expected =
                    if status == 0x8f { WaitError::Failed { status } } else { WaitError::NeedsReset { status } };
                kassert_eq!(result, Err(expected));
                kassert_eq!(warnings, usize::from(fault_at != 0));
                kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + fault_at.max(TICK));
                kassert_eq!(dev.finish_wait(&mut dev.state.lock(), 0, result), Err(BlockError::DeviceFailed));
                kassert!(dev.is_failed());
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn blk_stage_two_recovers_a_missed_interrupt() {
        use crate::{kassert, kassert_eq};
        use wait_tests::*;
        static BELL: Doorbell = Doorbell::ktest_with_clock(|deadline| CLOCK.store(deadline, Ordering::Relaxed));
        let mut dev = wait_tests::device(5);
        dev.wait_bell = Some(&BELL);
        let missed = BELL.missed();
        // Mutants: a single 120T stage, dropping the bell/MissedRule, or
        // polling relative to now instead of the original start.
        let result =
            dev.wait_request("read", 21, || CLOCK.load(Ordering::Relaxed) >= BASE + 12 * TICK, || Some((1, 0)));
        kassert_eq!(result, Ok(()));
        kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + 16 * TICK); // completion log reads 15T
        kassert_eq!(BELL.missed(), missed + 1);
        kassert_eq!(BELL.rings(), 0);
        kassert!(!dev.is_failed());

        // Mutant: reset MissedRule between stages. Complete at stage 2's
        // first look, after the post-indices recheck still found no answer.
        let mut dev = wait_tests::device(5);
        dev.wait_bell = Some(&BELL);
        let indices_read = core::cell::Cell::new(false);
        let mut after_indices = 0;
        let missed = BELL.missed();
        let result = dev.wait_request(
            "read",
            26,
            || {
                if indices_read.get() {
                    after_indices += 1;
                }
                after_indices == 2
            },
            || {
                indices_read.set(true);
                Some((1, 0))
            },
        );
        kassert_eq!(result, Ok(()));
        kassert_eq!(after_indices, 2);
        kassert_eq!(BELL.missed(), missed + 1);
        kassert_eq!(BELL.rings(), 0);
        kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + 7 * TICK);
        Ok(())
    }
);

crate::ktest!(
    fn blk_stage_two_observes_fault_at_next_poll() {
        use crate::{kassert, kassert_eq};
        use wait_tests::*;
        static BELL: Doorbell = Doorbell::ktest_with_clock(|deadline| CLOCK.store(deadline, Ordering::Relaxed));
        // Mutants: one long stage-2 wait, ignoring either fault bit, or
        // continuing after a fault until the full retirement deadline.
        for status in [0x8f, 0x4f] {
            let mut dev = wait_tests::device(6);
            dev.wait_bell = Some(&BELL);
            let result = dev.wait_request(
                "write",
                22,
                || {
                    if CLOCK.load(Ordering::Relaxed) >= BASE + 12 * TICK {
                        STATUS.store(status, Ordering::Relaxed);
                    }
                    false
                },
                || Some((1, 0)),
            );
            let expected = if status == 0x8f { WaitError::Failed { status } } else { WaitError::NeedsReset { status } };
            kassert_eq!(result, Err(expected));
            kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + 15 * TICK);
            kassert_eq!(dev.finish_wait(&mut dev.state.lock(), 3, result), Err(BlockError::DeviceFailed));
            kassert!(dev.is_failed());
            kassert_eq!(BELL.rings(), 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn blk_missing_indices_do_not_prevent_completion_or_retirement() {
        use crate::{kassert, kassert_eq};
        use wait_tests::*;
        // Mutants: unwrap missing diagnostics, omit '?' or change the given
        // leaked count in the retirement message. Per-kind call-site counts
        // are pinned by LAST_LEAKED in blk_slow_request_warns_and_completes.
        for (kind, leaked) in [("read", 3), ("write", 3), ("flush", 2)] {
            for complete in [true, false] {
                let dev = wait_tests::device(7);
                let sector = if complete { 23 } else { 24 };
                let result = dev.wait_request(
                    kind,
                    sector,
                    || complete && CLOCK.load(Ordering::Relaxed) >= BASE + 20 * TICK,
                    || None,
                );
                let finished = dev.finish_wait(&mut dev.state.lock(), leaked, result);
                kassert_eq!(finished, if complete { Ok(()) } else { Err(BlockError::Timeout) });
                kassert_eq!(dev.is_failed(), !complete);
                let log = wait_tests::log();
                kassert!(log.contains(&format!(
                    "{}: request {kind} sector {sector} still waiting after 5 ms (avail ?, used ?,",
                    dev.addr
                )));
                if !complete {
                    kassert!(log.contains(&format!("{}: the device didn't answer in 120 ms (status 0x0f) ({leaked} DMA runs leaked); device retired", dev.addr)));
                }
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn blk_completion_during_indices_read_does_not_warn() {
        use crate::{kassert, kassert_eq};
        use wait_tests::*;
        let dev = wait_tests::device(0);
        let ready = core::cell::Cell::new(false);
        // Mutant: omit the post-indices ready check, logging a spurious
        // warning and completion for a request already answered.
        let result = dev.wait_request(
            "read",
            27,
            || ready.get(),
            || {
                ready.set(true);
                Some((9, 9))
            },
        );
        kassert_eq!(result, Ok(()));
        kassert!(ready.get());
        kassert_eq!(CLOCK.load(Ordering::Relaxed), BASE + 6 * TICK);
        kassert!(!wait_tests::log().contains(&format!("{}: request read sector 27", dev.addr)));
        kassert!(!dev.is_failed());
        Ok(())
    }
);
