use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::{Ref, RefCell, RefMut};
use core::ops::{Deref, DerefMut};

use crate::{BLOCK_SIZE, BlockDevice, BlockError, BlockInfo, DEFAULT_CAPACITY};

/// Runtime statistics snapshot from [`BlockCache::stats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockCacheStats {
    /// Maximum number of 4 KiB blocks the cache can hold.
    pub capacity: usize,
    /// Number of valid cached blocks currently resident.
    pub cached: usize,
    /// Number of resident blocks currently pinned (`pin_count > 0`).
    pub pinned: usize,
    /// Number of resident blocks with uncommitted dirty data.
    pub dirty: usize,
    /// Cache hits across `pin`, `pin_mut`, `read_at`, and `write_at`.
    pub hits: u64,
    /// Cache misses across `pin`, `pin_mut`, `read_at`, and `write_at`.
    pub misses: u64,
    /// Number of clean/flushed resident blocks evicted to make room.
    pub evictions: u64,
    /// Number of dirty block writebacks issued to the underlying device.
    pub writebacks: u64,
    /// Number of block writebacks and flushes the device failed
    /// ([`BlockCache::writeback_failures`]).
    pub writeback_failures: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Empty,
    Occupied { block_id: u64, dirty: bool },
}

struct Slot {
    state: SlotState,
    pin_count: usize,
    prev: Option<usize>,
    next: Option<usize>,
    /// Empty until its 4 KiB buffer is allocated (slot 0 is pre-allocated in
    /// [`CacheInner::new`]; additional slots allocate lazily via fallible
    /// `try_reserve_exact(BLOCK_SIZE)` and fall back to LRU eviction on OOM).
    data: RefCell<Vec<u8>>,
}

impl Slot {
    fn unallocated() -> Self {
        Self { state: SlotState::Empty, pin_count: 0, prev: None, next: None, data: RefCell::new(Vec::new()) }
    }

    fn try_alloc_buf(&mut self) -> bool {
        let buf = self.data.get_mut();
        if !buf.is_empty() {
            return true;
        }
        if buf.try_reserve_exact(BLOCK_SIZE).is_err() {
            return false;
        }
        buf.resize(BLOCK_SIZE, 0);
        true
    }
}

/// Fixed-capacity open-addressing hash table mapping `block_id -> slot_idx`.
///
/// Allocated once in [`CacheInner::new`] with a power-of-two bucket array of at
/// least `2 * capacity` entries (load factor <= 0.5) and backward-shift
/// deletion so lookups, inserts, removals, and clears perform zero heap
/// allocations for the lifetime of the cache (#658).
struct SlotIndex {
    buckets: Box<[Option<(u64, usize)>]>,
    mask: usize,
    len: usize,
}

impl SlotIndex {
    fn new(capacity: usize) -> Self {
        let table_len = capacity.saturating_mul(2).max(2).next_power_of_two();
        Self { buckets: alloc::vec![None; table_len].into_boxed_slice(), mask: table_len - 1, len: 0 }
    }

    #[inline]
    fn hash(&self, key: u64) -> usize {
        let mut x = key.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        (x ^ (x >> 31)) as usize & self.mask
    }

    fn get(&self, key: u64) -> Option<usize> {
        let mut pos = self.hash(key);
        while let Some((k, v)) = self.buckets[pos] {
            if k == key {
                return Some(v);
            }
            pos = (pos + 1) & self.mask;
        }
        None
    }

    fn contains_key(&self, key: u64) -> bool {
        self.get(key).is_some()
    }

    fn insert(&mut self, key: u64, value: usize) {
        debug_assert!(self.len < self.buckets.len() - 1);
        let mut pos = self.hash(key);
        loop {
            match self.buckets[pos] {
                Some((k, _)) if k == key => {
                    self.buckets[pos] = Some((key, value));
                    return;
                }
                Some(_) => pos = (pos + 1) & self.mask,
                None => {
                    self.buckets[pos] = Some((key, value));
                    self.len += 1;
                    return;
                }
            }
        }
    }

    fn remove(&mut self, key: u64) -> Option<usize> {
        let mut pos = self.hash(key);
        let removed = loop {
            match self.buckets[pos] {
                Some((k, v)) if k == key => break v,
                Some(_) => pos = (pos + 1) & self.mask,
                None => return None,
            }
        };
        self.buckets[pos] = None;
        self.len -= 1;
        // Backward-shift deletion preserves linear-probe chains without tombstones.
        let mut hole = pos;
        let mut cur = (hole + 1) & self.mask;
        while let Some((k, v)) = self.buckets[cur] {
            let ideal = self.hash(k);
            let dist_cur = cur.wrapping_sub(ideal) & self.mask;
            let dist_hole = hole.wrapping_sub(ideal) & self.mask;
            if dist_hole < dist_cur {
                self.buckets[hole] = Some((k, v));
                self.buckets[cur] = None;
                hole = cur;
            }
            cur = (cur + 1) & self.mask;
        }
        Some(removed)
    }

    fn clear(&mut self) {
        self.buckets.fill(None);
        self.len = 0;
    }

    fn len(&self) -> usize {
        self.len
    }

    fn iter(&self) -> impl Iterator<Item = (u64, usize)> + '_ {
        self.buckets.iter().filter_map(|b| *b)
    }
}

/// Whether a cache writes back to its device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Writeback {
    Running,
    /// [`BlockCache::stop_writeback`], or a failure under
    /// [`BlockCache::stop_writeback_on_failure`]: nothing is written to the
    /// device or flushed; writes into the cache are still taken.
    Stopped,
    /// [`BlockCache::freeze`]: stopped, and writes into the cache refused.
    Frozen,
}

struct CacheInner {
    capacity: usize,
    /// Fixed-length slot array (`slots[..allocated_slots]` have 4 KiB buffers).
    /// Stored as a `Box<[Slot]>` so slot addresses never move across borrows.
    slots: Box<[Slot]>,
    allocated_slots: usize,
    free_slots: Vec<usize>,
    index: SlotIndex,
    mru_head: Option<usize>,
    lru_tail: Option<usize>,
    needs_device_flush: bool,
    writeback: Writeback,
    /// [`BlockCache::stop_writeback_on_failure`]: the first failed device
    /// write or flush stops writeback.
    stop_on_failure: bool,
    /// The first device write or flush that failed ([`BlockCache::first_failure`]).
    first_failure: Option<BlockError>,
    hits: u64,
    misses: u64,
    evictions: u64,
    writebacks: u64,
    writeback_failures: u64,
}

impl CacheInner {
    fn new(capacity: usize) -> Self {
        let mut slots_vec = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            slots_vec.push(Slot::unallocated());
        }
        let mut slots = slots_vec.into_boxed_slice();
        // Pre-allocate slot 0 so even a cold cache can serve misses via LRU
        // eviction without allocating under a post-commit no-allocation window.
        assert!(slots[0].try_alloc_buf(), "initial block cache slot allocation failed");
        let mut free_slots = Vec::with_capacity(capacity);
        free_slots.push(0);
        Self {
            capacity,
            slots,
            allocated_slots: 1,
            free_slots,
            index: SlotIndex::new(capacity),
            mru_head: None,
            lru_tail: None,
            needs_device_flush: false,
            writeback: Writeback::Running,
            stop_on_failure: false,
            first_failure: None,
            hits: 0,
            misses: 0,
            evictions: 0,
            writebacks: 0,
            writeback_failures: 0,
        }
    }

    fn unlink(&mut self, idx: usize) {
        let prev = self.slots[idx].prev;
        let next = self.slots[idx].next;
        match prev {
            Some(p) => self.slots[p].next = next,
            None => self.mru_head = next,
        }
        match next {
            Some(n) => self.slots[n].prev = prev,
            None => self.lru_tail = prev,
        }
        self.slots[idx].prev = None;
        self.slots[idx].next = None;
    }

    fn link_mru(&mut self, idx: usize) {
        debug_assert!(self.slots[idx].prev.is_none() && self.slots[idx].next.is_none());
        let old_head = self.mru_head;
        self.slots[idx].prev = None;
        self.slots[idx].next = old_head;
        match old_head {
            Some(h) => self.slots[h].prev = Some(idx),
            None => self.lru_tail = Some(idx),
        }
        self.mru_head = Some(idx);
    }

    fn touch_mru(&mut self, idx: usize) {
        if self.mru_head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.link_mru(idx);
    }

    /// The least recently used unpinned slot; a clean one while writeback
    /// is stopped (a dirty one would be written back first).
    fn find_lru_unpinned(&self) -> Option<usize> {
        let mut cur = self.lru_tail;
        while let Some(idx) = cur {
            let evictable = self.writeback == Writeback::Running
                || matches!(self.slots[idx].state, SlotState::Occupied { dirty: false, .. });
            if self.slots[idx].pin_count == 0 && evictable {
                return Some(idx);
            }
            cur = self.slots[idx].prev;
        }
        None
    }
}

/// Fixed-capacity 4 KiB LRU block cache over any [`BlockDevice`].
///
/// Uses interior mutability (`RefCell`) rather than an IRQ-off spinlock so
/// callers (serialized externally by a sleeping mutex in the kernel) never
/// hold a spinlock across blocking [`BlockDevice`] I/O.
pub struct BlockCache<B: BlockDevice> {
    device: B,
    info: BlockInfo,
    sectors_per_block: u64,
    total_bytes: u64,
    total_blocks: u64,
    inner: RefCell<CacheInner>,
    /// One block's room for [`Self::read_uncached`]'s partial blocks:
    /// allocated with the cache, so nothing is allocated (or put on the
    /// stack) on that path.
    scratch: RefCell<Box<[u8]>>,
}

impl<B: BlockDevice> BlockCache<B> {
    /// Create a block cache with `capacity` 4 KiB block slots.
    pub fn new(device: B, capacity: usize) -> Result<Self, BlockError> {
        if capacity == 0 {
            return Err(BlockError::CacheFull);
        }
        let info = device.info();
        let sector_size = info.sector_size as usize;
        if !(512..=BLOCK_SIZE).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err(BlockError::Unaligned);
        }
        if info.sector_count == 0 {
            return Err(BlockError::OutOfRange);
        }
        let total_bytes = info.sector_count.checked_mul(u64::from(info.sector_size)).ok_or(BlockError::OutOfRange)?;
        let sectors_per_block = (BLOCK_SIZE / sector_size) as u64;
        let total_blocks = info.sector_count.div_ceil(sectors_per_block);

        Ok(Self {
            device,
            info,
            sectors_per_block,
            total_bytes,
            total_blocks,
            inner: RefCell::new(CacheInner::new(capacity)),
            scratch: RefCell::new(alloc::vec![0u8; BLOCK_SIZE].into_boxed_slice()),
        })
    }

    /// Create a block cache with [`DEFAULT_CAPACITY`] (1024 blocks = 4 MiB).
    pub fn with_default_capacity(device: B) -> Result<Self, BlockError> {
        Self::new(device, DEFAULT_CAPACITY)
    }

    /// Underlying device geometry and capability flags.
    pub fn info(&self) -> BlockInfo {
        self.info
    }

    /// Total device capacity in bytes.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Total number of 4 KiB blocks (including any partial tail block).
    pub fn total_blocks(&self) -> u64 {
        self.total_blocks
    }

    /// Borrow the underlying device.
    pub fn device(&self) -> &B {
        &self.device
    }

    /// Consume the cache and return the underlying device.
    pub fn into_device(self) -> B {
        self.device
    }

    /// Whether dirty writes have hit the device since the last successful [`BlockDevice::flush`].
    pub fn needs_device_flush(&self) -> bool {
        self.inner.borrow().needs_device_flush
    }

    /// Write nothing more to the device or flush it, for good unless
    /// thawed by test utilities, while still taking writes into the cache:
    /// [`Self::sync`] and [`Self::flush_blocks`] return
    /// [`BlockError::ReadOnly`] without writing or flushing anything, and
    /// eviction takes only clean slots, so dirty blocks stay cached and keep
    /// being read (a [`Self::read_at`] miss while every unpinned slot is
    /// dirty is read from the device, uncached; a write or pin miss returns
    /// [`BlockError::CacheFull`]). For a filesystem that stops writing after
    /// a write error or detected corruption (`ext4`'s `errors=remount-ro`).
    /// Calling this on an already frozen cache never unfreezes it.
    pub fn stop_writeback(&self) {
        let mut inner = self.inner.borrow_mut();
        if inner.writeback == Writeback::Running {
            inner.writeback = Writeback::Stopped;
        }
    }

    /// From now on, the first device write or flush that fails stops
    /// writeback (`stop_writeback`) before the call that met it
    /// returns, so nothing else reaches the device after it. Off by
    /// default: a failed block then stays dirty and the next writeback
    /// tries it again.
    pub fn stop_writeback_on_failure(&self) {
        self.inner.borrow_mut().stop_on_failure = true;
    }

    /// Whether writeback is stopped ([`Self::stop_writeback`],
    /// [`Self::freeze`], or a failure under
    /// [`Self::stop_writeback_on_failure`]).
    pub fn writeback_stopped(&self) -> bool {
        self.inner.borrow().writeback != Writeback::Running
    }

    /// Stop writeback for good and refuse writes into the cache too:
    /// nothing more is written to the device or flushed ([`Self::sync`]
    /// and [`Self::flush_blocks`] return [`BlockError::ReadOnly`], eviction
    /// takes only clean slots, a miss with none is read uncached), and
    /// [`Self::write_at`] and [`Self::pin_mut`] return
    /// [`BlockError::ReadOnly`]; reads and read pins still work. Nothing
    /// outside the tests undoes it (`thaw` is `test-util` only).
    pub fn freeze(&self) {
        self.inner.borrow_mut().writeback = Writeback::Frozen;
    }

    /// Undo [`Self::freeze`] and [`Self::stop_writeback`]: for tests reading
    /// back what such a cache holds.
    #[cfg(any(test, feature = "test-util"))]
    pub fn thaw(&self) {
        self.inner.borrow_mut().writeback = Writeback::Running;
    }

    /// Whether any cache slot is currently pinned (`pin_count > 0`) or the
    /// cache inner borrow is active (M11 N2, #658: checked before discarding
    /// dirty page-cache pages in live `undo`).
    pub fn has_pinned_slots(&self) -> bool {
        let Ok(inner) = self.inner.try_borrow() else {
            return true;
        };
        inner.slots.iter().any(|s| s.pin_count > 0)
    }

    /// Discard every cached block (clean and dirty) without writing back to
    /// the underlying device (M11 N2, #658).
    ///
    /// Returns [`BlockError::CacheFull`] without modifying the cache if any
    /// slot is currently pinned (`pin_count > 0`) or an active inner borrow
    /// prevents exclusive access (`try_borrow_mut`). Allocates nothing because
    /// `free_slots` is preallocated to `capacity`.
    pub fn invalidate_all(&self) -> Result<(), BlockError> {
        let mut inner = self.inner.try_borrow_mut().map_err(|_| BlockError::CacheFull)?;
        if inner.slots.iter().any(|s| s.pin_count > 0) {
            return Err(BlockError::CacheFull);
        }
        inner.index.clear();
        inner.mru_head = None;
        inner.lru_tail = None;
        inner.free_slots.clear();
        let len = inner.allocated_slots;
        for slot in &mut inner.slots[..len] {
            slot.state = SlotState::Empty;
            slot.prev = None;
            slot.next = None;
        }
        inner.free_slots.extend(0..len);
        inner.needs_device_flush = false;
        Ok(())
    }

    /// Resume writeback and clear `first_failure` and `needs_device_flush`
    /// after dirty blocks have been discarded (e.g. `StoreFull` reset at
    /// step 8 of live `undo`, after step 6 called [`Self::invalidate_all`]
    /// and re-read clean metadata blocks; M11 N2, #658).
    ///
    /// Clean resident blocks are preserved. Returns `Err(BlockError::Io)`
    /// without resuming writeback if any dirty block is still resident so
    /// nothing written while the latch was frozen can survive into resumed
    /// writeback.
    pub fn resume_writeback(&self) -> Result<(), BlockError> {
        let mut inner = self.inner.borrow_mut();
        if inner.slots.iter().any(|s| matches!(s.state, SlotState::Occupied { dirty: true, .. })) {
            return Err(BlockError::Io);
        }
        inner.writeback = Writeback::Running;
        inner.first_failure = None;
        inner.needs_device_flush = false;
        Ok(())
    }

    /// How many block writebacks and flushes the device has failed: an
    /// eviction's (which fails the `read_at`, `write_at` or pin whose miss
    /// needed the slot, a read included), a sync's block (the sync stops
    /// there) or a sync's flush (what it wrote may not be durable), for
    /// statistics; [`Self::first_failure`], set at the first of them, is
    /// what tells a caller that a device write failed (a call's error alone
    /// can't say: a pre-read, a full cache).
    pub fn writeback_failures(&self) -> u64 {
        self.inner.borrow().writeback_failures
    }

    /// Whether [`Self::freeze`] stopped the cache's writes.
    pub fn is_frozen(&self) -> bool {
        self.inner.borrow().writeback == Writeback::Frozen
    }

    /// The first device write or flush that failed, kept for good (a
    /// `thaw` (test-util) doesn't clear it): one call after another tells
    /// whether a device write failed, whatever that call returned.
    pub fn first_failure(&self) -> Option<BlockError> {
        self.inner.borrow().first_failure
    }

    /// `ReadOnly` for a write while the device or the cache is read-only.
    fn check_writable(&self) -> Result<(), BlockError> {
        if self.info.read_only || self.inner.borrow().writeback == Writeback::Frozen {
            Err(BlockError::ReadOnly)
        } else {
            Ok(())
        }
    }

    /// A device write or flush failed: counted, and writeback stopped if
    /// [`Self::stop_writeback_on_failure`] asked for it.
    fn note_device_failure(inner: &mut CacheInner, err: BlockError) {
        inner.writeback_failures += 1;
        inner.first_failure.get_or_insert(err);
        if inner.stop_on_failure && inner.writeback == Writeback::Running {
            inner.writeback = Writeback::Stopped;
        }
    }

    /// Current cache statistics snapshot.
    pub fn stats(&self) -> BlockCacheStats {
        let inner = self.inner.borrow();
        let mut pinned = 0usize;
        let mut dirty = 0usize;
        for (_, slot_idx) in inner.index.iter() {
            let slot = &inner.slots[slot_idx];
            if slot.pin_count > 0 {
                pinned += 1;
            }
            if matches!(slot.state, SlotState::Occupied { dirty: true, .. }) {
                dirty += 1;
            }
        }
        BlockCacheStats {
            capacity: inner.capacity,
            cached: inner.index.len(),
            pinned,
            dirty,
            hits: inner.hits,
            misses: inner.misses,
            evictions: inner.evictions,
            writebacks: inner.writebacks,
            writeback_failures: inner.writeback_failures,
        }
    }

    /// Compute `(starting_lba, valid_bytes)` for `block_id`, clamping partial tail blocks.
    fn block_extent(&self, block_id: u64) -> Result<(u64, usize), BlockError> {
        if block_id >= self.total_blocks {
            return Err(BlockError::OutOfRange);
        }
        let lba = block_id.checked_mul(self.sectors_per_block).ok_or(BlockError::OutOfRange)?;
        let remaining_sectors =
            self.info.sector_count.checked_sub(lba).filter(|&s| s > 0).ok_or(BlockError::OutOfRange)?;
        let valid_sectors = remaining_sectors.min(self.sectors_per_block) as usize;
        Ok((lba, valid_sectors * self.info.sector_size as usize))
    }

    /// Ensure `block_id` is resident in a cache slot and return its slot index.
    ///
    /// When `skip_read` is `true` (used by full-block `write_at` overwrites),
    /// a cache miss skips the pre-read from `BlockDevice` and only zeroes any
    /// unused tail bytes past `valid_bytes`.
    fn ensure_slot(&self, block_id: u64, skip_read: bool) -> Result<usize, BlockError> {
        let (lba, valid_bytes) = self.block_extent(block_id)?;

        // Step 1: fast path hit or acquire/evict a slot.
        let slot_idx = loop {
            let mut inner = self.inner.try_borrow_mut().map_err(|_| BlockError::CacheFull)?;
            if let Some(slot_idx) = inner.index.get(block_id) {
                inner.touch_mru(slot_idx);
                inner.hits += 1;
                return Ok(slot_idx);
            }

            if let Some(slot_idx) = inner.free_slots.pop() {
                debug_assert!(slot_idx < inner.allocated_slots, "free slot index past allocated_slots");
                inner.slots[slot_idx].pin_count += 1;
                break slot_idx;
            }

            if inner.allocated_slots < inner.capacity {
                let slot_idx = inner.allocated_slots;
                if inner.slots[slot_idx].try_alloc_buf() {
                    inner.allocated_slots += 1;
                    inner.slots[slot_idx].pin_count += 1;
                    break slot_idx;
                }
                // Fall through to evict an existing LRU slot when out of memory
                // (e.g. under live `undo`'s post-commit no-allocation window).
            }

            let victim_idx = inner.find_lru_unpinned().ok_or(BlockError::CacheFull)?;
            let SlotState::Occupied { block_id: old_block_id, dirty } = inner.slots[victim_idx].state else {
                unreachable!("only occupied slots are linked into the LRU list");
            };

            if dirty {
                let (old_lba, old_valid_bytes) = self.block_extent(old_block_id)?;
                // Pin victim across the blocking writeback so its slot buffer stays live.
                inner.slots[victim_idx].pin_count += 1;
                let data_ptr: *const RefCell<Vec<u8>> = &inner.slots[victim_idx].data;
                drop(inner);

                // `Ok(Err(_))`: the device's failure; `Err(_)`: the block busy.
                let write_res = {
                    // SAFETY: `slots: Box<[Slot]>` never moves while `BlockCache` lives,
                    // `victim_idx` has `pin_count > 0`, and `BlockCache` is `!Sync`.
                    match unsafe { &*data_ptr }.try_borrow() {
                        Ok(buf) => Ok(self.device.write_sectors(old_lba, &buf[..old_valid_bytes])),
                        Err(_) => Err(BlockError::CacheFull),
                    }
                };

                let mut inner = self.inner.borrow_mut();
                inner.slots[victim_idx].pin_count -= 1;
                match write_res {
                    Ok(Ok(())) => {
                        inner.slots[victim_idx].state = SlotState::Occupied { block_id: old_block_id, dirty: false };
                        inner.writebacks += 1;
                        inner.needs_device_flush = true;
                        // Continue loop: re-check victim cleanly and evict it (or hit if somehow present).
                    }
                    Ok(Err(e)) => {
                        Self::note_device_failure(&mut inner, e);
                        if inner.writeback == Writeback::Running {
                            return Err(e);
                        }
                        // Writeback stopped at this failure
                        // (`stop_writeback_on_failure`): the victim stays
                        // dirty for good, and the miss looks again, for a
                        // clean slot or none (`CacheFull`, which a read
                        // serves past the cache). The failure is kept in
                        // `first_failure` for the caller to see.
                    }
                    Err(e) => return Err(e),
                }
            } else {
                inner.unlink(victim_idx);
                inner.index.remove(old_block_id);
                inner.slots[victim_idx].state = SlotState::Empty;
                inner.evictions += 1;
                inner.slots[victim_idx].pin_count += 1;
                break victim_idx;
            }
        };

        // Step 2: load `block_id` into `slot_idx` (currently `Empty` and pinned).
        let data_ptr: *const RefCell<Vec<u8>> = {
            let inner = self.inner.borrow();
            &inner.slots[slot_idx].data
        };

        let load_res = {
            // SAFETY: `slot_idx` is pinned (`pin_count > 0`), `Empty`, and exclusively owned during load.
            let mut buf = unsafe { &*data_ptr }.borrow_mut();
            let res = if skip_read { Ok(()) } else { self.device.read_sectors(lba, &mut buf[..valid_bytes]) };
            if res.is_ok() && valid_bytes < BLOCK_SIZE {
                buf[valid_bytes..BLOCK_SIZE].fill(0);
            }
            res
        };

        let mut inner = self.inner.borrow_mut();
        inner.slots[slot_idx].pin_count -= 1;
        match load_res {
            Ok(()) => {
                inner.slots[slot_idx].state = SlotState::Occupied { block_id, dirty: false };
                inner.index.insert(block_id, slot_idx);
                inner.link_mru(slot_idx);
                inner.misses += 1;
                Ok(slot_idx)
            }
            Err(e) => {
                inner.slots[slot_idx].state = SlotState::Empty;
                inner.free_slots.push(slot_idx);
                Err(e)
            }
        }
    }

    /// Pin 4 KiB block `block_id` for shared read access.
    pub fn pin(&self, block_id: u64) -> Result<PinnedBlock<'_, B>, BlockError> {
        let slot_idx = self.ensure_slot(block_id, false)?;
        let mut inner = self.inner.borrow_mut();
        let data_ptr: *const RefCell<Vec<u8>> = &inner.slots[slot_idx].data;
        // SAFETY: `slots: Box<[Slot]>` lives as long as `&self`, and `pin_count` prevents eviction/replacement.
        let raw = unsafe { &*data_ptr }.try_borrow().map_err(|_| BlockError::CacheFull)?;
        let guard = Ref::map(raw, |v| v.as_slice().try_into().expect("4 KiB cache slot"));
        inner.slots[slot_idx].pin_count += 1;
        Ok(PinnedBlock { guard, cache: self, slot_idx })
    }

    /// Pin 4 KiB block `block_id` for exclusive mutable access.
    pub fn pin_mut(&self, block_id: u64) -> Result<PinnedBlockMut<'_, B>, BlockError> {
        self.check_writable()?;
        let slot_idx = self.ensure_slot(block_id, false)?;
        let mut inner = self.inner.borrow_mut();
        let data_ptr: *const RefCell<Vec<u8>> = &inner.slots[slot_idx].data;
        // SAFETY: `slots: Box<[Slot]>` lives as long as `&self`, and `pin_count` prevents eviction/replacement.
        let raw = unsafe { &*data_ptr }.try_borrow_mut().map_err(|_| BlockError::CacheFull)?;
        let guard = RefMut::map(raw, |v| v.as_mut_slice().try_into().expect("4 KiB cache slot"));
        inner.slots[slot_idx].pin_count += 1;
        Ok(PinnedBlockMut { guard, cache: self, slot_idx })
    }

    fn mark_slot_dirty(&self, slot_idx: usize) {
        let mut inner = self.inner.borrow_mut();
        if let SlotState::Occupied { dirty, .. } = &mut inner.slots[slot_idx].state {
            *dirty = true;
        }
    }

    /// Read `dst.len()` bytes starting at byte offset `byte_off`.
    pub fn read_at(&self, byte_off: u64, dst: &mut [u8]) -> Result<(), BlockError> {
        let end = byte_off.checked_add(dst.len() as u64).ok_or(BlockError::OutOfRange)?;
        if end > self.total_bytes {
            return Err(BlockError::OutOfRange);
        }
        if dst.is_empty() {
            return Ok(());
        }

        let mut cur_off = byte_off;
        let mut written = 0usize;
        while written < dst.len() {
            let block_id = cur_off / BLOCK_SIZE as u64;
            let in_block = (cur_off % BLOCK_SIZE as u64) as usize;
            let chunk = (dst.len() - written).min(BLOCK_SIZE - in_block);

            let slot_idx = match self.ensure_slot(block_id, false) {
                Ok(slot_idx) => slot_idx,
                Err(BlockError::CacheFull) if self.reads_past_the_cache(block_id) => {
                    self.read_uncached(block_id, in_block, &mut dst[written..written + chunk])?;
                    cur_off += chunk as u64;
                    written += chunk;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let inner = self.inner.borrow();
            let buf = inner.slots[slot_idx].data.try_borrow().map_err(|_| BlockError::CacheFull)?;
            dst[written..written + chunk].copy_from_slice(&buf[in_block..in_block + chunk]);

            cur_off += chunk as u64;
            written += chunk;
        }
        Ok(())
    }

    /// Whether a miss of `block_id` that found no slot may be read past the
    /// cache: writeback is stopped (so every unpinned slot may be dirty for
    /// good) and the block isn't cached, so the device holds its bytes.
    fn reads_past_the_cache(&self, block_id: u64) -> bool {
        let inner = self.inner.borrow();
        inner.writeback != Writeback::Running && !inner.index.contains_key(block_id)
    }

    /// `dst.len()` bytes of block `block_id` from `in_block` on, read
    /// straight from the device, not cached: a stopped cache with no clean
    /// slot still serves reads.
    fn read_uncached(&self, block_id: u64, in_block: usize, dst: &mut [u8]) -> Result<(), BlockError> {
        let (lba, valid_bytes) = self.block_extent(block_id)?;
        if in_block == 0 && dst.len() == valid_bytes {
            // The whole block: straight into the caller's buffer.
            return self.device.read_sectors(lba, dst);
        }
        let mut block = self.scratch.try_borrow_mut().map_err(|_| BlockError::CacheFull)?;
        self.device.read_sectors(lba, &mut block[..valid_bytes])?;
        dst.copy_from_slice(&block[in_block..in_block + dst.len()]);
        Ok(())
    }

    /// Write `src` starting at byte offset `byte_off`.
    pub fn write_at(&self, byte_off: u64, src: &[u8]) -> Result<(), BlockError> {
        self.check_writable()?;
        let end = byte_off.checked_add(src.len() as u64).ok_or(BlockError::OutOfRange)?;
        if end > self.total_bytes {
            return Err(BlockError::OutOfRange);
        }
        if src.is_empty() {
            return Ok(());
        }

        let mut cur_off = byte_off;
        let mut read = 0usize;
        while read < src.len() {
            let block_id = cur_off / BLOCK_SIZE as u64;
            let in_block = (cur_off % BLOCK_SIZE as u64) as usize;
            let (_, valid_bytes) = self.block_extent(block_id)?;
            let chunk = (src.len() - read).min(BLOCK_SIZE - in_block);
            let skip_read = in_block == 0 && chunk == valid_bytes;

            let slot_idx = self.ensure_slot(block_id, skip_read)?;
            let mut inner = self.inner.borrow_mut();
            {
                let mut buf = inner.slots[slot_idx].data.try_borrow_mut().map_err(|_| BlockError::CacheFull)?;
                buf[in_block..in_block + chunk].copy_from_slice(&src[read..read + chunk]);
            }
            inner.slots[slot_idx].state = SlotState::Occupied { block_id, dirty: true };

            cur_off += chunk as u64;
            read += chunk;
        }
        Ok(())
    }

    /// Write back dirty blocks whose IDs are in `block_ids` in ascending `block_id` order,
    /// then invoke [`BlockDevice::flush`] if `needs_device_flush` is set.
    pub fn flush_blocks(&self, block_ids: &[u64]) -> Result<(), BlockError> {
        let mut targets: Vec<u64> = Vec::with_capacity(block_ids.len());
        for &id in block_ids {
            if id >= self.total_blocks {
                return Err(BlockError::OutOfRange);
            }
            targets.push(id);
        }
        targets.sort_unstable();
        targets.dedup();

        let dirty_list: Vec<(u64, usize)> = {
            let inner = self.inner.borrow();
            let mut out = Vec::new();
            for id in targets {
                if let Some(slot_idx) = inner.index.get(id)
                    && matches!(inner.slots[slot_idx].state, SlotState::Occupied { dirty: true, .. })
                {
                    out.push((id, slot_idx));
                }
            }
            out
        };

        self.writeback_and_flush(&dirty_list)
    }

    /// Write back all dirty blocks in ascending `block_id` order, then invoke
    /// [`BlockDevice::flush`] if `needs_device_flush` is set.
    pub fn sync(&self) -> Result<(), BlockError> {
        let mut dirty_list: Vec<(u64, usize)> = {
            let inner = self.inner.borrow();
            inner
                .index
                .iter()
                .filter_map(|(block_id, slot_idx)| match inner.slots[slot_idx].state {
                    SlotState::Occupied { dirty: true, .. } => Some((block_id, slot_idx)),
                    _ => None,
                })
                .collect()
        };
        dirty_list.sort_unstable_by_key(|&(block_id, _)| block_id);

        self.writeback_and_flush(&dirty_list)
    }

    fn writeback_and_flush(&self, dirty_list: &[(u64, usize)]) -> Result<(), BlockError> {
        if self.inner.borrow().writeback != Writeback::Running {
            return Err(BlockError::ReadOnly);
        }
        {
            let inner = self.inner.borrow();
            for &(block_id, slot_idx) in dirty_list {
                if matches!(inner.slots[slot_idx].state, SlotState::Occupied { block_id: b, dirty: true } if b == block_id)
                    && inner.slots[slot_idx].data.try_borrow().is_err()
                {
                    return Err(BlockError::CacheFull);
                }
            }
        }

        for &(block_id, slot_idx) in dirty_list {
            let (lba, valid_bytes) = self.block_extent(block_id)?;
            let data_ptr: *const RefCell<Vec<u8>> = {
                let mut inner = self.inner.borrow_mut();
                if !matches!(inner.slots[slot_idx].state, SlotState::Occupied { block_id: b, dirty: true } if b == block_id)
                {
                    continue;
                }
                // Pin across `write_sectors` so the slot buffer stays live.
                inner.slots[slot_idx].pin_count += 1;
                &inner.slots[slot_idx].data
            };

            // `Ok(Err(_))`: the device's failure; `Err(_)`: the block busy.
            let write_res = {
                // SAFETY: `slot_idx` is pinned and `BlockCache` is `!Sync`.
                match unsafe { &*data_ptr }.try_borrow() {
                    Ok(buf) => Ok(self.device.write_sectors(lba, &buf[..valid_bytes])),
                    Err(_) => Err(BlockError::CacheFull),
                }
            };

            let mut inner = self.inner.borrow_mut();
            inner.slots[slot_idx].pin_count -= 1;
            if let Ok(Err(e)) = write_res {
                Self::note_device_failure(&mut inner, e);
            }
            write_res??;
            inner.slots[slot_idx].state = SlotState::Occupied { block_id, dirty: false };
            inner.writebacks += 1;
            inner.needs_device_flush = true;
        }

        let need_flush = self.inner.borrow().needs_device_flush;
        if need_flush {
            if let Err(e) = self.device.flush() {
                Self::note_device_failure(&mut self.inner.borrow_mut(), e);
                return Err(e);
            }
            self.inner.borrow_mut().needs_device_flush = false;
        }
        Ok(())
    }
}

/// RAII shared pin guard for a cached 4 KiB block.
///
/// While alive, the pinned block will not be evicted by LRU replacement.
pub struct PinnedBlock<'a, B: BlockDevice> {
    // Field order matters: `guard` drops before `PinnedBlock::drop` decrements `pin_count`.
    guard: Ref<'a, [u8; BLOCK_SIZE]>,
    cache: &'a BlockCache<B>,
    slot_idx: usize,
}

impl<B: BlockDevice> Deref for PinnedBlock<'_, B> {
    type Target = [u8; BLOCK_SIZE];

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<B: BlockDevice> Drop for PinnedBlock<'_, B> {
    fn drop(&mut self) {
        let mut inner = self.cache.inner.borrow_mut();
        debug_assert!(inner.slots[self.slot_idx].pin_count > 0);
        inner.slots[self.slot_idx].pin_count -= 1;
    }
}

/// RAII exclusive mutable pin guard for a cached 4 KiB block.
///
/// Marks the block dirty whenever mutably dereferenced (or via [`Self::mark_dirty`]).
/// While alive, the pinned block will not be evicted by LRU replacement.
pub struct PinnedBlockMut<'a, B: BlockDevice> {
    // Field order matters: `guard` drops before `PinnedBlockMut::drop` decrements `pin_count`.
    guard: RefMut<'a, [u8; BLOCK_SIZE]>,
    cache: &'a BlockCache<B>,
    slot_idx: usize,
}

impl<B: BlockDevice> PinnedBlockMut<'_, B> {
    /// Explicitly mark the pinned block dirty.
    pub fn mark_dirty(&mut self) {
        self.cache.mark_slot_dirty(self.slot_idx);
    }
}

impl<B: BlockDevice> Deref for PinnedBlockMut<'_, B> {
    type Target = [u8; BLOCK_SIZE];

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<B: BlockDevice> DerefMut for PinnedBlockMut<'_, B> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.cache.mark_slot_dirty(self.slot_idx);
        &mut self.guard
    }
}

impl<B: BlockDevice> Drop for PinnedBlockMut<'_, B> {
    fn drop(&mut self) {
        let mut inner = self.cache.inner.borrow_mut();
        debug_assert!(inner.slots[self.slot_idx].pin_count > 0);
        inner.slots[self.slot_idx].pin_count -= 1;
    }
}
