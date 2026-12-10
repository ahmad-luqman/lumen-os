//! Kernel `BlockDevice` wrapper around [`lumen_snap::SnapEngine`] (M11 N1, #655).
//!
//! `SnapDevice` sits between `BlockCache` (Lock 7) and the registered backing device
//! (Lock 8, possibly through a PartitionDevice). Its internal `state` is Lock 7a (`SleepMutex`), which takes Lock 8
//! of the base device and of the store device one at a time, never both.

use crate::vfs::ext4::Ext4FileSystem;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use lumen_bcache::{BlockDevice, BlockError, BlockInfo};
use lumen_snap::{
    CommitReport, LayerSummary, OpenError, PreparedUndo, RecoveryReport, SnapEngine, SnapError, StoreStatus,
    UndoReport, UndoTarget,
};

use crate::sync::SleepMutex;

/// Block-level copy-on-write snapshot device wrapping a base volume and a
/// snapshot store (`ARCHITECTURE.md` section 8, N1; Lock 7a).
pub struct SnapDevice {
    base_info: BlockInfo,
    /// Sleeping leaf: cloned before audit I/O; never held across 7a or the latch.
    volume: SleepMutex<Weak<Ext4FileSystem>>,
    store_id: [u8; 16],
    /// Set when a CoW write runs out of free store blocks so `ext4`'s
    /// `LatchedCache` classifies the trip as `StoreFull` rather than `Device`.
    store_full: AtomicBool,
    /// Admission mirrors, published while the volume's snap gate is closed.
    layer_epoch: AtomicU64,
    reset_epoch: AtomicU64,
    layers_active: AtomicBool,
    lineage: [AtomicU64; lumen_proc::store_quota::MAX_LAYERS],
    /// Lock 7a (`SleepMutex`): guards the layer table, block maps, merged
    /// index, and store allocator. Takes Lock 8 of `base` and `store` strictly
    /// one at a time.
    state: SleepMutex<SnapEngine<Arc<dyn BlockDevice>, Arc<dyn BlockDevice>>>,
}

impl SnapDevice {
    /// Open `store` paired with `base` and run boot recovery.
    ///
    /// Never formats a disk. Leaves both disks untouched on `NotAStore`,
    /// `ForeignStore`, or `CommitMapUnreadable`; `Io` may follow partial,
    /// redo-safe recovery writes.
    pub fn open_and_recover(
        base: Arc<dyn BlockDevice>,
        store: Arc<dyn BlockDevice>,
    ) -> Result<(Arc<Self>, RecoveryReport), OpenError> {
        let (engine, report) = SnapEngine::open_and_recover(base, store)?;
        let base_info = engine.info();
        let store_id = engine.store_id();
        let depth = engine.status().layer_count;
        const {
            assert!(lumen_proc::store_quota::MAX_LAYERS == lumen_snap::format::MAX_LAYERS);
        }
        let lineage = core::array::from_fn(|i| AtomicU64::new(if i < depth { i as u64 + 1 } else { 0 }));
        Ok((
            Arc::new(Self {
                base_info,
                volume: SleepMutex::new(Weak::new()),
                store_id,
                store_full: AtomicBool::new(false),
                layer_epoch: AtomicU64::new(depth as u64),
                reset_epoch: AtomicU64::new(0),
                lineage,
                layers_active: AtomicBool::new(engine.has_layers()),
                state: SleepMutex::new(engine),
            }),
            report,
        ))
    }

    /// 128-bit store identifier.
    pub fn store_id(&self) -> [u8; 16] {
        self.store_id
    }

    /// Whether a write failed because the snapshot store had no free blocks.
    pub fn is_store_full(&self) -> bool {
        self.store_full.load(Ordering::Acquire)
    }

    /// Reset the `store_full` flag after live undo frees store blocks.
    pub fn clear_store_full(&self) {
        self.store_full.store(false, Ordering::Release);
    }

    /// Audit region `(start_block, block_count)` in 4 KiB store blocks.
    pub fn audit_region(&self) -> (u64, u64) {
        self.state.lock().audit_region()
    }

    /// Whether the store can durably flush audit appends.
    pub fn audit_flush_supported(&self) -> bool {
        self.state.lock().audit_flush_supported()
    }

    /// Associate the mounted volume so direct audit failures also stop CoW writeback.
    pub(crate) fn bind_volume(&self, volume: &Arc<Ext4FileSystem>) {
        *self.volume.lock() = Arc::downgrade(volume);
    }

    /// Read a bounded audit range under Lock 7a for streaming recovery/verification.
    pub fn read_audit_sectors(&self, slot: u64, bytes: &mut [u8]) -> Result<(), BlockError> {
        self.state.lock().read_audit_sectors(slot, bytes)
    }

    /// Flush one sector-sized append before releasing Lock 7a; no 4 KiB RMW.
    pub fn write_audit_sector(&self, slot: u64, bytes: &[u8; 512]) -> Result<(), BlockError> {
        let volume = self.volume.lock().upgrade();
        let (result, failed) = {
            let mut state = self.state.lock();
            let result = state.write_audit_sector(slot, bytes);
            (result, state.audit_io_failed())
        };
        // Release 7a before stopping/freezing the volume's Lock 7 block cache.
        if failed && let Some(volume) = volume {
            volume.trip_device("audit");
        }
        result
    }

    /// Lock-free layer identity for write admission. The caller holds this
    /// volume's gate, excluding layer transitions for the entire operation.
    pub fn quota_epoch(&self) -> lumen_proc::store_quota::Epoch {
        lumen_proc::store_quota::Epoch {
            seal: self.layer_epoch.load(Ordering::Acquire),
            reset: self.reset_epoch.load(Ordering::Acquire),
            active: self.layers_active.load(Ordering::Acquire),
            lineage: core::array::from_fn(|i| self.lineage[i].load(Ordering::Acquire)),
        }
    }

    /// Whether any snapshot layer exists (base is frozen).
    pub fn has_layers(&self) -> bool {
        self.state.lock().has_layers()
    }

    /// Whether a commit has reached step 3 (`Committing` durable) and has not
    /// completed step 5a yet.
    pub fn is_committing(&self) -> bool {
        self.state.lock().is_committing()
    }

    /// Pending undo committed (step 4) but not finished (step 5), which boot
    /// recovery completes.
    pub fn undo_pending(&self) -> Option<u32> {
        self.state.lock().undo_pending()
    }

    /// Record whether the base superblock carries this store's marker.
    pub fn set_base_marked(&self, marked: bool) {
        self.state.lock().set_base_marked(marked);
    }

    /// Current status for `snap status`.
    pub fn status(&self) -> StoreStatus {
        self.state.lock().status()
    }

    /// Snapshot layers ordered oldest to newest for `snap list`.
    pub fn list_layers(&self) -> Vec<LayerSummary> {
        self.state.lock().list_layers()
    }

    /// Check whether a new snapshot is allowed right now (no I/O).
    pub fn can_take_snapshot(&self) -> Result<(), SnapError> {
        self.state.lock().can_take_snapshot()
    }

    /// Seal the current Open layer (if any) and open layer `N`.
    /// Callers close the volume's gate first.
    pub fn take_snapshot(&self, label: &str, created_sec: i64) -> Result<u32, SnapError> {
        let mut state = self.state.lock();
        let result = state.take_snapshot(label, created_sec)?;
        let identity = self.layer_epoch.fetch_add(1, Ordering::Release) + 1;
        self.lineage[state.status().layer_count - 1].store(identity, Ordering::Release);
        self.layers_active.store(true, Ordering::Release);
        Ok(result)
    }

    /// Fold all layers into the base device and clear the store table
    /// (commit steps 2..=5a). Callers close the gate first and clear the base marker last.
    pub fn commit_layers(&self) -> Result<CommitReport, SnapError> {
        let mut state = self.state.lock();
        let result = state.commit_layers()?;
        self.reset_epoch.fetch_add(1, Ordering::Release);
        self.layers_active.store(false, Ordering::Release);
        for id in &self.lineage {
            id.store(0, Ordering::Release);
        }
        Ok(result)
    }

    /// Validate `target` and pre-allocate live-undo buffers before step 4 (M11 N2, #658).
    pub fn prepare_live_undo(&self, target: UndoTarget) -> Result<PreparedUndo, SnapError> {
        self.state.lock().prepare_live_undo(target)
    }

    /// Re-check that `prepared` is still bound to the current table version before step 2 (#658).
    pub fn check_prepared_undo(&self, prepared: &PreparedUndo) -> Result<(), SnapError> {
        self.state.lock().check_prepared_undo(prepared)
    }

    /// Execute live-undo steps 4 (commit point) and 5 (free & rebuild index) (M11 N2, #658).
    /// Callers close the volume's gate first.
    pub fn execute_live_undo(&self, prepared: PreparedUndo) -> Result<UndoReport, SnapError> {
        let mut state = self.state.lock();
        let result = state.execute_live_undo(prepared)?;
        self.reset_epoch.fetch_add(1, Ordering::Release);
        self.layers_active.store(state.has_layers(), Ordering::Release);
        let depth = state.status().layer_count;
        let identity = self.layer_epoch.fetch_add(1, Ordering::Release) + 1;
        for (i, id) in self.lineage.iter().enumerate().skip(depth.saturating_sub(1)) {
            id.store(if i + 1 == depth { identity } else { 0 }, Ordering::Release);
        }
        Ok(result)
    }

    /// Persist Open map pages and durably set `clean = true` before power-off.
    pub fn mark_clean(&self) -> Result<(), SnapError> {
        self.state.lock().mark_clean()
    }

    /// Durably clear `clean` on rw mount or after a failed power-off.
    pub fn clear_clean_if_set(&self) -> Result<(), SnapError> {
        self.state.lock().clear_clean_if_set()
    }

    fn map_err(&self, err: SnapError) -> BlockError {
        match err {
            SnapError::Io(e) => e,
            SnapError::StoreFull => {
                self.store_full.store(true, Ordering::Release);
                BlockError::Io
            }
            SnapError::ReadOnly => BlockError::ReadOnly,
            SnapError::TooManyLayers
            | SnapError::NoSnapshots
            | SnapError::NotFound
            | SnapError::NoMem
            | SnapError::Format(_) => BlockError::Io,
        }
    }
}

impl BlockDevice for SnapDevice {
    fn info(&self) -> BlockInfo {
        self.base_info
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.state.lock().read_sectors(lba, buf).map_err(|e| self.map_err(e))
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.state.lock().write_sectors(lba, buf).map_err(|e| self.map_err(e))
    }

    fn flush(&self) -> Result<(), BlockError> {
        self.state.lock().flush().map_err(|e| self.map_err(e))
    }
}
