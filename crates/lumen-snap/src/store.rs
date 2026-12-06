//! Snapshot store engine: redirect-on-write layers, merged index, free-block
//! bitmap, A/B table updates, commit, live undo, clean mark, and boot recovery.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lumen_bcache::{BLOCK_SIZE, BlockDevice, BlockError, BlockInfo, SECTOR_SIZE};

use crate::format::{
    FormatError, LayerMeta, LayerState, LayerTable, MAP_ENTRIES_PER_PAGE, MAX_LABEL_LEN, MAX_LAYERS, SECTORS_PER_BLOCK,
    StoreHeader, TABLE_BYTES, TableSlot, decode_map_page, encode_map_page, probe_header, read_base_marker,
    write_base_marker,
};

/// Maximum store pool utilization percentage allowed when taking a new snapshot.
pub const SNAP_MAX_USED_PERCENT: u64 = 90;

/// Errors returned by live snapshot engine operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapError {
    /// Underlying base or store device I/O error.
    Io(BlockError),
    /// Snapshot store data pool has no free blocks (or `snap` is above 90% use).
    StoreFull,
    /// Layer limit (`MAX_LAYERS = 64`) reached.
    TooManyLayers,
    /// Operation refused because an undo is pending, commit is active, or base is read-only.
    ReadOnly,
    /// No snapshots exist (e.g. `undo` with no layers).
    NoSnapshots,
    /// Requested snapshot id does not exist.
    NotFound,
    /// Out of memory while pre-allocating buffers before a commit point.
    NoMem,
    /// On-disk format or encoding invariant error.
    Format(FormatError),
}

impl From<BlockError> for SnapError {
    fn from(e: BlockError) -> Self {
        Self::Io(e)
    }
}

impl From<FormatError> for SnapError {
    fn from(e: FormatError) -> Self {
        match e {
            FormatError::Io(b) => Self::Io(b),
            FormatError::NoMem => Self::NoMem,
            other => Self::Format(other),
        }
    }
}

impl fmt::Display for SnapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "block I/O error: {e}"),
            Self::StoreFull => f.write_str("snapshot store is full"),
            Self::TooManyLayers => f.write_str("maximum snapshot layer count (64) reached"),
            Self::ReadOnly => f.write_str("snapshot volume is read-only"),
            Self::NoSnapshots => f.write_str("no snapshots exist"),
            Self::NotFound => f.write_str("snapshot not found"),
            Self::NoMem => f.write_str("out of memory (ENOMEM)"),
            Self::Format(e) => write!(f, "snapshot format error: {e:?}"),
        }
    }
}

/// Errors returned by [`SnapEngine::open_and_recover`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// Device block 0 does not carry the snapshot store magic (not a store).
    NotAStore,
    /// Header magic matched, but header failed validation/checksum.
    CorruptHeader(FormatError),
    /// Neither A nor B layer table copy passed validation/checksum.
    CorruptTables,
    /// Base volume marker does not match this store's `store_id` (either the
    /// store has layers for another base, or an empty store was paired with a
    /// base already marked for another store).
    ForeignStore,
    /// Commit recovery failed because layer `layer_id`'s map was corrupt;
    /// base may have partial committed blocks, so recovery fails closed.
    CommitMapUnreadable { layer_id: u32 },
    /// Device I/O error during open/recovery (never treated as corruption).
    Io(BlockError),
    /// Format error during recovery.
    Format(FormatError),
}

impl From<BlockError> for OpenError {
    fn from(e: BlockError) -> Self {
        Self::Io(e)
    }
}

impl From<FormatError> for OpenError {
    fn from(e: FormatError) -> Self {
        match e {
            FormatError::Io(b) => Self::Io(b),
            other => Self::Format(other),
        }
    }
}

/// Base superblock marker state when opening an empty snapshot store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyBase {
    /// Base carries no snapshot marker (never snapshotted, or commit finished step 5b).
    Unmarked,
    /// Base carries this store's own marker (previous commit crashed between step 5a and 5b).
    MarkedOurs,
}

/// Outcome of [`SnapEngine::open_and_recover`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReport {
    /// Store has no layers (passthrough mode).
    Empty { base: EmptyBase },
    /// Store had `clean = true` and all maps validated; Open layer preserved.
    Clean,
    /// Crash recovery emptied the Open layer `snapshot_id` (`dropped_blocks` is
    /// the persisted block count as of the last clean shutdown; `0` if never
    /// cleanly shut down since `snapshot_id`); volume is at snapshot `snapshot_id`.
    CrashEmptiedOpen { snapshot_id: u32, dropped_blocks: u64 },
    /// Pending `undo_target` or `Dropping` layers were finished; volume is at
    /// snapshot `target_id`.
    Undone { target_id: u32, dropped_layers: usize },
    /// Interrupted `Committing` state was redone to completion; store is now empty.
    Committed { layers: usize, blocks: u64 },
    /// Corrupt map page in layer `snapshot_id` while base was still frozen:
    /// that layer was emptied and `dropped_layers` layers above it were dropped.
    CorruptMapDropped { snapshot_id: u32, dropped_layers: usize },
}

/// Target for live `undo` (`undo`, `undo all`, `undo N`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoTarget {
    /// Revert to the latest snapshot (current Open layer's snapshot).
    Latest,
    /// Revert to the oldest (first) snapshot.
    First,
    /// Revert to the specific snapshot id `N`.
    Id(u32),
}

/// Summary returned by a completed live `undo` (M11 N2, #658).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UndoReport {
    /// Snapshot id the volume reverted to (reopened as the empty Open layer).
    pub target_id: u32,
    /// Number of layers strictly above `target_id` that were dropped.
    pub dropped_layers: usize,
    /// Total store pool blocks freed (dropped layers' data + map pages and
    /// target layer's cleared data + map pages).
    pub freed_blocks: u64,
}

/// Pre-allocated buffers for live `undo` (M11 N2, #658) so steps 4 and 5
/// perform zero heap allocations after the commit point.
///
/// Bound to the exact `(store_id, base_seq)` snapshot it was prepared against
/// (`base_seq` increments on every table publish and alternates `active_slot`,
/// so `base_seq` uniquely identifies the active slot too);
/// [`SnapEngine::check_prepared_undo`] and [`SnapEngine::execute_live_undo`]
/// refuse before any write if the engine's table moved or belongs to a
/// different store.
#[must_use]
pub struct PreparedUndo {
    store_id: [u8; 16],
    base_seq: u64,
    target_idx: usize,
    target_id: u32,
    dropped_layers: usize,
    commit_table: LayerTable,
    commit_encoded: Vec<u8>,
    final_table: LayerTable,
    final_encoded: Vec<u8>,
    /// Sorted `(vol_blk, store_blk)` merged read index of sealed layers below `target_idx`.
    new_sealed_merged: Vec<(u64, u64)>,
}

impl PreparedUndo {
    /// Snapshot id this prepared undo targets.
    pub const fn target_id(&self) -> u32 {
        self.target_id
    }
}

/// Summary returned by a completed commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitReport {
    pub layers: usize,
    pub blocks: u64,
}

/// Snapshot of store status for `snap status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreStatus {
    pub store_id: [u8; 16],
    pub total_blocks: u64,
    pub pool_blocks: u64,
    pub used_blocks: u64,
    pub free_blocks: u64,
    pub audit_blocks: u64,
    pub layer_count: usize,
    pub open_layer_id: Option<u32>,
    pub open_layer_blocks: u64,
    pub clean: bool,
    pub undo_target: Option<u32>,
    pub base_marked: bool,
}

/// Summary of one snapshot layer for `snap list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerSummary {
    pub id: u32,
    pub parent: u32,
    pub state: LayerState,
    pub created_sec: i64,
    pub label: String,
    pub blocks: u64,
}

/// Compact 1-bit-per-block allocator for the store's data/map pool.
///
/// Bit value `1` means free, `0` means allocated.
struct FreeBitmap {
    pool_start: u64,
    pool_len: u64,
    free_count: u64,
    hint_word: usize,
    words: Vec<u64>,
}

impl FreeBitmap {
    fn new_all_free(pool_start: u64, pool_len: u64) -> Self {
        let word_count = (pool_len as usize).div_ceil(64);
        let mut bm = Self { pool_start, pool_len, free_count: pool_len, hint_word: 0, words: vec![!0u64; word_count] };
        bm.reset_all_free();
        bm
    }

    fn reset_all_free(&mut self) {
        self.words.fill(!0u64);
        let rem = (self.pool_len % 64) as u32;
        if rem != 0
            && let Some(last) = self.words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        self.free_count = self.pool_len;
        self.hint_word = 0;
    }

    fn locate(&self, block: u64) -> Option<(usize, u64)> {
        let rel = block.checked_sub(self.pool_start)?;
        if rel >= self.pool_len {
            return None;
        }
        Some(((rel / 64) as usize, 1u64 << (rel % 64)))
    }

    fn mark_used(&mut self, block: u64) {
        let Some((w, bit)) = self.locate(block) else {
            return;
        };
        if (self.words[w] & bit) != 0 {
            self.words[w] &= !bit;
            self.free_count -= 1;
        }
    }

    fn mark_free(&mut self, block: u64) {
        let Some((w, bit)) = self.locate(block) else {
            return;
        };
        if (self.words[w] & bit) == 0 {
            self.words[w] |= bit;
            self.free_count += 1;
            if w < self.hint_word {
                self.hint_word = w;
            }
        }
    }

    fn alloc(&mut self) -> Option<u64> {
        if self.free_count == 0 || self.words.is_empty() {
            return None;
        }
        let n = self.words.len();
        for offset in 0..n {
            let w = (self.hint_word + offset) % n;
            let word = self.words[w];
            if word != 0 {
                let tz = word.trailing_zeros() as u64;
                self.words[w] &= !(1u64 << tz);
                self.free_count -= 1;
                self.hint_word = w;
                return Some(self.pool_start + (w as u64) * 64 + tz);
            }
        }
        None
    }

    const fn free_count(&self) -> u64 {
        self.free_count
    }

    const fn used_count(&self) -> u64 {
        self.pool_len - self.free_count
    }
}

/// Core redirect-on-write snapshot engine over a `base` device and a `store` device.
///
/// The base and store locks are never held together by this engine; every I/O
/// call touches either `base` or `store` one at a time.
pub struct SnapEngine<B: BlockDevice, S: BlockDevice> {
    base: B,
    store: S,
    base_info: BlockInfo,
    header: StoreHeader,
    table: LayerTable,
    active_slot: TableSlot,
    /// Maps for Sealed (or Committing) layers, keyed by layer id (`volume_block -> store_block`).
    sealed_maps: BTreeMap<u32, BTreeMap<u64, u64>>,
    /// In-memory map for the current Open top layer (`volume_block -> store_block`).
    open_map: BTreeMap<u64, u64>,
    /// Sorted merged read index of all sealed layers strictly below the Open
    /// layer (`(volume_block, store_block)`). Built fallibly via `try_reserve_exact`.
    sealed_merged: Vec<(u64, u64)>,
    /// Rebuilt free-block bitmap over `header.data_start_block..header.audit_start_block`.
    free_blocks: FreeBitmap,
    /// Whether the base superblock currently carries this store's marker.
    base_marked: bool,
    /// A direct audit write/flush failed (not a caller bounds error).
    audit_io_failed: bool,
}

impl<B: BlockDevice, S: BlockDevice> SnapEngine<B, S> {
    #[allow(clippy::too_many_arguments)]
    fn assemble(
        base: B,
        store: S,
        header: StoreHeader,
        table: LayerTable,
        active_slot: TableSlot,
        sealed_maps: BTreeMap<u32, BTreeMap<u64, u64>>,
        open_map: BTreeMap<u64, u64>,
        base_marked: bool,
    ) -> Result<Self, OpenError> {
        let base_info = base.info();
        let mut engine = Self {
            base,
            store,
            base_info,
            free_blocks: FreeBitmap::new_all_free(header.data_start_block, header.pool_blocks()),
            header,
            table,
            active_slot,
            sealed_maps,
            open_map,
            sealed_merged: Vec::new(),
            base_marked,
            audit_io_failed: false,
        };
        engine.rebuild_index_and_free_pool().map_err(OpenError::Format)?;
        Ok(engine)
    }

    /// Open `store` paired with `base` and run full boot recovery.
    ///
    /// Never formats a disk. Never writes to either disk when returning
    /// [`OpenError::NotAStore`], [`OpenError::ForeignStore`], or
    /// [`OpenError::CommitMapUnreadable`]; [`OpenError::Io`] may follow
    /// partial, redo-safe recovery writes.
    pub fn open_and_recover(base: B, store: S) -> Result<(Self, RecoveryReport), OpenError> {
        let header = match probe_header(&store) {
            Ok(Some(h)) => h,
            Ok(None) => return Err(OpenError::NotAStore),
            Err(FormatError::Io(e)) => return Err(OpenError::Io(e)),
            Err(e) => return Err(OpenError::CorruptHeader(e)),
        };

        let (table, active_slot) = read_newest_valid_table(&store, &header)?;
        let base_marker = read_base_marker(&base)?;

        // Pairing check runs before any replay or passthrough attachment.
        if table.layers.is_empty() {
            let base_state = match base_marker {
                None => EmptyBase::Unmarked,
                Some(id) if id == header.store_id => EmptyBase::MarkedOurs,
                Some(_) => return Err(OpenError::ForeignStore),
            };
            let engine = Self::assemble(
                base,
                store,
                header,
                table,
                active_slot,
                BTreeMap::new(),
                BTreeMap::new(),
                base_state == EmptyBase::MarkedOurs,
            )?;
            return Ok((engine, RecoveryReport::Empty { base: base_state }));
        }
        if base_marker != Some(header.store_id) {
            return Err(OpenError::ForeignStore);
        }

        // Case 1: Committing — redo step 4 (newest copy only) and step 5.
        if table.layers.iter().any(|l| l.state == LayerState::Committing) {
            let maps = match load_maps(&store, &header, &table.layers) {
                Ok(m) => m,
                Err(MapLoadError::Io(e)) => return Err(OpenError::Io(e)),
                Err(MapLoadError::Corrupt { idx, .. }) => {
                    return Err(OpenError::CommitMapUnreadable { layer_id: table.layers[idx].id });
                }
            };
            let merged =
                try_merge_layer_maps(&table.layers, &maps, None).map_err(|_| OpenError::Format(FormatError::NoMem))?;
            let copied = copy_merged_to_base(&base, &store, &merged)?;
            base.flush()?;

            let layer_count = table.layers.len();
            let mut next_table = table.cleared();
            let next_slot = publish_table(&store, &header, active_slot, &mut next_table)?;

            write_base_marker(&base, None)?;

            let engine =
                Self::assemble(base, store, header, next_table, next_slot, BTreeMap::new(), BTreeMap::new(), false)?;
            return Ok((engine, RecoveryReport::Committed { layers: layer_count, blocks: copied }));
        }

        // Case 2: Pending undo (`undo_target` or any `Dropping` layer).
        if table.undo_target.is_some() || table.layers.iter().any(|l| l.state == LayerState::Dropping) {
            let target_idx = if let Some(tid) = table.undo_target {
                table.layers.iter().position(|l| l.id == tid).ok_or(OpenError::Format(FormatError::InvalidTable))?
            } else {
                table.layers.iter().rposition(|l| l.state != LayerState::Dropping).unwrap_or(0)
            };
            return match load_maps(&store, &header, &table.layers[..target_idx]) {
                Ok(sealed_maps) => {
                    drop_above(base, store, header, table, active_slot, target_idx, sealed_maps, DropKind::Undo)
                }
                Err(MapLoadError::Io(e)) => Err(OpenError::Io(e)),
                Err(MapLoadError::Corrupt { idx, loaded }) => {
                    drop_above(base, store, header, table, active_slot, idx, loaded, DropKind::Corrupt)
                }
            };
        }

        // Case 3: Normal Sealed + Open layers.
        let top_idx = table.layers.len() - 1;
        let sealed_maps = match load_maps(&store, &header, &table.layers[..top_idx]) {
            Ok(m) => m,
            Err(MapLoadError::Io(e)) => return Err(OpenError::Io(e)),
            Err(MapLoadError::Corrupt { idx, loaded }) => {
                return drop_above(base, store, header, table, active_slot, idx, loaded, DropKind::Corrupt);
            }
        };

        let top = &table.layers[top_idx];
        let top_id = top.id;
        if table.clean {
            match load_layer_map(&store, &header, top) {
                Ok(open_map) => {
                    let engine = Self::assemble(base, store, header, table, active_slot, sealed_maps, open_map, true)?;
                    return Ok((engine, RecoveryReport::Clean));
                }
                Err(FormatError::Io(e)) => return Err(OpenError::Io(e)),
                Err(_) => {
                    return drop_above(
                        base,
                        store,
                        header,
                        table,
                        active_slot,
                        top_idx,
                        sealed_maps,
                        DropKind::Corrupt,
                    );
                }
            }
        }

        // Unclean (crash): empty the Open layer so the volume returns to snapshot `top_id`.
        let dropped_blocks = top.block_count;
        let needs_table_write = !top.map_pages.is_empty() || top.block_count != 0 || top.state != LayerState::Open;
        let mut final_table = table;
        let final_slot = if needs_table_write {
            final_table.truncate_to_open(top_idx);
            publish_table(&store, &header, active_slot, &mut final_table)?
        } else {
            active_slot
        };

        let engine = Self::assemble(base, store, header, final_table, final_slot, sealed_maps, BTreeMap::new(), true)?;
        Ok((engine, RecoveryReport::CrashEmptiedOpen { snapshot_id: top_id, dropped_blocks }))
    }

    /// Base volume geometry.
    pub fn info(&self) -> BlockInfo {
        self.base_info
    }

    /// 128-bit store identifier from the header.
    pub const fn store_id(&self) -> [u8; 16] {
        self.header.store_id
    }

    /// Audit region `(start_block, block_count)` in 4 KiB store blocks.
    pub const fn audit_region(&self) -> (u64, u64) {
        (self.header.audit_start_block, self.header.audit_block_count)
    }

    /// Read a bounded, sector-aligned audit range for boot recovery and inspection.
    /// The caller supplies storage; no volume cache or CoW mapping is consulted.
    pub fn read_audit_sectors(&self, slot: u64, bytes: &mut [u8]) -> Result<(), BlockError> {
        if bytes.is_empty() || !bytes.len().is_multiple_of(SECTOR_SIZE) {
            return Err(BlockError::Unaligned);
        }
        let count = (bytes.len() / SECTOR_SIZE) as u64;
        let end = slot.checked_add(count).ok_or(BlockError::OutOfRange)?;
        if end > self.header.audit_block_count * SECTORS_PER_BLOCK {
            return Err(BlockError::OutOfRange);
        }
        self.store.read_sectors(self.audit_lba(slot)?, bytes)
    }

    /// Whether the store can durably flush audit appends.
    pub fn audit_flush_supported(&self) -> bool {
        self.store.info().flush_supported
    }

    /// Write exactly one audit sector and flush the store before returning.
    /// Audit writes are not gated by `undo_pending`.
    pub fn write_audit_sector(&mut self, slot: u64, bytes: &[u8; SECTOR_SIZE]) -> Result<(), BlockError> {
        let lba = self.audit_lba(slot)?;
        if !self.store.info().flush_supported {
            return Err(BlockError::Io);
        }
        let result = self.store.write_sectors(lba, bytes).and_then(|()| self.store.flush());
        self.audit_io_failed |= result.is_err();
        result
    }

    /// Whether direct audit I/O failed since open, excluding invalid slot arguments.
    /// Kernel callers use this to trip the volume latch after releasing Lock 7a.
    pub const fn audit_io_failed(&self) -> bool {
        self.audit_io_failed
    }

    fn audit_lba(&self, slot: u64) -> Result<u64, BlockError> {
        if slot >= self.header.audit_block_count * SECTORS_PER_BLOCK {
            return Err(BlockError::OutOfRange);
        }
        Ok(self.header.audit_start_block * SECTORS_PER_BLOCK + slot)
    }

    /// Whether any snapshot layer currently exists (base is frozen).
    pub fn has_layers(&self) -> bool {
        !self.table.layers.is_empty()
    }

    /// Whether a commit has reached step 3 (`Committing` durable) and has not
    /// finished step 5a yet.
    pub fn is_committing(&self) -> bool {
        self.table.layers.iter().any(|l| l.state == LayerState::Committing)
    }

    /// Whether an undo was committed (step 4) but not finished (step 5),
    /// leaving `undo_target` set for boot recovery to complete.
    pub const fn undo_pending(&self) -> Option<u32> {
        self.table.undo_target
    }

    #[cfg(test)]
    pub(crate) fn sealed_map_count(&self) -> usize {
        self.sealed_maps.len()
    }

    /// Record whether the base superblock carries this store's marker (updated
    /// by the kernel when it marks/unmarks the base through `BlockCache`).
    pub fn set_base_marked(&mut self, marked: bool) {
        self.base_marked = marked;
    }

    /// Current status for `snap status`.
    pub fn status(&self) -> StoreStatus {
        let open = self.table.layers.last().filter(|l| l.state == LayerState::Open);
        StoreStatus {
            store_id: self.header.store_id,
            total_blocks: self.header.total_blocks,
            pool_blocks: self.header.pool_blocks(),
            used_blocks: self.free_blocks.used_count(),
            free_blocks: self.free_blocks.free_count(),
            audit_blocks: self.header.audit_block_count,
            layer_count: self.table.layers.len(),
            open_layer_id: open.map(|l| l.id),
            open_layer_blocks: if open.is_some() { self.open_map.len() as u64 } else { 0 },
            clean: self.table.clean,
            undo_target: self.table.undo_target,
            base_marked: self.base_marked,
        }
    }

    /// Layer list for `snap list`, ordered oldest to newest.
    pub fn list_layers(&self) -> Vec<LayerSummary> {
        self.table
            .layers
            .iter()
            .map(|l| {
                let blocks = if l.state == LayerState::Open { self.open_map.len() as u64 } else { l.block_count };
                LayerSummary {
                    id: l.id,
                    parent: l.parent,
                    state: l.state,
                    created_sec: l.created_sec,
                    label: l.label.clone(),
                    blocks,
                }
            })
            .collect()
    }

    /// Clear the `clean` flag durably on read-write mount (or after a failed
    /// power-off) before any store write lands.
    pub fn clear_clean_if_set(&mut self) -> Result<(), SnapError> {
        if !self.table.clean {
            return Ok(());
        }
        let mut next = self.table.clone();
        next.clean = false;
        self.publish(next)?;
        Ok(())
    }

    /// Persist the Open layer's map pages and durably set `clean = true`
    /// (called during clean shutdown/reboot while holding `GateClosed`).
    pub fn mark_clean(&mut self) -> Result<(), SnapError> {
        if self.is_committing() {
            return Err(SnapError::ReadOnly);
        }
        if self.table.layers.is_empty() || self.table.undo_target.is_some() {
            return Ok(());
        }
        self.store.flush()?;
        self.base.flush()?;

        self.publish_with_open_map(|next, new_pages, count| {
            let top = next.layers.last_mut().expect("non-empty layers");
            top.map_pages = new_pages;
            top.block_count = count;
            next.clean = true;
        })?;
        Ok(())
    }

    /// Validate that a new snapshot can be taken right now (no I/O).
    pub fn can_take_snapshot(&self) -> Result<(), SnapError> {
        if self.table.undo_target.is_some() || self.base_info.read_only || self.is_committing() {
            return Err(SnapError::ReadOnly);
        }
        if self.table.layers.len() >= MAX_LAYERS {
            return Err(SnapError::TooManyLayers);
        }
        let pool = self.header.pool_blocks();
        let used = self.free_blocks.used_count();
        if u128::from(used) * 100 > u128::from(pool) * u128::from(SNAP_MAX_USED_PERCENT) {
            return Err(SnapError::StoreFull);
        }
        let pages_needed =
            if self.table.layers.is_empty() { 0 } else { self.open_map.len().div_ceil(MAP_ENTRIES_PER_PAGE) as u64 };
        if self.free_blocks.free_count() < pages_needed {
            return Err(SnapError::StoreFull);
        }
        Ok(())
    }

    /// Mark the base superblock (if no layers exist yet) and take a snapshot.
    ///
    /// Used when no cache sits above `base` (host tests); the kernel instead
    /// marks the base through `BlockCache` + `ext4plus::Superblock` before
    /// calling [`Self::take_snapshot`].
    pub fn take_snapshot_with_base_marker(&mut self, label: &str, created_sec: i64) -> Result<u32, SnapError> {
        self.can_take_snapshot()?;
        if self.table.layers.is_empty() {
            write_base_marker(&self.base, Some(self.header.store_id))?;
            self.base_marked = true;
        }
        self.take_snapshot_checked(label, created_sec)
    }

    /// Seal the current Open top layer (if any) and open a new layer `N`.
    ///
    /// The caller must already have closed the gate, write-protected shared
    /// mappings, synced the filesystem, and marked the base volume (if this is
    /// the first snapshot).
    pub fn take_snapshot(&mut self, label: &str, created_sec: i64) -> Result<u32, SnapError> {
        self.can_take_snapshot()?;
        self.take_snapshot_checked(label, created_sec)
    }

    fn take_snapshot_checked(&mut self, label: &str, created_sec: i64) -> Result<u32, SnapError> {
        let prev_top_id = self.table.layers.last().map(|l| l.id);
        let new_id = self.table.next_layer_id;
        let next_layer_id = new_id.checked_add(1).ok_or(SnapError::TooManyLayers)?;
        let truncated_label = truncate_utf8(label, MAX_LABEL_LEN);

        // Build the post-seal merged index (with the current Open layer as the
        // newest sealed layer) BEFORE publishing anything so an OOM returns
        // `SnapError::NoMem` without altering on-disk state or leaving
        // `sealed_merged` stale.
        let new_sealed_merged = if prev_top_id.is_some() {
            try_merge_layer_maps(&self.table.layers, &self.sealed_maps, Some(&self.open_map))?
        } else {
            Vec::new()
        };

        // Flush any dirty Open layer data blocks (and base before first freeze).
        self.store.flush()?;
        self.base.flush()?;

        self.publish_with_open_map(|next, new_sealed_pages, count| {
            if let Some(prev) = next.layers.last_mut() {
                prev.state = LayerState::Sealed;
                prev.map_pages = new_sealed_pages;
                prev.block_count = count;
            }
            next.layers.push(LayerMeta {
                id: new_id,
                parent: prev_top_id.unwrap_or(0),
                state: LayerState::Open,
                created_sec,
                block_count: 0,
                label: String::from(truncated_label),
                map_pages: Vec::new(),
            });
            next.next_layer_id = next_layer_id;
            next.clean = false;
        })?;

        if let Some(prev_id) = prev_top_id {
            let sealed_map = core::mem::take(&mut self.open_map);
            self.sealed_maps.insert(prev_id, sealed_map);
            self.sealed_merged = new_sealed_merged;
        }
        Ok(new_id)
    }

    /// Fold every layer into `base` (commit steps 2..=5a), leaving the store
    /// table empty and durable.
    ///
    /// If a previous commit failed after step 3 (`is_committing()`), retrying
    /// skips directly to step 4 and finishes the commit idempotently.
    ///
    /// Callers that run above a live `BlockCache` (the kernel) should then clear
    /// the base marker through `BlockCache` + `ext4plus::Superblock` and sync;
    /// callers without a cache above `base` can use [`Self::commit_with_base_marker`].
    pub fn commit_layers(&mut self) -> Result<CommitReport, SnapError> {
        if self.table.undo_target.is_some() || self.base_info.read_only {
            return Err(SnapError::ReadOnly);
        }
        if self.table.layers.is_empty() {
            return Ok(CommitReport { layers: 0, blocks: 0 });
        }

        // Build the merged copy list BEFORE making `Committing` durable so an
        // OOM fails cleanly without leaving the volume in `Committing` state.
        let layer_count = self.table.layers.len();
        let merged = try_merge_layer_maps(&self.table.layers, &self.sealed_maps, Some(&self.open_map))?;

        // Steps 2-3: unless retrying a commit that already made `Committing` durable,
        // flush Open data, persist Open map pages, and mark all layers `Committing`.
        if !self.is_committing() {
            self.store.flush()?;
            self.publish_with_open_map(|next, new_open_pages, count| {
                if let Some(top) = next.layers.last_mut() {
                    top.map_pages = new_open_pages;
                    top.block_count = count;
                }
                for layer in &mut next.layers {
                    layer.state = LayerState::Committing;
                }
                next.clean = false;
            })?;
        }

        // Step 4: copy ONLY the newest copy of each volume block into `base`, then flush `base`.
        let copied = copy_merged_to_base(&self.base, &self.store, &merged)?;
        self.base.flush()?;

        // Step 5a: clear all layers and flush `store`.
        let empty_table = self.table.cleared();
        self.publish(empty_table)?;

        self.sealed_maps.clear();
        self.open_map.clear();
        self.sealed_merged.clear();
        self.rebuild_free_pool_in_place();

        Ok(CommitReport { layers: layer_count, blocks: copied })
    }

    /// Full commit including clearing the base superblock marker directly on
    /// `base` (step 5b).
    pub fn commit_with_base_marker(&mut self) -> Result<CommitReport, SnapError> {
        let report = self.commit_layers()?;
        if self.base_marked {
            write_base_marker(&self.base, None)?;
            self.base_marked = false;
        }
        Ok(report)
    }

    fn check_undo_allowed(&self) -> Result<(), SnapError> {
        // This is rechecked by execute_live_undo under the same engine lock as
        // audit writes, immediately before publishing the undo commit table.
        if self.audit_io_failed || self.table.undo_target.is_some() || self.is_committing() || self.base_info.read_only
        {
            return Err(SnapError::ReadOnly);
        }
        Ok(())
    }

    fn write_table_slot(&mut self, encoded: &[u8]) -> Result<TableSlot, SnapError> {
        let slot = self.active_slot.other();
        self.store.write_sectors(self.header.table_block(slot) * SECTORS_PER_BLOCK, encoded)?;
        self.store.flush()?;
        Ok(slot)
    }

    /// Validate `target` and pre-allocate every buffer needed by live `undo`
    /// steps 4 and 5 (commit table, final table, both 64 KiB encoded copies,
    /// and the post-undo merged read index) before the commit point (M11 N2, #658).
    ///
    /// Performs no device I/O, mutates no engine state, and makes every
    /// allocation fallibly so a shortage answers [`SnapError::NoMem`].
    pub fn prepare_live_undo(&self, target: UndoTarget) -> Result<PreparedUndo, SnapError> {
        self.check_undo_allowed()?;
        if self.table.layers.is_empty() {
            return Err(SnapError::NoSnapshots);
        }
        let target_idx = match target {
            UndoTarget::Latest => self.table.layers.len() - 1,
            UndoTarget::First => 0,
            UndoTarget::Id(id) => self.table.layers.iter().position(|l| l.id == id).ok_or(SnapError::NotFound)?,
        };
        let target_id = self.table.layers[target_idx].id;
        let dropped_layers = self.table.layers.len() - 1 - target_idx;

        let mut commit_encoded = try_table_buf()?;
        let mut final_encoded = try_table_buf()?;

        let mut commit_table = self.table.try_clone()?;
        commit_table.seq = self.table.seq.wrapping_add(1);
        commit_table.clean = false;
        commit_table.undo_target = Some(target_id);
        for layer in &mut commit_table.layers[target_idx + 1..] {
            layer.state = LayerState::Dropping;
        }
        commit_table.encode_into(&mut commit_encoded)?;

        let mut final_table = commit_table.try_clone()?;
        final_table.truncate_to_open(target_idx);
        final_table.seq = self.table.seq.wrapping_add(2);
        final_table.encode_into(&mut final_encoded)?;

        // Build the post-undo merged index from the immutable sealed layers
        // strictly below `target_idx` with fallible reservation so step 5
        // performs zero allocations.
        let new_sealed_merged = try_merge_layer_maps(&self.table.layers[..target_idx], &self.sealed_maps, None)?;

        Ok(PreparedUndo {
            store_id: self.header.store_id,
            base_seq: self.table.seq,
            target_idx,
            target_id,
            dropped_layers,
            commit_table,
            commit_encoded,
            final_table,
            final_encoded,
            new_sealed_merged,
        })
    }

    /// Re-check that `prepared` is still valid against this engine's current
    /// state (called under the closed gate before step 2's cache invalidation).
    pub fn check_prepared_undo(&self, prepared: &PreparedUndo) -> Result<(), SnapError> {
        self.check_undo_allowed()?;
        // Every table publish increments `seq` and flips `active_slot`, so
        // checking `(store_id, base_seq)` implies `active_slot` as well.
        if self.header.store_id != prepared.store_id || self.table.seq != prepared.base_seq {
            return Err(SnapError::ReadOnly);
        }
        Ok(())
    }

    /// Execute live `undo` steps 4 and 5 using pre-allocated buffers from
    /// [`Self::prepare_live_undo`] (M11 N2, #658).
    ///
    /// Refuses with [`SnapError::ReadOnly`] before issuing any write if the
    /// engine state or store identity changed since preparation.
    ///
    /// - **Step 4 (commit point):** writes the `Dropping` + `undo_target: N`
    ///   table to the alternate A/B slot and flushes `store`. A crash after
    ///   this flush is finished identically by boot recovery.
    /// - **Step 5 (free):** writes the final table (layers above N dropped,
    ///   layer N reopened empty, `undo_target` cleared) and flushes `store`,
    ///   then frees store blocks and installs the rebuilt merged index in
    ///   memory with zero heap allocations.
    pub fn execute_live_undo(&mut self, prepared: PreparedUndo) -> Result<UndoReport, SnapError> {
        self.check_prepared_undo(&prepared)?;

        // Step 4: commit point (`Dropping` + `undo_target: N`, durable).
        let commit_slot = self.write_table_slot(&prepared.commit_encoded)?;
        self.table = prepared.commit_table;
        self.active_slot = commit_slot;

        // Step 5: write final table (`undo_target` cleared, layers above N dropped),
        // flush, then release store blocks and install rebuilt merged index in memory.
        let final_slot = self.write_table_slot(&prepared.final_encoded)?;

        let used_before = self.free_blocks.used_count();
        self.table = prepared.final_table;
        self.active_slot = final_slot;
        let keep_sealed = &self.table.layers[..prepared.target_idx];
        self.sealed_maps.retain(|id, _| keep_sealed.iter().any(|l| l.id == *id));
        self.open_map.clear();
        self.sealed_merged = prepared.new_sealed_merged;
        self.rebuild_free_pool_in_place();
        let freed_blocks = used_before.saturating_sub(self.free_blocks.used_count());

        Ok(UndoReport { target_id: prepared.target_id, dropped_layers: prepared.dropped_layers, freed_blocks })
    }

    /// Convenience wrapper running [`Self::prepare_live_undo`] followed by
    /// [`Self::execute_live_undo`] (host tests).
    #[cfg(test)]
    pub fn live_undo(&mut self, target: UndoTarget) -> Result<UndoReport, SnapError> {
        let prepared = self.prepare_live_undo(target)?;
        self.execute_live_undo(prepared)
    }

    /// Read sectors from the logical volume, splitting multi-block and
    /// partial-block requests into 4 KiB blocks.
    pub fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), SnapError> {
        validate_sector_range(self.base_info, lba, buf.len())?;
        if self.table.layers.is_empty() {
            self.base.read_sectors(lba, buf)?;
            return Ok(());
        }
        let mut scratch = [0u8; BLOCK_SIZE];
        for chunk in block_chunks(lba, (buf.len() / SECTOR_SIZE) as u64) {
            if chunk.is_full_block() {
                let dst: &mut [u8; BLOCK_SIZE] =
                    (&mut buf[chunk.buf_off..chunk.buf_off + BLOCK_SIZE]).try_into().expect("4 KiB chunk");
                self.read_block(chunk.vol_blk, dst)?;
            } else {
                self.read_block(chunk.vol_blk, &mut scratch)?;
                let blk_off = chunk.sec_in_blk * SECTOR_SIZE;
                buf[chunk.buf_off..chunk.buf_off + chunk.byte_len]
                    .copy_from_slice(&scratch[blk_off..blk_off + chunk.byte_len]);
            }
        }
        Ok(())
    }

    /// Write sectors to the logical volume, passing through directly to `base`
    /// when no snapshot exists and redirecting into the Open layer otherwise.
    pub fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), SnapError> {
        if self.base_info.read_only || self.table.undo_target.is_some() || self.is_committing() {
            return Err(SnapError::ReadOnly);
        }
        validate_sector_range(self.base_info, lba, buf.len())?;
        if self.table.layers.is_empty() {
            self.base.write_sectors(lba, buf)?;
            return Ok(());
        }
        self.clear_clean_if_set()?;
        let mut scratch = [0u8; BLOCK_SIZE];
        for chunk in block_chunks(lba, (buf.len() / SECTOR_SIZE) as u64) {
            if chunk.is_full_block() {
                let src: &[u8; BLOCK_SIZE] =
                    (&buf[chunk.buf_off..chunk.buf_off + BLOCK_SIZE]).try_into().expect("4 KiB chunk");
                self.write_block(chunk.vol_blk, src)?;
            } else {
                self.read_block(chunk.vol_blk, &mut scratch)?;
                let blk_off = chunk.sec_in_blk * SECTOR_SIZE;
                scratch[blk_off..blk_off + chunk.byte_len]
                    .copy_from_slice(&buf[chunk.buf_off..chunk.buf_off + chunk.byte_len]);
                self.write_block(chunk.vol_blk, &scratch)?;
            }
        }
        Ok(())
    }

    /// Flush volatile caches: `base` alone when no layers exist, otherwise
    /// `store` first then `base`.
    pub fn flush(&mut self) -> Result<(), SnapError> {
        if self.has_layers() {
            self.store.flush()?;
        }
        self.base.flush()?;
        Ok(())
    }

    fn publish(&mut self, mut next: LayerTable) -> Result<(), FormatError> {
        let next_slot = publish_table(&self.store, &self.header, self.active_slot, &mut next)?;
        self.table = next;
        self.active_slot = next_slot;
        Ok(())
    }

    /// Persist the current Open layer's map pages (if any layers exist), mutate
    /// a cloned table with the new map page list, publish durably to the other
    /// A/B slot, and free the superseded Open map pages on success.
    ///
    /// If the table write or flush returns an I/O error, the outcome on disk is
    /// unknown so the newly allocated map pages are deliberately NOT freed
    /// (they remain reserved until boot recovery rebuilds the free pool).
    fn publish_with_open_map(&mut self, mutate: impl FnOnce(&mut LayerTable, Vec<u64>, u64)) -> Result<(), SnapError> {
        let (old_open_pages, new_pages) = match self.table.layers.last() {
            Some(top) => {
                let top_id = top.id;
                let old = top.map_pages.clone();
                let new = self.write_open_map_pages_durable(top_id)?;
                (old, new)
            }
            None => (Vec::new(), Vec::new()),
        };

        let mut next = self.table.clone();
        mutate(&mut next, new_pages.clone(), self.open_map.len() as u64);
        if let Err(e) = self.publish(next) {
            // Only free if encoding failed before any table write was issued.
            if !matches!(e, FormatError::Io(_)) {
                self.free_pages(&new_pages);
            }
            return Err(e.into());
        }
        self.free_pages(&old_open_pages);
        Ok(())
    }

    fn read_block(&self, vol_blk: u64, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), SnapError> {
        let mapped = self.open_map.get(&vol_blk).copied().or_else(|| {
            self.sealed_merged.binary_search_by_key(&vol_blk, |&(k, _)| k).ok().map(|i| self.sealed_merged[i].1)
        });
        if let Some(store_blk) = mapped {
            self.store.read_sectors(store_blk * SECTORS_PER_BLOCK, dst)?;
        } else {
            let lba = vol_blk * SECTORS_PER_BLOCK;
            let avail_secs = self.base_info.sector_count.saturating_sub(lba).min(SECTORS_PER_BLOCK);
            let avail_bytes = avail_secs as usize * SECTOR_SIZE;
            if avail_bytes < BLOCK_SIZE {
                dst[avail_bytes..].fill(0);
            }
            self.base.read_sectors(lba, &mut dst[..avail_bytes])?;
        }
        Ok(())
    }

    fn write_block(&mut self, vol_blk: u64, src: &[u8; BLOCK_SIZE]) -> Result<(), SnapError> {
        match self.table.layers.last() {
            Some(top) if top.state == LayerState::Open => {}
            _ => return Err(SnapError::ReadOnly),
        }
        if let Some(&store_blk) = self.open_map.get(&vol_blk) {
            // Already in Open layer: rewrite in place.
            self.store.write_sectors(store_blk * SECTORS_PER_BLOCK, src)?;
            return Ok(());
        }
        let store_blk = self.free_blocks.alloc().ok_or(SnapError::StoreFull)?;
        if let Err(e) = self.store.write_sectors(store_blk * SECTORS_PER_BLOCK, src) {
            self.free_blocks.mark_free(store_blk);
            return Err(e.into());
        }
        self.open_map.insert(vol_blk, store_blk);
        Ok(())
    }

    fn write_open_map_pages_durable(&mut self, layer_id: u32) -> Result<Vec<u64>, SnapError> {
        if self.open_map.is_empty() {
            return Ok(Vec::new());
        }
        let entries: Vec<(u64, u64)> = self.open_map.iter().map(|(&k, &v)| (k, v)).collect();
        let page_count = entries.len().div_ceil(MAP_ENTRIES_PER_PAGE);
        let mut allocated = Vec::with_capacity(page_count);
        let res: Result<(), SnapError> = (|| {
            for _ in 0..page_count {
                allocated.push(self.free_blocks.alloc().ok_or(SnapError::StoreFull)?);
            }
            for (page_idx, (chunk, &store_blk)) in
                entries.chunks(MAP_ENTRIES_PER_PAGE).zip(allocated.iter()).enumerate()
            {
                let page_bytes = encode_map_page(layer_id, page_idx as u32, chunk)?;
                self.store.write_sectors(store_blk * SECTORS_PER_BLOCK, &page_bytes)?;
            }
            self.store.flush()?;
            Ok(())
        })();
        if let Err(e) = res {
            self.free_pages(&allocated);
            return Err(e);
        }
        Ok(allocated)
    }

    fn free_pages(&mut self, pages: &[u64]) {
        for &blk in pages {
            self.free_blocks.mark_free(blk);
        }
    }

    /// Rebuild `free_blocks` in place (zero heap allocation) from `self.table`,
    /// `self.sealed_maps`, and `self.open_map`.
    fn rebuild_free_pool_in_place(&mut self) {
        self.free_blocks.reset_all_free();
        for layer in &self.table.layers {
            for &map_blk in &layer.map_pages {
                self.free_blocks.mark_used(map_blk);
            }
            if layer.state == LayerState::Open {
                for &store_blk in self.open_map.values() {
                    self.free_blocks.mark_used(store_blk);
                }
            } else if let Some(map) = self.sealed_maps.get(&layer.id) {
                for &store_blk in map.values() {
                    self.free_blocks.mark_used(store_blk);
                }
            }
        }
    }

    /// Rebuild `sealed_merged` and `free_blocks` from `self.table`,
    /// `self.sealed_maps`, and `self.open_map`.
    fn rebuild_index_and_free_pool(&mut self) -> Result<(), FormatError> {
        let sealed_len = self.table.layers.iter().take_while(|l| l.state != LayerState::Open).count();
        self.sealed_merged = try_merge_layer_maps(&self.table.layers[..sealed_len], &self.sealed_maps, None)
            .map_err(|_| FormatError::NoMem)?;
        self.rebuild_free_pool_in_place();
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum DropKind {
    Undo,
    Corrupt,
}

#[allow(clippy::too_many_arguments)]
fn drop_above<B: BlockDevice, S: BlockDevice>(
    base: B,
    store: S,
    header: StoreHeader,
    mut table: LayerTable,
    active_slot: TableSlot,
    keep_idx: usize,
    sealed_maps: BTreeMap<u32, BTreeMap<u64, u64>>,
    kind: DropKind,
) -> Result<(SnapEngine<B, S>, RecoveryReport), OpenError> {
    let keep_id = table.layers[keep_idx].id;
    let dropped_layers = table.layers.len() - 1 - keep_idx;
    table.truncate_to_open(keep_idx);
    let next_slot = publish_table(&store, &header, active_slot, &mut table)?;
    let engine = SnapEngine::assemble(base, store, header, table, next_slot, sealed_maps, BTreeMap::new(), true)?;
    let report = match kind {
        DropKind::Undo => RecoveryReport::Undone { target_id: keep_id, dropped_layers },
        DropKind::Corrupt => RecoveryReport::CorruptMapDropped { snapshot_id: keep_id, dropped_layers },
    };
    Ok((engine, report))
}

enum MapLoadError {
    Io(BlockError),
    Corrupt { idx: usize, loaded: BTreeMap<u32, BTreeMap<u64, u64>> },
}

fn load_maps<S: BlockDevice + ?Sized>(
    store: &S,
    header: &StoreHeader,
    layers: &[LayerMeta],
) -> Result<BTreeMap<u32, BTreeMap<u64, u64>>, MapLoadError> {
    let mut loaded = BTreeMap::new();
    for (idx, layer) in layers.iter().enumerate() {
        match load_layer_map(store, header, layer) {
            Ok(map) => {
                loaded.insert(layer.id, map);
            }
            Err(FormatError::Io(e)) => return Err(MapLoadError::Io(e)),
            Err(_) => return Err(MapLoadError::Corrupt { idx, loaded }),
        }
    }
    Ok(loaded)
}

fn try_table_buf() -> Result<Vec<u8>, SnapError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(TABLE_BYTES).map_err(|_| SnapError::NoMem)?;
    buf.resize(TABLE_BYTES, 0);
    Ok(buf)
}

#[cfg(test)]
std::thread_local! {
    static FAIL_NEXT_MERGE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn arm_merge_oom() {
    FAIL_NEXT_MERGE.with(|f| f.set(true));
}

/// Merge layer maps oldest-to-newest into a sorted `(vol_blk, store_blk)` list
/// using fallible pre-reservation (`SnapError::NoMem` on OOM).
fn try_merge_layer_maps(
    layers: &[LayerMeta],
    maps: &BTreeMap<u32, BTreeMap<u64, u64>>,
    open_map: Option<&BTreeMap<u64, u64>>,
) -> Result<Vec<(u64, u64)>, SnapError> {
    #[cfg(test)]
    if FAIL_NEXT_MERGE.with(|f| f.replace(false)) {
        return Err(SnapError::NoMem);
    }
    let map_for = |ord: usize, layer: &LayerMeta| {
        if layer.state == LayerState::Open || (ord + 1 == layers.len() && !maps.contains_key(&layer.id)) {
            open_map.or_else(|| maps.get(&layer.id))
        } else {
            maps.get(&layer.id)
        }
    };
    let mut total = 0usize;
    for (ord, layer) in layers.iter().enumerate() {
        if let Some(map) = map_for(ord, layer) {
            total = total.saturating_add(map.len());
        }
    }
    let mut raw: Vec<(u64, usize, u64)> = Vec::new();
    raw.try_reserve_exact(total).map_err(|_| SnapError::NoMem)?;
    for (ord, layer) in layers.iter().enumerate() {
        if let Some(map) = map_for(ord, layer) {
            for (&vol_blk, &store_blk) in map {
                raw.push((vol_blk, ord, store_blk));
            }
        }
    }
    // Sort by (vol_blk ascending, layer order descending) so the newest copy
    // of each volume block comes first, then deduplicate in place.
    raw.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    raw.dedup_by_key(|e| e.0);
    let mut merged = Vec::new();
    merged.try_reserve_exact(raw.len()).map_err(|_| SnapError::NoMem)?;
    for (vol_blk, _, store_blk) in raw {
        merged.push((vol_blk, store_blk));
    }
    Ok(merged)
}

struct BlockChunk {
    vol_blk: u64,
    sec_in_blk: usize,
    buf_off: usize,
    byte_len: usize,
}

impl BlockChunk {
    const fn is_full_block(&self) -> bool {
        self.sec_in_blk == 0 && self.byte_len == BLOCK_SIZE
    }
}

struct BlockChunks {
    cur_lba: u64,
    remaining: u64,
    buf_off: usize,
}

fn block_chunks(lba: u64, total_secs: u64) -> BlockChunks {
    BlockChunks { cur_lba: lba, remaining: total_secs, buf_off: 0 }
}

impl Iterator for BlockChunks {
    type Item = BlockChunk;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let vol_blk = self.cur_lba / SECTORS_PER_BLOCK;
        let sec_in_blk = (self.cur_lba % SECTORS_PER_BLOCK) as usize;
        let take = ((SECTORS_PER_BLOCK as usize) - sec_in_blk).min(self.remaining as usize);
        let byte_len = take * SECTOR_SIZE;
        let buf_off = self.buf_off;
        self.cur_lba += take as u64;
        self.remaining -= take as u64;
        self.buf_off += byte_len;
        Some(BlockChunk { vol_blk, sec_in_blk, buf_off, byte_len })
    }
}

pub(crate) fn read_newest_valid_table<S: BlockDevice + ?Sized>(
    store: &S,
    header: &StoreHeader,
) -> Result<(LayerTable, TableSlot), OpenError> {
    let read_slot = |slot: TableSlot| -> Result<Option<LayerTable>, OpenError> {
        let mut buf = vec![0u8; TABLE_BYTES];
        store.read_sectors(header.table_block(slot) * SECTORS_PER_BLOCK, &mut buf)?;
        match LayerTable::decode(&buf, header) {
            Ok(t) => Ok(Some(t)),
            Err(FormatError::Io(e)) => Err(OpenError::Io(e)),
            Err(_) => Ok(None),
        }
    };
    let res_a = read_slot(TableSlot::A)?;
    let res_b = read_slot(TableSlot::B)?;

    match (res_a, res_b) {
        (Some(a), Some(b)) => {
            if b.seq > a.seq {
                Ok((b, TableSlot::B))
            } else {
                Ok((a, TableSlot::A))
            }
        }
        (Some(a), None) => Ok((a, TableSlot::A)),
        (None, Some(b)) => Ok((b, TableSlot::B)),
        (None, None) => Err(OpenError::CorruptTables),
    }
}

fn publish_table<S: BlockDevice + ?Sized>(
    store: &S,
    header: &StoreHeader,
    active_slot: TableSlot,
    table: &mut LayerTable,
) -> Result<TableSlot, FormatError> {
    table.seq = table.seq.wrapping_add(1);
    let next_slot = active_slot.other();
    write_table_durable(store, header, next_slot, table)?;
    Ok(next_slot)
}

fn write_table_durable<S: BlockDevice + ?Sized>(
    store: &S,
    header: &StoreHeader,
    slot: TableSlot,
    table: &LayerTable,
) -> Result<(), FormatError> {
    let encoded = table.encode()?;
    store.write_sectors(header.table_block(slot) * SECTORS_PER_BLOCK, &encoded).map_err(FormatError::Io)?;
    store.flush().map_err(FormatError::Io)?;
    Ok(())
}

fn load_layer_map<S: BlockDevice + ?Sized>(
    store: &S,
    header: &StoreHeader,
    layer: &LayerMeta,
) -> Result<BTreeMap<u64, u64>, FormatError> {
    let mut map = BTreeMap::new();
    let mut page_buf = [0u8; BLOCK_SIZE];
    for (page_idx, &blk) in layer.map_pages.iter().enumerate() {
        store.read_sectors(blk * SECTORS_PER_BLOCK, &mut page_buf).map_err(FormatError::Io)?;
        let entries = decode_map_page(&page_buf, layer.id, page_idx as u32, header)?;
        for (vol_blk, store_blk) in entries {
            map.insert(vol_blk, store_blk);
        }
    }
    Ok(map)
}

fn copy_merged_to_base<B: BlockDevice + ?Sized, S: BlockDevice + ?Sized>(
    base: &B,
    store: &S,
    merged: &[(u64, u64)],
) -> Result<u64, BlockError> {
    let base_secs = base.info().sector_count;
    let mut buf = [0u8; BLOCK_SIZE];
    let mut copied = 0u64;
    for &(vol_blk, store_blk) in merged {
        store.read_sectors(store_blk * SECTORS_PER_BLOCK, &mut buf)?;
        let lba = vol_blk * SECTORS_PER_BLOCK;
        let write_secs = base_secs.saturating_sub(lba).min(SECTORS_PER_BLOCK);
        if write_secs == 0 {
            return Err(BlockError::OutOfRange);
        }
        let write_bytes = write_secs as usize * SECTOR_SIZE;
        base.write_sectors(lba, &buf[..write_bytes])?;
        copied += 1;
    }
    Ok(copied)
}

fn validate_sector_range(info: BlockInfo, lba: u64, len: usize) -> Result<(), BlockError> {
    if len == 0 || !len.is_multiple_of(SECTOR_SIZE) {
        return Err(BlockError::Unaligned);
    }
    let sectors = (len / SECTOR_SIZE) as u64;
    let end = lba.checked_add(sectors).ok_or(BlockError::OutOfRange)?;
    if end > info.sector_count {
        return Err(BlockError::OutOfRange);
    }
    Ok(())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
