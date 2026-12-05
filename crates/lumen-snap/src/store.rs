//! Snapshot store engine: redirect-on-write layers, merged index, free-block
//! bitmap, A/B table updates, commit, N1 undo, clean mark, and boot recovery.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use lumen_bcache::{BlockDevice, BlockError, BlockInfo, SECTOR_SIZE};

use crate::format::{
    BLOCK_SIZE, FormatError, LayerMeta, LayerState, LayerTable, MAP_ENTRIES_PER_PAGE, MAX_LABEL_LEN, MAX_LAYERS,
    SECTORS_PER_BLOCK, StoreHeader, TABLE_BYTES, TableSlot, decode_map_page, encode_map_page, probe_header,
    read_base_marker, write_base_marker,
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
    /// Store has active layers whose `store_id` does not match the base volume's marker.
    ForeignStore,
    /// Commit recovery failed because layer `layer_id`'s map could not be read;
    /// base may have partial committed blocks, so recovery fails closed.
    CommitMapUnreadable { layer_id: u32 },
    /// Device I/O error during open/recovery.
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

/// Outcome of [`SnapEngine::open_and_recover`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryReport {
    /// Store has no layers (passthrough mode). `base_marked_matching` is true
    /// when a previous commit crashed after clearing the store table but before
    /// clearing the base marker.
    Empty { base_marked_matching: bool },
    /// Store had `clean = true` and all maps validated; Open layer preserved.
    Clean,
    /// Crash recovery emptied the Open layer `snapshot_id` (`dropped_blocks`
    /// previously persisted blocks discarded); volume is at snapshot `snapshot_id`.
    CrashEmptiedOpen { snapshot_id: u32, dropped_blocks: u64 },
    /// Pending `undo_target` or `Dropping` layers were finished; volume is at
    /// snapshot `target_id`.
    Undone { target_id: u32, dropped_layers: usize },
    /// Interrupted `Committing` state was redone to completion; store is now empty.
    Committed { layers: usize, blocks: u64 },
    /// Unreadable/corrupt map page in layer `snapshot_id` while base was still
    /// frozen: that layer was emptied and all layers above it were dropped.
    CorruptMapDropped { snapshot_id: u32, dropped_layers: usize },
}

/// Target for N1's next-boot undo (`undo`, `undo all`, `undo N`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UndoTarget {
    /// Revert to the latest snapshot (current Open layer's snapshot).
    Latest,
    /// Revert to the oldest (first) snapshot.
    First,
    /// Revert to the specific snapshot id `N`.
    Id(u32),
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
        let mut words = vec![!0u64; word_count];
        let rem = (pool_len % 64) as u32;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        Self { pool_start, pool_len, free_count: pool_len, hint_word: 0, words }
    }

    fn mark_used(&mut self, block: u64) {
        let Some(rel) = block.checked_sub(self.pool_start) else {
            return;
        };
        if rel >= self.pool_len {
            return;
        }
        let w = (rel / 64) as usize;
        let bit = 1u64 << (rel % 64);
        if (self.words[w] & bit) != 0 {
            self.words[w] &= !bit;
            self.free_count -= 1;
        }
    }

    fn mark_free(&mut self, block: u64) {
        let Some(rel) = block.checked_sub(self.pool_start) else {
            return;
        };
        if rel >= self.pool_len {
            return;
        }
        let w = (rel / 64) as usize;
        let bit = 1u64 << (rel % 64);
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
    /// Maps for Sealed layers, keyed by layer id (`volume_block -> store_block`).
    sealed_maps: BTreeMap<u32, BTreeMap<u64, u64>>,
    /// In-memory map for the current Open top layer (`volume_block -> store_block`).
    open_map: BTreeMap<u64, u64>,
    /// Merged read index: `volume_block -> (newest_layer_id, store_block)`.
    merged_index: BTreeMap<u64, (u32, u64)>,
    /// Rebuilt free-block bitmap over `header.data_start_block..header.audit_start_block`.
    free_blocks: FreeBitmap,
    /// Whether the base superblock currently carries this store's marker.
    base_marked: bool,
}

impl<B: BlockDevice, S: BlockDevice> SnapEngine<B, S> {
    /// Open `store` paired with `base` and run full boot recovery.
    ///
    /// Never formats a disk. Never writes to either disk when returning
    /// [`OpenError::NotAStore`], [`OpenError::ForeignStore`], or
    /// [`OpenError::CommitMapUnreadable`].
    pub fn open_and_recover(base: B, store: S) -> Result<(Self, RecoveryReport), OpenError> {
        let header = match probe_header(&store) {
            Ok(Some(h)) => h,
            Ok(None) => return Err(OpenError::NotAStore),
            Err(FormatError::Io(e)) => return Err(OpenError::Io(e)),
            Err(e) => return Err(OpenError::CorruptHeader(e)),
        };

        let (table, active_slot) = read_newest_valid_table(&store, &header)?;
        let base_info = base.info();
        let base_marker = read_base_marker(&base)?;

        // Pairing check: whenever the table isn't empty, the base's marker must
        // match `header.store_id` before anything is replayed.
        if !table.layers.is_empty() {
            if base_marker != Some(header.store_id) {
                return Err(OpenError::ForeignStore);
            }
        } else {
            let base_marked_matching = base_marker == Some(header.store_id);
            let engine = Self {
                base,
                store,
                base_info,
                free_blocks: FreeBitmap::new_all_free(header.data_start_block, header.pool_blocks()),
                header,
                table,
                active_slot,
                sealed_maps: BTreeMap::new(),
                open_map: BTreeMap::new(),
                merged_index: BTreeMap::new(),
                base_marked: base_marked_matching,
            };
            return Ok((engine, RecoveryReport::Empty { base_marked_matching }));
        }

        // Case 1: Committing — redo step 4 (newest copy only) and step 5.
        if table.layers.iter().any(|l| l.state == LayerState::Committing) {
            let mut merged: BTreeMap<u64, (u32, u64)> = BTreeMap::new();
            for layer in &table.layers {
                let map = load_layer_map(&store, &header, layer)
                    .map_err(|_| OpenError::CommitMapUnreadable { layer_id: layer.id })?;
                for (vol_blk, store_blk) in map {
                    merged.insert(vol_blk, (layer.id, store_blk));
                }
            }
            let copied = copy_merged_to_base(&base, &store, &merged)?;
            base.flush()?;

            let layer_count = table.layers.len();
            let mut next_table = table;
            next_table.layers.clear();
            next_table.clean = false;
            next_table.undo_target = None;
            next_table.seq = next_table.seq.wrapping_add(1);
            let next_slot = active_slot.other();
            write_table_durable(&store, &header, next_slot, &next_table)?;

            write_base_marker(&base, None)?;

            let engine = Self {
                base,
                store,
                base_info,
                free_blocks: FreeBitmap::new_all_free(header.data_start_block, header.pool_blocks()),
                header,
                table: next_table,
                active_slot: next_slot,
                sealed_maps: BTreeMap::new(),
                open_map: BTreeMap::new(),
                merged_index: BTreeMap::new(),
                base_marked: false,
            };
            return Ok((engine, RecoveryReport::Committed { layers: layer_count, blocks: copied }));
        }

        // Case 2: Pending undo (`undo_target` or any `Dropping` layer).
        if table.undo_target.is_some() || table.layers.iter().any(|l| l.state == LayerState::Dropping) {
            let target_idx = if let Some(tid) = table.undo_target {
                table.layers.iter().position(|l| l.id == tid).ok_or(OpenError::Format(FormatError::InvalidTable))?
            } else {
                table.layers.iter().rposition(|l| l.state != LayerState::Dropping).unwrap_or(0)
            };
            let target_id = table.layers[target_idx].id;

            let mut sealed_maps = BTreeMap::new();
            for idx in 0..target_idx {
                let layer = &table.layers[idx];
                match load_layer_map(&store, &header, layer) {
                    Ok(map) => {
                        sealed_maps.insert(layer.id, map);
                    }
                    Err(_) => {
                        return finish_corrupt_map_drop(base, store, header, table, active_slot, idx, sealed_maps);
                    }
                }
            }

            let dropped_layers = table.layers.len() - 1 - target_idx;
            let mut next_table = table;
            next_table.layers.truncate(target_idx + 1);
            if let Some(top) = next_table.layers.last_mut() {
                top.state = LayerState::Open;
                top.map_pages.clear();
                top.block_count = 0;
            }
            next_table.undo_target = None;
            next_table.clean = false;
            next_table.seq = next_table.seq.wrapping_add(1);
            let next_slot = active_slot.other();
            write_table_durable(&store, &header, next_slot, &next_table)?;

            let mut engine = Self {
                base,
                store,
                base_info,
                free_blocks: FreeBitmap::new_all_free(header.data_start_block, header.pool_blocks()),
                header,
                table: next_table,
                active_slot: next_slot,
                sealed_maps,
                open_map: BTreeMap::new(),
                merged_index: BTreeMap::new(),
                base_marked: true,
            };
            engine.rebuild_index_and_free_pool();
            return Ok((engine, RecoveryReport::Undone { target_id, dropped_layers }));
        }

        // Case 3: Normal Sealed + Open layers.
        let top_idx = table.layers.len() - 1;
        let mut sealed_maps = BTreeMap::new();
        for idx in 0..top_idx {
            let layer = &table.layers[idx];
            match load_layer_map(&store, &header, layer) {
                Ok(map) => {
                    sealed_maps.insert(layer.id, map);
                }
                Err(_) => {
                    return finish_corrupt_map_drop(base, store, header, table, active_slot, idx, sealed_maps);
                }
            }
        }

        let top = &table.layers[top_idx];
        let top_id = top.id;
        if table.clean {
            match load_layer_map(&store, &header, top) {
                Ok(open_map) => {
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
                        merged_index: BTreeMap::new(),
                        base_marked: true,
                    };
                    engine.rebuild_index_and_free_pool();
                    return Ok((engine, RecoveryReport::Clean));
                }
                Err(_) => {
                    return finish_corrupt_map_drop(base, store, header, table, active_slot, top_idx, sealed_maps);
                }
            }
        }

        // Unclean (crash): empty the Open layer so the volume returns to snapshot `top_id`.
        let dropped_blocks = top.block_count;
        let needs_table_write = !top.map_pages.is_empty() || top.block_count != 0 || top.state != LayerState::Open;
        let (final_table, final_slot) = if needs_table_write {
            let mut next_table = table;
            let top_mut = next_table.layers.last_mut().expect("non-empty layers");
            top_mut.state = LayerState::Open;
            top_mut.map_pages.clear();
            top_mut.block_count = 0;
            next_table.clean = false;
            next_table.seq = next_table.seq.wrapping_add(1);
            let next_slot = active_slot.other();
            write_table_durable(&store, &header, next_slot, &next_table)?;
            (next_table, next_slot)
        } else {
            (table, active_slot)
        };

        let mut engine = Self {
            base,
            store,
            base_info,
            free_blocks: FreeBitmap::new_all_free(header.data_start_block, header.pool_blocks()),
            header,
            table: final_table,
            active_slot: final_slot,
            sealed_maps,
            open_map: BTreeMap::new(),
            merged_index: BTreeMap::new(),
            base_marked: true,
        };
        engine.rebuild_index_and_free_pool();
        Ok((engine, RecoveryReport::CrashEmptiedOpen { snapshot_id: top_id, dropped_blocks }))
    }

    /// Reference to the underlying base device.
    pub fn base(&self) -> &B {
        &self.base
    }

    /// Reference to the underlying snapshot store device.
    pub fn store(&self) -> &S {
        &self.store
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

    /// Whether any snapshot layer currently exists (base is frozen).
    pub fn has_layers(&self) -> bool {
        !self.table.layers.is_empty()
    }

    /// Whether an N1 next-boot undo is currently pending.
    pub const fn undo_pending(&self) -> Option<u32> {
        self.table.undo_target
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
        let mut next_table = self.table.clone();
        next_table.clean = false;
        next_table.seq = next_table.seq.wrapping_add(1);
        let next_slot = self.active_slot.other();
        write_table_durable(&self.store, &self.header, next_slot, &next_table)?;
        self.table = next_table;
        self.active_slot = next_slot;
        Ok(())
    }

    /// Persist the Open layer's map pages and durably set `clean = true`
    /// (called during clean shutdown/reboot while holding `GateClosed`).
    pub fn mark_clean(&mut self) -> Result<(), SnapError> {
        if self.table.layers.is_empty() || self.table.undo_target.is_some() {
            return Ok(());
        }
        self.store.flush()?;
        self.base.flush()?;

        let top_id = self.table.layers.last().expect("non-empty layers").id;
        let old_pages = self.table.layers.last().expect("non-empty layers").map_pages.clone();
        let new_pages = self.write_open_map_pages_durable(top_id)?;

        let mut next_table = self.table.clone();
        let top = next_table.layers.last_mut().expect("non-empty layers");
        top.map_pages = new_pages.clone();
        top.block_count = self.open_map.len() as u64;
        next_table.clean = true;
        next_table.seq = next_table.seq.wrapping_add(1);
        let next_slot = self.active_slot.other();

        if let Err(e) = write_table_durable(&self.store, &self.header, next_slot, &next_table) {
            self.free_pages(&new_pages);
            return Err(e.into());
        }

        self.table = next_table;
        self.active_slot = next_slot;
        self.free_pages(&old_pages);
        Ok(())
    }

    /// Validate that a new snapshot can be taken right now (no I/O).
    pub fn can_take_snapshot(&self) -> Result<(), SnapError> {
        if self.table.undo_target.is_some() || self.base_info.read_only {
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
        self.take_snapshot(label, created_sec)
    }

    /// Seal the current Open top layer (if any) and open a new layer `N`.
    ///
    /// The caller must already have closed the gate, write-protected shared
    /// mappings, synced the filesystem, and marked the base volume (if this is
    /// the first snapshot).
    pub fn take_snapshot(&mut self, label: &str, created_sec: i64) -> Result<u32, SnapError> {
        self.can_take_snapshot()?;

        // Flush any dirty Open layer data blocks (and base before first freeze).
        self.store.flush()?;
        self.base.flush()?;

        let mut old_open_pages = Vec::new();
        let mut new_sealed_pages = Vec::new();
        let prev_top_id = self.table.layers.last().map(|l| l.id);

        if let Some(prev_id) = prev_top_id {
            old_open_pages = self.table.layers.last().expect("prev top").map_pages.clone();
            new_sealed_pages = self.write_open_map_pages_durable(prev_id)?;
        }

        let new_id = self.table.next_layer_id;
        let truncated_label = truncate_utf8(label, MAX_LABEL_LEN);

        let mut next_table = self.table.clone();
        if let Some(prev) = next_table.layers.last_mut() {
            prev.state = LayerState::Sealed;
            prev.map_pages = new_sealed_pages.clone();
            prev.block_count = self.open_map.len() as u64;
        }
        next_table.layers.push(LayerMeta {
            id: new_id,
            parent: prev_top_id.unwrap_or(0),
            state: LayerState::Open,
            created_sec,
            block_count: 0,
            label: String::from(truncated_label),
            map_pages: Vec::new(),
        });
        next_table.next_layer_id = new_id.checked_add(1).ok_or(SnapError::TooManyLayers)?;
        next_table.clean = false;
        next_table.seq = next_table.seq.wrapping_add(1);
        let next_slot = self.active_slot.other();

        if let Err(e) = write_table_durable(&self.store, &self.header, next_slot, &next_table) {
            self.free_pages(&new_sealed_pages);
            return Err(e.into());
        }

        // Durable: now advance in-memory state and free superseded map pages.
        if let Some(prev_id) = prev_top_id {
            let sealed_map = core::mem::take(&mut self.open_map);
            self.sealed_maps.insert(prev_id, sealed_map);
        }
        self.table = next_table;
        self.active_slot = next_slot;
        self.free_pages(&old_open_pages);
        Ok(new_id)
    }

    /// Fold every layer into `base` (commit steps 2..=5a), leaving the store
    /// table empty and durable.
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

        // Step 2: flush Open data and durably persist Open layer map pages.
        self.store.flush()?;
        let top_id = self.table.layers.last().expect("non-empty layers").id;
        let old_open_pages = self.table.layers.last().expect("non-empty layers").map_pages.clone();
        let new_open_pages = self.write_open_map_pages_durable(top_id)?;

        // Step 3: mark all layers `Committing` durably.
        let mut committing_table = self.table.clone();
        if let Some(top) = committing_table.layers.last_mut() {
            top.map_pages = new_open_pages.clone();
            top.block_count = self.open_map.len() as u64;
        }
        for layer in &mut committing_table.layers {
            layer.state = LayerState::Committing;
        }
        committing_table.clean = false;
        committing_table.seq = committing_table.seq.wrapping_add(1);
        let commit_slot = self.active_slot.other();

        if let Err(e) = write_table_durable(&self.store, &self.header, commit_slot, &committing_table) {
            self.free_pages(&new_open_pages);
            return Err(e.into());
        }
        self.table = committing_table;
        self.active_slot = commit_slot;
        self.free_pages(&old_open_pages);

        // Step 4: copy ONLY the newest copy of each volume block (from `merged_index`)
        // into `base`, then flush `base`.
        let layer_count = self.table.layers.len();
        let copied = copy_merged_to_base(&self.base, &self.store, &self.merged_index)?;
        self.base.flush()?;

        // Step 5a: clear all layers and flush `store`.
        let mut empty_table = self.table.clone();
        empty_table.layers.clear();
        empty_table.clean = false;
        empty_table.undo_target = None;
        empty_table.seq = empty_table.seq.wrapping_add(1);
        let clear_slot = self.active_slot.other();
        write_table_durable(&self.store, &self.header, clear_slot, &empty_table)?;

        self.table = empty_table;
        self.active_slot = clear_slot;
        self.sealed_maps.clear();
        self.open_map.clear();
        self.merged_index.clear();
        self.free_blocks = FreeBitmap::new_all_free(self.header.data_start_block, self.header.pool_blocks());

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

    /// N1 next-boot undo: record `undo_target` durably in the layer table and
    /// return the target snapshot id.
    pub fn schedule_undo(&mut self, target: UndoTarget) -> Result<u32, SnapError> {
        if self.table.undo_target.is_some() {
            return Err(SnapError::ReadOnly);
        }
        if self.table.layers.is_empty() {
            return Err(SnapError::NoSnapshots);
        }
        let target_id = match target {
            UndoTarget::Latest => self.table.layers.last().expect("non-empty").id,
            UndoTarget::First => self.table.layers.first().expect("non-empty").id,
            UndoTarget::Id(id) => {
                if !self.table.layers.iter().any(|l| l.id == id) {
                    return Err(SnapError::NotFound);
                }
                id
            }
        };
        let mut next_table = self.table.clone();
        next_table.undo_target = Some(target_id);
        next_table.clean = false;
        next_table.seq = next_table.seq.wrapping_add(1);
        let next_slot = self.active_slot.other();
        write_table_durable(&self.store, &self.header, next_slot, &next_table)?;
        self.table = next_table;
        self.active_slot = next_slot;
        Ok(target_id)
    }

    /// Read sectors from the logical volume, splitting multi-block and
    /// partial-block requests into 4 KiB blocks.
    pub fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), SnapError> {
        validate_sector_range(self.base_info, lba, buf.len())?;
        if self.table.layers.is_empty() {
            self.base.read_sectors(lba, buf)?;
            return Ok(());
        }
        let mut cur_lba = lba;
        let mut off = 0usize;
        let total_secs = (buf.len() / SECTOR_SIZE) as u64;
        let mut remaining = total_secs;
        let mut scratch = [0u8; BLOCK_SIZE];

        while remaining > 0 {
            let vol_blk = cur_lba / SECTORS_PER_BLOCK;
            let sec_in_blk = (cur_lba % SECTORS_PER_BLOCK) as usize;
            let take = ((SECTORS_PER_BLOCK as usize) - sec_in_blk).min(remaining as usize);
            let byte_len = take * SECTOR_SIZE;
            if sec_in_blk == 0 && take == SECTORS_PER_BLOCK as usize {
                let dst: &mut [u8; BLOCK_SIZE] = (&mut buf[off..off + BLOCK_SIZE]).try_into().expect("4 KiB chunk");
                self.read_block(vol_blk, dst)?;
            } else {
                self.read_block(vol_blk, &mut scratch)?;
                let blk_off = sec_in_blk * SECTOR_SIZE;
                buf[off..off + byte_len].copy_from_slice(&scratch[blk_off..blk_off + byte_len]);
            }
            cur_lba += take as u64;
            off += byte_len;
            remaining -= take as u64;
        }
        Ok(())
    }

    /// Write sectors to the logical volume, passing through directly to `base`
    /// when no snapshot exists and redirecting into the Open layer otherwise.
    pub fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), SnapError> {
        if self.base_info.read_only || self.table.undo_target.is_some() {
            return Err(SnapError::ReadOnly);
        }
        validate_sector_range(self.base_info, lba, buf.len())?;
        if self.table.layers.is_empty() {
            self.base.write_sectors(lba, buf)?;
            return Ok(());
        }
        if self.table.clean {
            self.clear_clean_if_set()?;
        }
        let mut cur_lba = lba;
        let mut off = 0usize;
        let total_secs = (buf.len() / SECTOR_SIZE) as u64;
        let mut remaining = total_secs;
        let mut scratch = [0u8; BLOCK_SIZE];

        while remaining > 0 {
            let vol_blk = cur_lba / SECTORS_PER_BLOCK;
            let sec_in_blk = (cur_lba % SECTORS_PER_BLOCK) as usize;
            let take = ((SECTORS_PER_BLOCK as usize) - sec_in_blk).min(remaining as usize);
            let byte_len = take * SECTOR_SIZE;
            if sec_in_blk == 0 && take == SECTORS_PER_BLOCK as usize {
                let src: &[u8; BLOCK_SIZE] = (&buf[off..off + BLOCK_SIZE]).try_into().expect("4 KiB chunk");
                self.write_block(vol_blk, src)?;
            } else {
                self.read_block(vol_blk, &mut scratch)?;
                let blk_off = sec_in_blk * SECTOR_SIZE;
                scratch[blk_off..blk_off + byte_len].copy_from_slice(&buf[off..off + byte_len]);
                self.write_block(vol_blk, &scratch)?;
            }
            cur_lba += take as u64;
            off += byte_len;
            remaining -= take as u64;
        }
        Ok(())
    }

    /// Flush volatile caches: `base` alone when no layers exist, otherwise
    /// `store` first then `base`.
    pub fn flush(&mut self) -> Result<(), SnapError> {
        if self.table.layers.is_empty() {
            self.base.flush()?;
            return Ok(());
        }
        self.store.flush()?;
        self.base.flush()?;
        Ok(())
    }

    fn read_block(&self, vol_blk: u64, dst: &mut [u8; BLOCK_SIZE]) -> Result<(), SnapError> {
        if let Some(&(_layer_id, store_blk)) = self.merged_index.get(&vol_blk) {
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
        let open_id = match self.table.layers.last() {
            Some(top) if top.state == LayerState::Open => top.id,
            _ => return Err(SnapError::ReadOnly),
        };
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
        self.merged_index.insert(vol_blk, (open_id, store_blk));
        Ok(())
    }

    fn write_open_map_pages_durable(&mut self, layer_id: u32) -> Result<Vec<u64>, SnapError> {
        if self.open_map.is_empty() {
            return Ok(Vec::new());
        }
        let entries: Vec<(u64, u64)> = self.open_map.iter().map(|(&k, &v)| (k, v)).collect();
        let page_count = entries.len().div_ceil(MAP_ENTRIES_PER_PAGE);
        let mut allocated = Vec::with_capacity(page_count);
        for _ in 0..page_count {
            match self.free_blocks.alloc() {
                Some(blk) => allocated.push(blk),
                None => {
                    self.free_pages(&allocated);
                    return Err(SnapError::StoreFull);
                }
            }
        }
        for (page_idx, (chunk, &store_blk)) in entries.chunks(MAP_ENTRIES_PER_PAGE).zip(allocated.iter()).enumerate() {
            let page_bytes = match encode_map_page(layer_id, page_idx as u32, chunk) {
                Ok(b) => b,
                Err(e) => {
                    self.free_pages(&allocated);
                    return Err(e.into());
                }
            };
            if let Err(e) = self.store.write_sectors(store_blk * SECTORS_PER_BLOCK, &page_bytes) {
                self.free_pages(&allocated);
                return Err(e.into());
            }
        }
        if let Err(e) = self.store.flush() {
            self.free_pages(&allocated);
            return Err(e.into());
        }
        Ok(allocated)
    }

    fn free_pages(&mut self, pages: &[u64]) {
        for &blk in pages {
            self.free_blocks.mark_free(blk);
        }
    }

    /// Rebuild `merged_index` and `free_blocks` from `self.table`, `self.sealed_maps`,
    /// and `self.open_map`.
    fn rebuild_index_and_free_pool(&mut self) {
        self.merged_index.clear();
        let mut free = FreeBitmap::new_all_free(self.header.data_start_block, self.header.pool_blocks());

        for layer in &self.table.layers {
            for &map_blk in &layer.map_pages {
                free.mark_used(map_blk);
            }
            if layer.state == LayerState::Open {
                for (&vol_blk, &store_blk) in &self.open_map {
                    free.mark_used(store_blk);
                    self.merged_index.insert(vol_blk, (layer.id, store_blk));
                }
            } else if let Some(map) = self.sealed_maps.get(&layer.id) {
                for (&vol_blk, &store_blk) in map {
                    free.mark_used(store_blk);
                    self.merged_index.insert(vol_blk, (layer.id, store_blk));
                }
            }
        }
        self.free_blocks = free;
    }
}

fn finish_corrupt_map_drop<B: BlockDevice, S: BlockDevice>(
    base: B,
    store: S,
    header: StoreHeader,
    mut table: LayerTable,
    active_slot: TableSlot,
    bad_idx: usize,
    sealed_maps: BTreeMap<u32, BTreeMap<u64, u64>>,
) -> Result<(SnapEngine<B, S>, RecoveryReport), OpenError> {
    let base_info = base.info();
    let snapshot_id = table.layers[bad_idx].id;
    let dropped_layers = table.layers.len() - bad_idx;
    table.layers.truncate(bad_idx + 1);
    if let Some(top) = table.layers.last_mut() {
        top.state = LayerState::Open;
        top.map_pages.clear();
        top.block_count = 0;
    }
    table.undo_target = None;
    table.clean = false;
    table.seq = table.seq.wrapping_add(1);
    let next_slot = active_slot.other();
    write_table_durable(&store, &header, next_slot, &table)?;

    let mut engine = SnapEngine {
        base,
        store,
        base_info,
        free_blocks: FreeBitmap::new_all_free(header.data_start_block, header.pool_blocks()),
        header,
        table,
        active_slot: next_slot,
        sealed_maps,
        open_map: BTreeMap::new(),
        merged_index: BTreeMap::new(),
        base_marked: true,
    };
    engine.rebuild_index_and_free_pool();
    Ok((engine, RecoveryReport::CorruptMapDropped { snapshot_id, dropped_layers }))
}

fn read_newest_valid_table<S: BlockDevice + ?Sized>(
    store: &S,
    header: &StoreHeader,
) -> Result<(LayerTable, TableSlot), OpenError> {
    let mut buf_a = vec![0u8; TABLE_BYTES];
    let mut buf_b = vec![0u8; TABLE_BYTES];
    let res_a = store
        .read_sectors(header.table_a_block * SECTORS_PER_BLOCK, &mut buf_a)
        .ok()
        .and_then(|()| LayerTable::decode(&buf_a, header).ok());
    let res_b = store
        .read_sectors(header.table_b_block * SECTORS_PER_BLOCK, &mut buf_b)
        .ok()
        .and_then(|()| LayerTable::decode(&buf_b, header).ok());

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
    merged: &BTreeMap<u64, (u32, u64)>,
) -> Result<u64, BlockError> {
    let base_secs = base.info().sector_count;
    let mut buf = [0u8; BLOCK_SIZE];
    let mut copied = 0u64;
    for (&vol_blk, &(_layer_id, store_blk)) in merged {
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
