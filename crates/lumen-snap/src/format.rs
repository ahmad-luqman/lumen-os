//! On-disk format for the Lumen snapshot store and ext4 base marker.
//!
//! All multi-byte integers are little-endian.
//!
//! Store layout (in 4 KiB blocks):
//! - Block `0`: [`StoreHeader`]
//! - Blocks `1 .. 1 + TABLE_BLOCKS`: Layer table copy A
//! - Blocks `1 + TABLE_BLOCKS .. 1 + 2 * TABLE_BLOCKS`: Layer table copy B
//! - Blocks `data_start_block .. audit_start_block`: Data & map-page pool
//! - Blocks `audit_start_block .. total_blocks`: Audit region (default 16 MiB;
//!   start and size in the header; C1)

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub use lumen_bcache::BLOCK_SIZE;
use lumen_bcache::{BlockDevice, BlockError};

use crate::crc32c::{crc32c, ext4_sb_crc32c};

/// Number of 512-byte sectors per 4 KiB block.
pub const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / lumen_bcache::SECTOR_SIZE) as u64;

/// Maximum number of layers supported by a snapshot store.
pub const MAX_LAYERS: usize = 64;
/// Maximum byte length of a snapshot label.
pub const MAX_LABEL_LEN: usize = 64;
/// Size of each A/B layer table copy in 4 KiB blocks (64 KiB).
pub const TABLE_BLOCKS: u64 = 16;
/// Size of each A/B layer table copy in bytes.
pub const TABLE_BYTES: usize = TABLE_BLOCKS as usize * BLOCK_SIZE;
/// Default size of C1's audit region at the end of the store (16 MiB = 4096 blocks).
pub const DEFAULT_AUDIT_BLOCKS: u64 = 4096;

/// Store header magic (`LUMSNAP\0`).
pub const HEADER_MAGIC: [u8; 8] = *b"LUMSNAP\0";
/// Current on-disk format version.
pub const FORMAT_VERSION: u32 = 1;
/// Layer table magic (`LUMTABL\0`).
pub const TABLE_MAGIC: [u8; 8] = *b"LUMTABL\0";
/// Map page magic (`LUMMAP0\0`).
pub const MAP_MAGIC: [u8; 8] = *b"LUMMAP0\0";

/// Byte offset of the ext4 primary superblock on the base volume.
pub const EXT4_SB_OFFSET: u64 = 1024;
/// Length of the ext4 superblock in bytes.
pub const EXT4_SB_SIZE: usize = 1024;
/// Offset of `s_magic` (`0xef53`) within the ext4 superblock.
pub const EXT4_SB_MAGIC_OFFSET: usize = 0x38;
/// Offset of `s_feature_ro_compat` within the ext4 superblock.
pub const EXT4_SB_RO_COMPAT_OFFSET: usize = 0x64;
/// `EXT4_FEATURE_RO_COMPAT_METADATA_CSUM`.
pub const EXT4_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
/// Offset of `s_checksum` within the ext4 superblock.
pub const EXT4_SB_CHECKSUM_OFFSET: usize = 0x3fc;

/// Offset within the 1024-byte ext4 superblock (`s_reserved` padding) where
/// Lumen stores its 32-byte snapshot base marker.
pub const BASE_MARKER_SB_OFFSET: usize = 0x3d8;
/// Length in bytes of the base marker in `s_reserved`.
pub const BASE_MARKER_LEN: usize = 32;
/// Magic prefix of the base marker (`LUMBASE\0`).
pub const BASE_MARKER_MAGIC: [u8; 8] = *b"LUMBASE\0";

const HEADER_CRC_OFFSET: usize = 88;
const TABLE_HEADER_SIZE: usize = 64;
const LAYER_ENTRY_SIZE: usize = 112;
const MAP_LIST_OFFSET: usize = TABLE_HEADER_SIZE + MAX_LAYERS * LAYER_ENTRY_SIZE;
/// Maximum total map-page pointers across all layers in one table copy.
pub const MAX_TABLE_MAP_PAGES: usize = (TABLE_BYTES - MAP_LIST_OFFSET) / 8;

const TABLE_FLAG_CLEAN: u32 = 1 << 0;

const MAP_PAGE_HEADER_SIZE: usize = 32;
/// Maximum `(volume_block, store_block)` entries stored in one 4 KiB map page.
pub const MAP_ENTRIES_PER_PAGE: usize = (BLOCK_SIZE - MAP_PAGE_HEADER_SIZE) / 16;
/// Maximum data/map pool size in 4 KiB blocks that a single layer table can
/// reference even across `MAX_LAYERS` layers (one trailing partial map page
/// per layer).
pub const MAX_POOL_BLOCKS: u64 = ((MAX_TABLE_MAP_PAGES - MAX_LAYERS) * MAP_ENTRIES_PER_PAGE) as u64;

/// Which copy of the A/B layer table is active.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableSlot {
    A,
    B,
}

impl TableSlot {
    /// The other copy (where the next table update is written).
    pub const fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// On-disk snapshot store header (block 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreHeader {
    pub version: u32,
    pub block_size: u32,
    pub store_id: [u8; 16],
    pub total_blocks: u64,
    pub table_a_block: u64,
    pub table_b_block: u64,
    pub table_blocks: u64,
    pub data_start_block: u64,
    pub audit_start_block: u64,
    pub audit_block_count: u64,
}

impl StoreHeader {
    /// Construct a valid header for a store of `total_blocks` 4 KiB blocks and
    /// `audit_block_count` trailing audit blocks.
    pub fn new(store_id: [u8; 16], total_blocks: u64, audit_block_count: u64) -> Result<Self, FormatError> {
        let table_a_block = 1;
        let table_b_block = table_a_block + TABLE_BLOCKS;
        let data_start_block = table_b_block + TABLE_BLOCKS;
        let audit_start_block = total_blocks.checked_sub(audit_block_count).ok_or(FormatError::StoreTooSmall)?;
        if audit_start_block <= data_start_block {
            return Err(FormatError::StoreTooSmall);
        }
        if audit_start_block - data_start_block > MAX_POOL_BLOCKS {
            return Err(FormatError::StoreTooLarge);
        }
        Ok(Self {
            version: FORMAT_VERSION,
            block_size: BLOCK_SIZE as u32,
            store_id,
            total_blocks,
            table_a_block,
            table_b_block,
            table_blocks: TABLE_BLOCKS,
            data_start_block,
            audit_start_block,
            audit_block_count,
        })
    }

    /// Number of 4 KiB blocks in the data/map pool.
    pub const fn pool_blocks(&self) -> u64 {
        self.audit_start_block - self.data_start_block
    }

    /// Starting block of the requested A/B table copy.
    pub const fn table_block(&self, slot: TableSlot) -> u64 {
        match slot {
            TableSlot::A => self.table_a_block,
            TableSlot::B => self.table_b_block,
        }
    }

    /// Encode into a 4 KiB block with CRC-32C.
    pub fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..8].copy_from_slice(&HEADER_MAGIC);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.block_size.to_le_bytes());
        buf[16..32].copy_from_slice(&self.store_id);
        buf[32..40].copy_from_slice(&self.total_blocks.to_le_bytes());
        buf[40..48].copy_from_slice(&self.table_a_block.to_le_bytes());
        buf[48..56].copy_from_slice(&self.table_b_block.to_le_bytes());
        buf[56..64].copy_from_slice(&self.table_blocks.to_le_bytes());
        buf[64..72].copy_from_slice(&self.data_start_block.to_le_bytes());
        buf[72..80].copy_from_slice(&self.audit_start_block.to_le_bytes());
        buf[80..88].copy_from_slice(&self.audit_block_count.to_le_bytes());
        let crc = crc32c(&buf[..HEADER_CRC_OFFSET]);
        buf[HEADER_CRC_OFFSET..HEADER_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Decode and validate a 4 KiB header block against the device's block count.
    ///
    /// Returns `Ok(None)` when block 0 does not start with [`HEADER_MAGIC`].
    pub fn decode(buf: &[u8; BLOCK_SIZE], device_blocks: u64) -> Result<Option<Self>, FormatError> {
        if buf[0..8] != HEADER_MAGIC {
            return Ok(None);
        }
        let stored_crc = read_u32(buf, HEADER_CRC_OFFSET);
        let computed = crc32c(&buf[..HEADER_CRC_OFFSET]);
        if stored_crc != computed {
            return Err(FormatError::BadChecksum);
        }
        let version = read_u32(buf, 8);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let block_size = read_u32(buf, 12);
        if block_size != BLOCK_SIZE as u32 {
            return Err(FormatError::InvalidGeometry);
        }
        let mut store_id = [0u8; 16];
        store_id.copy_from_slice(&buf[16..32]);
        let total_blocks = read_u64(buf, 32);
        let table_a_block = read_u64(buf, 40);
        let table_b_block = read_u64(buf, 48);
        let table_blocks = read_u64(buf, 56);
        let data_start_block = read_u64(buf, 64);
        let audit_start_block = read_u64(buf, 72);
        let audit_block_count = read_u64(buf, 80);

        if total_blocks == 0 || total_blocks > device_blocks {
            return Err(FormatError::InvalidGeometry);
        }
        let expected = Self::new(store_id, total_blocks, audit_block_count)?;
        if table_a_block != expected.table_a_block
            || table_b_block != expected.table_b_block
            || table_blocks != expected.table_blocks
            || data_start_block != expected.data_start_block
            || audit_start_block != expected.audit_start_block
        {
            return Err(FormatError::InvalidGeometry);
        }
        Ok(Some(expected))
    }
}

/// Lifecycle state of a snapshot layer in the layer table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LayerState {
    Open = 1,
    Sealed = 2,
    /// Written by N2; N1 only reads it during recovery.
    Dropping = 3,
    Committing = 4,
}

impl LayerState {
    fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Open),
            2 => Ok(Self::Sealed),
            3 => Ok(Self::Dropping),
            4 => Ok(Self::Committing),
            _ => Err(FormatError::InvalidTable),
        }
    }

    /// Short human-readable name for shell/dump output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Sealed => "sealed",
            Self::Dropping => "dropping",
            Self::Committing => "committing",
        }
    }
}

/// On-disk metadata for one snapshot layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerMeta {
    pub id: u32,
    pub parent: u32,
    pub state: LayerState,
    pub created_sec: i64,
    pub block_count: u64,
    pub label: String,
    pub map_pages: Vec<u64>,
}

impl LayerMeta {
    /// Fallibly clone layer metadata without panicking on OOM (M11 N2, #658).
    pub fn try_clone(&self) -> Result<Self, FormatError> {
        let mut label = String::new();
        label.try_reserve_exact(self.label.len()).map_err(|_| FormatError::NoMem)?;
        label.push_str(&self.label);
        let mut map_pages = Vec::new();
        map_pages.try_reserve_exact(self.map_pages.len()).map_err(|_| FormatError::NoMem)?;
        map_pages.extend_from_slice(&self.map_pages);
        Ok(Self {
            id: self.id,
            parent: self.parent,
            state: self.state,
            created_sec: self.created_sec,
            block_count: self.block_count,
            label,
            map_pages,
        })
    }
}

/// Decoded contents of one A/B layer table copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerTable {
    pub seq: u64,
    pub next_layer_id: u32,
    pub clean: bool,
    pub undo_target: Option<u32>,
    pub layers: Vec<LayerMeta>,
}

impl LayerTable {
    /// Initial empty layer table (`seq = 0`, `next_layer_id = 1`, `clean = false`).
    pub fn empty() -> Self {
        Self { seq: 0, next_layer_id: 1, clean: false, undo_target: None, layers: Vec::new() }
    }

    /// Fallibly clone the layer table without panicking on OOM (M11 N2, #658).
    pub fn try_clone(&self) -> Result<Self, FormatError> {
        let mut layers = Vec::new();
        layers.try_reserve_exact(self.layers.len()).map_err(|_| FormatError::NoMem)?;
        for layer in &self.layers {
            layers.push(layer.try_clone()?);
        }
        Ok(Self {
            seq: self.seq,
            next_layer_id: self.next_layer_id,
            clean: self.clean,
            undo_target: self.undo_target,
            layers,
        })
    }

    /// Return a copy of this table's metadata (`seq`, `next_layer_id`) with all
    /// layers, `clean`, and `undo_target` cleared (used after commit).
    pub fn cleared(&self) -> Self {
        Self { seq: self.seq, next_layer_id: self.next_layer_id, clean: false, undo_target: None, layers: Vec::new() }
    }

    /// Validate table invariants (layer order, parent chain, states,
    /// `undo_target`, label lengths, and distinct map-page store blocks).
    ///
    /// Returns the total number of map pages referenced across all layers.
    pub fn validate(&self, header: Option<&StoreHeader>) -> Result<usize, FormatError> {
        if self.next_layer_id == 0 || self.layers.len() > MAX_LAYERS {
            return Err(FormatError::InvalidTable);
        }
        let total_map_pages: usize = self.layers.iter().map(|l| l.map_pages.len()).sum();
        if total_map_pages > MAX_TABLE_MAP_PAGES {
            return Err(FormatError::InvalidTable);
        }
        if self.layers.is_empty() {
            if self.clean || self.undo_target.is_some() {
                return Err(FormatError::InvalidTable);
            }
            return Ok(0);
        }

        let mut seen_pages = Vec::new();
        seen_pages.try_reserve_exact(total_map_pages).map_err(|_| FormatError::NoMem)?;
        let mut prev_id = 0u32;
        for (i, layer) in self.layers.iter().enumerate() {
            if layer.id == 0 || layer.id >= self.next_layer_id || layer.label.len() > MAX_LABEL_LEN {
                return Err(FormatError::InvalidTable);
            }
            if i == 0 {
                if layer.parent != 0 {
                    return Err(FormatError::InvalidTable);
                }
            } else if layer.id <= prev_id || layer.parent != prev_id {
                return Err(FormatError::InvalidTable);
            }
            prev_id = layer.id;
            for &blk in &layer.map_pages {
                if let Some(h) = header
                    && (blk < h.data_start_block || blk >= h.audit_start_block)
                {
                    return Err(FormatError::InvalidTable);
                }
                seen_pages.push(blk);
            }
        }
        seen_pages.sort_unstable();
        if seen_pages.windows(2).any(|w| w[0] == w[1]) {
            return Err(FormatError::InvalidTable);
        }

        let any_committing = self.layers.iter().any(|l| l.state == LayerState::Committing);
        if any_committing {
            if !self.layers.iter().all(|l| l.state == LayerState::Committing)
                || self.clean
                || self.undo_target.is_some()
            {
                return Err(FormatError::InvalidTable);
            }
        } else if let Some(first_drop) = self.layers.iter().position(|l| l.state == LayerState::Dropping) {
            // Non-empty Sealed prefix followed by Dropping suffix; never all
            // Dropping, never Open below the top, never clean.
            if first_drop == 0 || self.clean {
                return Err(FormatError::InvalidTable);
            }
            if !self.layers[..first_drop].iter().all(|l| l.state == LayerState::Sealed)
                || !self.layers[first_drop..].iter().all(|l| l.state == LayerState::Dropping)
            {
                return Err(FormatError::InvalidTable);
            }
        } else {
            let last_idx = self.layers.len() - 1;
            if !self.layers[..last_idx].iter().all(|l| l.state == LayerState::Sealed)
                || self.layers[last_idx].state != LayerState::Open
            {
                return Err(FormatError::InvalidTable);
            }
        }

        if let Some(tid) = self.undo_target
            && (self.clean || !self.layers.iter().any(|l| l.id == tid))
        {
            return Err(FormatError::InvalidTable);
        }
        Ok(total_map_pages)
    }

    /// Truncate the table to `keep_idx`, reopening that layer as an empty Open
    /// layer and clearing `undo_target` and `clean`.
    pub fn truncate_to_open(&mut self, keep_idx: usize) {
        self.layers.truncate(keep_idx + 1);
        if let Some(top) = self.layers.last_mut() {
            top.state = LayerState::Open;
            top.map_pages.clear();
            top.block_count = 0;
        }
        self.undo_target = None;
        self.clean = false;
    }

    /// Encode this table into a 64 KiB buffer (`TABLE_BYTES`) with CRC-32C.
    ///
    /// Refuses labels exceeding [`MAX_LABEL_LEN`] bytes instead of truncating
    /// mid-character.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut buf = vec![0u8; TABLE_BYTES];
        self.encode_into(&mut buf)?;
        Ok(buf)
    }

    /// Encode this table into a caller-supplied 64 KiB buffer (`TABLE_BYTES`)
    /// with CRC-32C (used by live `undo` pre-allocation, #658).
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<(), FormatError> {
        if buf.len() != TABLE_BYTES {
            return Err(FormatError::InvalidTable);
        }
        let total_map_pages = self.validate(None)?;
        buf.fill(0);
        buf[0..8].copy_from_slice(&TABLE_MAGIC);
        buf[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf[12..20].copy_from_slice(&self.seq.to_le_bytes());
        buf[20..24].copy_from_slice(&self.next_layer_id.to_le_bytes());
        buf[24..28].copy_from_slice(&(self.layers.len() as u32).to_le_bytes());
        let flags = if self.clean { TABLE_FLAG_CLEAN } else { 0 };
        buf[28..32].copy_from_slice(&flags.to_le_bytes());
        buf[32..36].copy_from_slice(&self.undo_target.unwrap_or(0).to_le_bytes());
        buf[36..40].copy_from_slice(&(total_map_pages as u32).to_le_bytes());
        // Bytes 40..44 hold crc32c (zero while hashing).

        let mut map_cursor = 0usize;
        for (i, layer) in self.layers.iter().enumerate() {
            let base = TABLE_HEADER_SIZE + i * LAYER_ENTRY_SIZE;
            let label_bytes = layer.label.as_bytes();
            let label_len = label_bytes.len();
            buf[base..base + 4].copy_from_slice(&layer.id.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&layer.parent.to_le_bytes());
            buf[base + 8] = layer.state as u8;
            buf[base + 9] = label_len as u8;
            // base + 10..12 reserved 0
            buf[base + 12..base + 16].copy_from_slice(&(map_cursor as u32).to_le_bytes());
            buf[base + 16..base + 20].copy_from_slice(&(layer.map_pages.len() as u32).to_le_bytes());
            buf[base + 20..base + 28].copy_from_slice(&layer.created_sec.to_le_bytes());
            buf[base + 28..base + 36].copy_from_slice(&layer.block_count.to_le_bytes());
            buf[base + 36..base + 36 + label_len].copy_from_slice(label_bytes);
            for &page_blk in &layer.map_pages {
                let off = MAP_LIST_OFFSET + map_cursor * 8;
                buf[off..off + 8].copy_from_slice(&page_blk.to_le_bytes());
                map_cursor += 1;
            }
        }

        let crc = crc32c(buf);
        buf[40..44].copy_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Decode and validate a 64 KiB layer table buffer against `header`.
    pub fn decode(buf: &[u8], header: &StoreHeader) -> Result<Self, FormatError> {
        if buf.len() != TABLE_BYTES {
            return Err(FormatError::InvalidTable);
        }
        if buf[0..8] != TABLE_MAGIC {
            return Err(FormatError::InvalidTable);
        }
        if read_u32(buf, 40) != crc_with_hole(buf, 40) {
            return Err(FormatError::BadChecksum);
        }
        let version = read_u32(buf, 8);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let seq = read_u64(buf, 12);
        let next_layer_id = read_u32(buf, 20);
        let layer_count = read_u32(buf, 24) as usize;
        let flags = read_u32(buf, 28);
        let undo_raw = read_u32(buf, 32);
        let map_list_count = read_u32(buf, 36) as usize;

        if layer_count > MAX_LAYERS || map_list_count > MAX_TABLE_MAP_PAGES {
            return Err(FormatError::InvalidTable);
        }
        if (flags & !TABLE_FLAG_CLEAN) != 0 {
            return Err(FormatError::InvalidTable);
        }

        let mut layers = Vec::with_capacity(layer_count);
        for i in 0..layer_count {
            let base = TABLE_HEADER_SIZE + i * LAYER_ENTRY_SIZE;
            let id = read_u32(buf, base);
            let parent = read_u32(buf, base + 4);
            let state = LayerState::from_u8(buf[base + 8])?;
            let label_len = usize::from(buf[base + 9]);
            let map_off = read_u32(buf, base + 12) as usize;
            let map_len = read_u32(buf, base + 16) as usize;
            let map_end = map_off.checked_add(map_len).ok_or(FormatError::InvalidTable)?;
            if map_end > map_list_count {
                return Err(FormatError::InvalidTable);
            }
            let created_sec = read_i64(buf, base + 20);
            let block_count = read_u64(buf, base + 28);
            // `base + 36 + label_len <= 64 + 63*112 + 36 + 255 = 7411 < TABLE_BYTES`,
            // so reading `label_len` bytes stays in bounds; `validate` rejects `> MAX_LABEL_LEN`.
            let label = String::from_utf8(buf[base + 36..base + 36 + label_len].to_vec())
                .map_err(|_| FormatError::InvalidTable)?;
            let mut map_pages = Vec::with_capacity(map_len);
            for j in map_off..map_end {
                let blk = read_u64(buf, MAP_LIST_OFFSET + j * 8);
                map_pages.push(blk);
            }
            layers.push(LayerMeta { id, parent, state, created_sec, block_count, label, map_pages });
        }

        let undo_target = if undo_raw == 0 { None } else { Some(undo_raw) };
        let table = Self { seq, next_layer_id, clean: (flags & TABLE_FLAG_CLEAN) != 0, undo_target, layers };
        table.validate(Some(header))?;
        Ok(table)
    }
}

/// Encode one 4 KiB map page for `layer_id` at `page_index`.
pub fn encode_map_page(
    layer_id: u32,
    page_index: u32,
    entries: &[(u64, u64)],
) -> Result<[u8; BLOCK_SIZE], FormatError> {
    if entries.len() > MAP_ENTRIES_PER_PAGE {
        return Err(FormatError::InvalidMapPage);
    }
    let mut buf = [0u8; BLOCK_SIZE];
    buf[0..8].copy_from_slice(&MAP_MAGIC);
    buf[8..12].copy_from_slice(&layer_id.to_le_bytes());
    buf[12..16].copy_from_slice(&page_index.to_le_bytes());
    buf[16..20].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    // Bytes 20..24 hold crc32c (zero while hashing).
    for (i, &(vol_blk, store_blk)) in entries.iter().enumerate() {
        let off = MAP_PAGE_HEADER_SIZE + i * 16;
        buf[off..off + 8].copy_from_slice(&vol_blk.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&store_blk.to_le_bytes());
    }
    let crc = crc32c(&buf);
    buf[20..24].copy_from_slice(&crc.to_le_bytes());
    Ok(buf)
}

/// Decode and validate one 4 KiB map page belonging to `expected_layer_id` at
/// `expected_page_index`.
pub fn decode_map_page(
    buf: &[u8; BLOCK_SIZE],
    expected_layer_id: u32,
    expected_page_index: u32,
    header: &StoreHeader,
) -> Result<Vec<(u64, u64)>, FormatError> {
    if buf[0..8] != MAP_MAGIC {
        return Err(FormatError::InvalidMapPage);
    }
    if read_u32(buf, 20) != crc_with_hole(buf, 20) {
        return Err(FormatError::BadChecksum);
    }
    let layer_id = read_u32(buf, 8);
    let page_index = read_u32(buf, 12);
    let count = read_u32(buf, 16) as usize;
    if layer_id != expected_layer_id || page_index != expected_page_index || count > MAP_ENTRIES_PER_PAGE {
        return Err(FormatError::InvalidMapPage);
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off = MAP_PAGE_HEADER_SIZE + i * 16;
        let vol_blk = read_u64(buf, off);
        let store_blk = read_u64(buf, off + 8);
        if store_blk < header.data_start_block || store_blk >= header.audit_start_block {
            return Err(FormatError::InvalidMapPage);
        }
        entries.push((vol_blk, store_blk));
    }
    Ok(entries)
}

/// Encode a 32-byte base marker carrying `store_id`.
pub fn encode_base_marker(store_id: [u8; 16]) -> [u8; BASE_MARKER_LEN] {
    let mut out = [0u8; BASE_MARKER_LEN];
    out[0..8].copy_from_slice(&BASE_MARKER_MAGIC);
    out[8..24].copy_from_slice(&store_id);
    let crc = crc32c(&out[0..24]);
    out[24..28].copy_from_slice(&crc.to_le_bytes());
    out
}

/// Decode a 32-byte base marker slice. Returns `Some(store_id)` if a valid
/// marker is present, `None` if unmarked or invalid.
pub fn decode_base_marker(bytes: &[u8; BASE_MARKER_LEN]) -> Option<[u8; 16]> {
    if bytes[0..8] != BASE_MARKER_MAGIC {
        return None;
    }
    let stored = read_u32(bytes, 24);
    if stored != crc32c(&bytes[0..24]) {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes[8..24]);
    Some(id)
}

/// Extract the base marker from a 1024-byte ext4 superblock buffer.
pub fn read_base_marker_from_sb(sb: &[u8; EXT4_SB_SIZE]) -> Option<[u8; 16]> {
    if read_u16(sb, EXT4_SB_MAGIC_OFFSET) != 0xef53 {
        return None;
    }
    let slice: &[u8; BASE_MARKER_LEN] = sb[BASE_MARKER_SB_OFFSET..BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN]
        .try_into()
        .expect("fixed 32-byte marker slice");
    decode_base_marker(slice)
}

/// Write or clear the base marker in a 1024-byte ext4 superblock buffer,
/// recomputing `s_checksum` if `METADATA_CSUM` is enabled.
pub fn apply_base_marker_to_sb(sb: &mut [u8; EXT4_SB_SIZE], store_id: Option<[u8; 16]>) -> Result<(), FormatError> {
    if read_u16(sb, EXT4_SB_MAGIC_OFFSET) != 0xef53 {
        return Err(FormatError::NotExt4);
    }
    let marker = store_id.map_or([0u8; BASE_MARKER_LEN], encode_base_marker);
    sb[BASE_MARKER_SB_OFFSET..BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN].copy_from_slice(&marker);
    let ro_compat = read_u32(sb, EXT4_SB_RO_COMPAT_OFFSET);
    if (ro_compat & EXT4_RO_COMPAT_METADATA_CSUM) != 0 {
        let csum = ext4_sb_crc32c(&sb[..EXT4_SB_CHECKSUM_OFFSET]);
        sb[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4].copy_from_slice(&csum.to_le_bytes());
    }
    Ok(())
}

/// Read the base marker directly from block 0 of a block device.
pub fn read_base_marker<B: BlockDevice + ?Sized>(base: &B) -> Result<Option<[u8; 16]>, BlockError> {
    let mut sb = [0u8; EXT4_SB_SIZE];
    // Offset 1024 = sector 2, 2 sectors.
    base.read_sectors(EXT4_SB_OFFSET / 512, &mut sb)?;
    Ok(read_base_marker_from_sb(&sb))
}

/// Write (or clear, when `None`) the base marker directly in the base device's
/// ext4 superblock and flush `base`.
pub fn write_base_marker<B: BlockDevice + ?Sized>(base: &B, store_id: Option<[u8; 16]>) -> Result<(), FormatError> {
    let mut sb = [0u8; EXT4_SB_SIZE];
    base.read_sectors(EXT4_SB_OFFSET / 512, &mut sb).map_err(FormatError::Io)?;
    apply_base_marker_to_sb(&mut sb, store_id)?;
    base.write_sectors(EXT4_SB_OFFSET / 512, &sb).map_err(FormatError::Io)?;
    base.flush().map_err(FormatError::Io)?;
    Ok(())
}

/// Probe block 0 of `dev` for a snapshot store header.
///
/// Never writes to `dev`. Returns `Ok(None)` if block 0 does not begin with
/// [`HEADER_MAGIC`].
pub fn probe_header<S: BlockDevice + ?Sized>(dev: &S) -> Result<Option<StoreHeader>, FormatError> {
    let info = dev.info();
    if info.sector_size != 512 {
        return Err(FormatError::InvalidGeometry);
    }
    let dev_blocks = info.sector_count / SECTORS_PER_BLOCK;
    if dev_blocks == 0 {
        return Ok(None);
    }
    let mut blk0 = [0u8; BLOCK_SIZE];
    dev.read_sectors(0, &mut blk0).map_err(FormatError::Io)?;
    StoreHeader::decode(&blk0, dev_blocks)
}

/// Format a fresh snapshot store on `dev` (used by host tests; the kernel never
/// formats disks).
pub fn format_store<S: BlockDevice + ?Sized>(
    dev: &S,
    store_id: [u8; 16],
    audit_block_count: u64,
) -> Result<StoreHeader, FormatError> {
    let info = dev.info();
    if info.sector_size != 512 {
        return Err(FormatError::InvalidGeometry);
    }
    let total_blocks = info.sector_count / SECTORS_PER_BLOCK;
    let header = StoreHeader::new(store_id, total_blocks, audit_block_count)?;
    let hdr_bytes = header.encode();
    let table_a = LayerTable::empty().encode()?;
    let table_b = vec![0u8; TABLE_BYTES];
    dev.write_sectors(0, &hdr_bytes).map_err(FormatError::Io)?;
    dev.write_sectors(header.table_a_block * SECTORS_PER_BLOCK, &table_a).map_err(FormatError::Io)?;
    dev.write_sectors(header.table_b_block * SECTORS_PER_BLOCK, &table_b).map_err(FormatError::Io)?;
    dev.flush().map_err(FormatError::Io)?;
    Ok(header)
}

/// Format / decoding errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    StoreTooSmall,
    StoreTooLarge,
    BadChecksum,
    UnsupportedVersion(u32),
    InvalidGeometry,
    InvalidTable,
    InvalidMapPage,
    NotExt4,
    NoMem,
    Io(BlockError),
}

fn crc_with_hole(buf: &[u8], crc_off: usize) -> u32 {
    let mut state = crate::crc32c::update(!0u32, &buf[..crc_off]);
    state = crate::crc32c::update(state, &[0u8; 4]);
    state = crate::crc32c::update(state, &buf[crc_off + 4..]);
    state ^ !0u32
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().expect("u16 slice"))
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().expect("u32 slice"))
}

fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().expect("u64 slice"))
}

fn read_i64(buf: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(buf[off..off + 8].try_into().expect("i64 slice"))
}
