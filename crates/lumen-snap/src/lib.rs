//! `no_std` block-level copy-on-write snapshot store engine for Lumen OS.
//!
//! Owns the snapshot store on-disk format, CRC-32C checksums, A/B layer table,
//! redirect-on-write layer maps, merged read index, free-block pool rebuild,
//! commit redo, N1 next-boot undo, clean shutdown mark, ext4 base superblock
//! marker, and boot recovery.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod crc32c;
pub mod format;
pub mod store;
#[cfg(test)]
mod tests;

pub use crc32c::{crc32c, ext4_sb_crc32c};
pub use format::{
    BASE_MARKER_LEN, BASE_MARKER_MAGIC, BASE_MARKER_SB_OFFSET, BLOCK_SIZE, DEFAULT_AUDIT_BLOCKS,
    EXT4_RO_COMPAT_METADATA_CSUM, EXT4_SB_CHECKSUM_OFFSET, EXT4_SB_MAGIC_OFFSET, EXT4_SB_OFFSET,
    EXT4_SB_RO_COMPAT_OFFSET, EXT4_SB_SIZE, FORMAT_VERSION, FormatError, HEADER_MAGIC, LayerMeta, LayerState,
    LayerTable, MAP_ENTRIES_PER_PAGE, MAP_MAGIC, MAX_LABEL_LEN, MAX_LAYERS, SECTORS_PER_BLOCK, StoreHeader,
    TABLE_BLOCKS, TABLE_BYTES, TABLE_MAGIC, TableSlot, apply_base_marker_to_sb, decode_base_marker, decode_map_page,
    encode_base_marker, encode_map_page, format_store, probe_header, read_base_marker, read_base_marker_from_sb,
    write_base_marker,
};
pub use store::{
    CommitReport, LayerSummary, OpenError, RecoveryReport, SNAP_MAX_USED_PERCENT, SnapEngine, SnapError, StoreStatus,
    UndoTarget,
};
