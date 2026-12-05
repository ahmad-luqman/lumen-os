//! `no_std` block-level copy-on-write snapshot store engine for Lumen OS.
//!
//! Owns the snapshot store on-disk format, CRC-32C checksums, A/B layer table,
//! redirect-on-write layer maps, merged read index, free-block pool rebuild,
//! commit redo, live undo (with boot recovery if interrupted after step 4),
//! clean shutdown mark, ext4 base superblock marker, and boot recovery.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod crc32c;
pub mod format;
pub mod store;
#[cfg(test)]
mod tests;

pub use format::{
    BASE_MARKER_LEN, BLOCK_SIZE, EXT4_SB_OFFSET, EXT4_SB_SIZE, FormatError, LayerState, MAX_POOL_BLOCKS,
    SECTORS_PER_BLOCK, StoreHeader, TABLE_BLOCKS, apply_base_marker_to_sb, encode_base_marker, format_store,
    probe_header, read_base_marker, write_base_marker,
};
pub use store::{
    CommitReport, EmptyBase, LayerSummary, OpenError, PreparedUndo, RecoveryReport, SnapEngine, SnapError, StoreStatus,
    UndoReport, UndoTarget,
};
