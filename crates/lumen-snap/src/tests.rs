//! Host unit tests for `lumen-snap`, including power loss at every flush
//! boundary via `MemBlockDevice::simulate_power_loss`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use lumen_bcache::{BlockDevice, BlockError, BlockInfo, MemBlockDevice};

use crate::{
    BASE_MARKER_LEN, BASE_MARKER_SB_OFFSET, BLOCK_SIZE, CommitReport, DEFAULT_AUDIT_BLOCKS,
    EXT4_RO_COMPAT_METADATA_CSUM, EXT4_SB_CHECKSUM_OFFSET, EXT4_SB_MAGIC_OFFSET, EXT4_SB_OFFSET,
    EXT4_SB_RO_COMPAT_OFFSET, EXT4_SB_SIZE, FormatError, LayerState, LayerTable, MAP_ENTRIES_PER_PAGE, MAX_LAYERS,
    OpenError, RecoveryReport, SECTORS_PER_BLOCK, SnapEngine, SnapError, StoreHeader, TABLE_BLOCKS, TABLE_BYTES,
    TableSlot, UndoTarget, apply_base_marker_to_sb, crc32c, decode_base_marker, decode_map_page, encode_base_marker,
    encode_map_page, ext4_sb_crc32c, format_store, probe_header, read_base_marker, write_base_marker,
};

const STORE_ID: [u8; 16] =
    [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01];
const OTHER_STORE_ID: [u8; 16] =
    [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

/// Build a fake ext4 base disk with a valid `0xef53` superblock at offset 1024
/// and distinct deterministic data in blocks 1..blocks.
fn make_base(blocks: u64, metadata_csum: bool) -> Arc<MemBlockDevice> {
    let dev = Arc::new(MemBlockDevice::new(512, blocks * SECTORS_PER_BLOCK));
    let mut blk0 = [0u8; BLOCK_SIZE];
    let sb = &mut blk0[EXT4_SB_OFFSET as usize..EXT4_SB_OFFSET as usize + EXT4_SB_SIZE];
    sb[EXT4_SB_MAGIC_OFFSET..EXT4_SB_MAGIC_OFFSET + 2].copy_from_slice(&0xef53u16.to_le_bytes());
    if metadata_csum {
        sb[EXT4_SB_RO_COMPAT_OFFSET..EXT4_SB_RO_COMPAT_OFFSET + 4]
            .copy_from_slice(&EXT4_RO_COMPAT_METADATA_CSUM.to_le_bytes());
        let csum = ext4_sb_crc32c(&sb[..EXT4_SB_CHECKSUM_OFFSET]);
        sb[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4].copy_from_slice(&csum.to_le_bytes());
    }
    dev.seed(0, &blk0);
    for b in 1..blocks {
        let fill = [((b * 13 + 7) & 0xff) as u8; BLOCK_SIZE];
        dev.seed(b as usize * BLOCK_SIZE, &fill);
    }
    dev
}

fn make_store(total_blocks: u64, audit_blocks: u64, store_id: [u8; 16]) -> Arc<MemBlockDevice> {
    let dev = Arc::new(MemBlockDevice::new(512, total_blocks * SECTORS_PER_BLOCK));
    format_store(&*dev, store_id, audit_blocks).expect("format store");
    dev
}

fn block_pattern(tag: u8, vol_blk: u64) -> [u8; BLOCK_SIZE] {
    let mut out = [0u8; BLOCK_SIZE];
    for (i, b) in out.iter_mut().enumerate() {
        *b = tag.wrapping_add(vol_blk as u8).wrapping_mul(31).wrapping_add(i as u8);
    }
    out
}

fn read_volume_blocks<B: BlockDevice, S: BlockDevice>(engine: &SnapEngine<B, S>, blocks: u64) -> Vec<u8> {
    let mut out = vec![0u8; blocks as usize * BLOCK_SIZE];
    engine.read_sectors(0, &mut out).expect("read whole volume");
    out
}

/// Wrapper that injects a power-loss cut after `fail_after_flushes` combined
/// flushes across `base` and `store` (counting every `flush()` call on either
/// device). When the flush counter hits `fail_after_flushes`, the flush fails
/// with `BlockError::Io` without committing volatile writes to durable!
struct CutBudget {
    remaining: AtomicUsize,
    total_flushes: AtomicUsize,
}

impl CutBudget {
    fn new(allow_flushes: usize) -> Arc<Self> {
        Arc::new(Self { remaining: AtomicUsize::new(allow_flushes), total_flushes: AtomicUsize::new(0) })
    }

    fn count_only() -> Arc<Self> {
        Arc::new(Self { remaining: AtomicUsize::new(usize::MAX), total_flushes: AtomicUsize::new(0) })
    }
}

#[derive(Clone)]
struct CutDevice {
    inner: Arc<MemBlockDevice>,
    budget: Arc<CutBudget>,
}

impl BlockDevice for CutDevice {
    fn info(&self) -> BlockInfo {
        self.inner.info()
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.inner.read_sectors(lba, buf)
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.inner.write_sectors(lba, buf)
    }

    fn flush(&self) -> Result<(), BlockError> {
        self.budget.total_flushes.fetch_add(1, Ordering::SeqCst);
        let prev = self.budget.remaining.load(Ordering::SeqCst);
        if prev == 0 {
            return Err(BlockError::Io);
        }
        if prev != usize::MAX {
            self.budget.remaining.fetch_sub(1, Ordering::SeqCst);
        }
        self.inner.flush()
    }
}

fn clone_mem_durable(src: &MemBlockDevice) -> Arc<MemBlockDevice> {
    let info = src.info();
    let dst = Arc::new(MemBlockDevice::with_options(
        info.sector_size,
        info.sector_count,
        info.read_only,
        info.flush_supported,
    ));
    dst.seed(0, &src.durable_snapshot());
    dst
}

fn clone_mem_volatile_and_durable(src: &MemBlockDevice) -> Arc<MemBlockDevice> {
    let info = src.info();
    let dst = Arc::new(MemBlockDevice::with_options(
        info.sector_size,
        info.sector_count,
        info.read_only,
        info.flush_supported,
    ));
    let dur = src.durable_snapshot();
    dst.seed(0, &dur);
    // Replay volatile state on top without flushing.
    let vol = src.volatile_snapshot();
    if vol != dur {
        dst.write_sectors(0, &vol).expect("replay volatile");
    }
    dst
}

#[test]
fn crc32c_matches_standard_rfc3720_and_ext4_vectors() {
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(crc32c(b""), 0x0000_0000);
    // Matches vendor/ext4plus/src/checksum.rs unit test:
    let mut data = [0u8; 8];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..8].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(ext4_sb_crc32c(&data), 0x858c_13d3);
}

#[test]
fn header_magic_recognition_and_blank_disk_ignored() {
    // Blank disk (zeros): probe returns Ok(None) and writes nothing.
    let blank = MemBlockDevice::new(512, 256 * SECTORS_PER_BLOCK);
    assert_eq!(probe_header(&blank), Ok(None));
    assert!(blank.write_log().is_empty());

    // Ext4 disk (not a store): probe returns Ok(None).
    let ext4 = make_base(64, false);
    assert_eq!(probe_header(&*ext4), Ok(None));

    // Formatted store: decoded header matches.
    let store = make_store(256, 16, STORE_ID);
    let hdr = probe_header(&*store).expect("probe").expect("header");
    assert_eq!(hdr.store_id, STORE_ID);
    assert_eq!(hdr.total_blocks, 256);
    assert_eq!(hdr.audit_block_count, 16);
    assert_eq!(hdr.audit_start_block, 240);
    assert_eq!(hdr.data_start_block, 1 + 2 * TABLE_BLOCKS);

    // Corrupt checksum on header is detected.
    let mut bad = store.durable_snapshot()[..BLOCK_SIZE].to_vec();
    bad[20] ^= 0xff;
    store.seed(0, &bad);
    assert_eq!(probe_header(&*store), Err(FormatError::BadChecksum));
}

#[test]
fn base_marker_encode_decode_and_ext4_checksum() {
    let encoded = encode_base_marker(STORE_ID);
    assert_eq!(decode_base_marker(&encoded), Some(STORE_ID));

    let mut bad = encoded;
    bad[10] ^= 0x01;
    assert_eq!(decode_base_marker(&bad), None);

    // With METADATA_CSUM enabled, applying/clearing updates s_checksum accurately.
    let base = make_base(32, true);
    write_base_marker(&*base, Some(STORE_ID)).expect("mark base");
    assert_eq!(read_base_marker(&*base).expect("read marker"), Some(STORE_ID));

    let mut sb = [0u8; EXT4_SB_SIZE];
    base.read_sectors(EXT4_SB_OFFSET / 512, &mut sb).expect("read sb");
    let stored_csum = u32::from_le_bytes(sb[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4].try_into().unwrap());
    assert_eq!(stored_csum, ext4_sb_crc32c(&sb[..EXT4_SB_CHECKSUM_OFFSET]));

    write_base_marker(&*base, None).expect("clear marker");
    assert_eq!(read_base_marker(&*base).expect("read cleared"), None);
    base.read_sectors(EXT4_SB_OFFSET / 512, &mut sb).expect("read sb");
    assert_eq!(&sb[BASE_MARKER_SB_OFFSET..BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN], &[0u8; BASE_MARKER_LEN]);
    let cleared_csum = u32::from_le_bytes(sb[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4].try_into().unwrap());
    assert_eq!(cleared_csum, ext4_sb_crc32c(&sb[..EXT4_SB_CHECKSUM_OFFSET]));

    // Non-ext4 superblock refused.
    let mut zero_sb = [0u8; EXT4_SB_SIZE];
    assert_eq!(apply_base_marker_to_sb(&mut zero_sb, Some(STORE_ID)), Err(FormatError::NotExt4));
}

#[test]
fn passthrough_before_first_snapshot_writes_directly_to_base() {
    let base = make_base(32, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut engine, report) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    assert_eq!(report, RecoveryReport::Empty { base_marked_matching: false });
    assert!(!engine.has_layers());

    store.clear_logs();
    let pat = block_pattern(0xaa, 3);
    engine.write_sectors(3 * SECTORS_PER_BLOCK, &pat).expect("write");
    engine.flush().expect("flush");

    // Store untouched; base received the write directly.
    assert!(store.write_log().is_empty());
    let mut got = [0u8; BLOCK_SIZE];
    base.read_sectors(3 * SECTORS_PER_BLOCK, &mut got).expect("base read");
    assert_eq!(got, pat);
}

#[test]
fn layer_maps_in_place_rewrites_read_precedence_and_base_frozen() {
    let base = make_base(32, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    let snap1_id = engine.take_snapshot_with_base_marker("s1", 1000).expect("snap 1");
    assert_eq!(snap1_id, 1);
    let base_frozen = base.durable_snapshot();
    base.clear_logs();

    // Write block 4 once -> allocates 1 block.
    let v1a = block_pattern(1, 4);
    engine.write_sectors(4 * SECTORS_PER_BLOCK, &v1a).expect("write v1a");
    let used_after_first = engine.status().used_blocks;
    assert_eq!(used_after_first, 1);

    // Rewrite block 4 in Open layer -> rewrites in place, no new block allocated.
    let v1b = block_pattern(2, 4);
    engine.write_sectors(4 * SECTORS_PER_BLOCK, &v1b).expect("rewrite v1b");
    assert_eq!(engine.status().used_blocks, used_after_first);

    // Also write block 5 in layer 1.
    let blk5_l1 = block_pattern(3, 5);
    engine.write_sectors(5 * SECTORS_PER_BLOCK, &blk5_l1).expect("write blk5");

    // Take snapshot 2 (seals layer 1, opens layer 2).
    let snap2_id = engine.take_snapshot_with_base_marker("s2", 2000).expect("snap 2");
    assert_eq!(snap2_id, 2);

    // Write block 4 again in layer 2 (must NOT overwrite layer 1's copy!).
    let v2 = block_pattern(4, 4);
    engine.write_sectors(4 * SECTORS_PER_BLOCK, &v2).expect("write v2");

    // Read precedence: block 4 -> v2 (layer 2), block 5 -> blk5_l1 (layer 1), block 6 -> base.
    let mut got = [0u8; BLOCK_SIZE];
    engine.read_sectors(4 * SECTORS_PER_BLOCK, &mut got).expect("read 4");
    assert_eq!(got, v2);
    engine.read_sectors(5 * SECTORS_PER_BLOCK, &mut got).expect("read 5");
    assert_eq!(got, blk5_l1);
    let mut expected_6 = [0u8; BLOCK_SIZE];
    base.read_sectors(6 * SECTORS_PER_BLOCK, &mut expected_6).expect("base 6");
    engine.read_sectors(6 * SECTORS_PER_BLOCK, &mut got).expect("read 6");
    assert_eq!(got, expected_6);

    // Base device was NEVER written while layers existed.
    assert!(base.write_log().is_empty());
    assert_eq!(base.durable_snapshot(), base_frozen);
}

#[test]
fn multi_page_layer_map_and_free_set_rebuild_respects_audit_region() {
    // 16 MiB audit region + 1024 pool blocks + 33 header/table blocks.
    let pool_blocks = 1024u64;
    let total_blocks = 1 + 2 * TABLE_BLOCKS + pool_blocks + DEFAULT_AUDIT_BLOCKS;
    let base = make_base(400, false);
    let store = make_store(total_blocks, DEFAULT_AUDIT_BLOCKS, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    assert_eq!(engine.audit_region(), (total_blocks - DEFAULT_AUDIT_BLOCKS, DEFAULT_AUDIT_BLOCKS));
    assert_eq!(engine.status().pool_blocks, pool_blocks);
    assert_eq!(engine.status().free_blocks, pool_blocks);

    engine.take_snapshot_with_base_marker("big", 10).expect("snap 1");
    // Write more than MAP_ENTRIES_PER_PAGE (254) distinct blocks so sealing spans 2 map pages.
    let count = (MAP_ENTRIES_PER_PAGE + 40) as u64;
    for b in 1..=count {
        let pat = block_pattern(0x50, b);
        engine.write_sectors(b * SECTORS_PER_BLOCK, &pat).expect("write");
    }
    engine.take_snapshot_with_base_marker("after-big", 20).expect("snap 2");
    engine.mark_clean().expect("clean");

    let expected_used = count + 2; // `count` data blocks + 2 map pages
    assert_eq!(engine.status().used_blocks, expected_used);
    assert_eq!(engine.status().free_blocks, pool_blocks - expected_used);

    // Reopen cold and verify free-set rebuild and every block's data.
    drop(engine);
    let (reopened, report) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("reopen");
    assert_eq!(report, RecoveryReport::Clean);
    assert_eq!(reopened.status().used_blocks, expected_used);
    assert_eq!(reopened.status().free_blocks, pool_blocks - expected_used);
    let mut buf = [0u8; BLOCK_SIZE];
    for b in 1..=count {
        reopened.read_sectors(b * SECTORS_PER_BLOCK, &mut buf).expect("read");
        assert_eq!(buf, block_pattern(0x50, b));
    }

    // Verify audit region was never touched.
    let audit_off = (total_blocks - DEFAULT_AUDIT_BLOCKS) as usize * BLOCK_SIZE;
    assert!(store.durable_snapshot()[audit_off..].iter().all(|&b| b == 0));
}

#[test]
fn request_splitting_handles_partial_and_cross_block_reads_and_writes() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    engine.take_snapshot_with_base_marker("split", 1).expect("snap");

    // Keep an exact byte-level model of the volume.
    let mut model = base.durable_snapshot();

    // Unaligned cross-block write starting at sector 11 (block 1, sector 3), spanning 13 sectors
    // across blocks 1, 2, and 3.
    let mut payload = vec![0u8; 13 * 512];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i * 19 + 3) & 0xff) as u8;
    }
    engine.write_sectors(11, &payload).expect("split write");
    model[11 * 512..24 * 512].copy_from_slice(&payload);

    // Single-sector write inside an already-mapped block (block 2, sector 2 -> LBA 18).
    let one_sec = [0x9du8; 512];
    engine.write_sectors(18, &one_sec).expect("single sector write");
    model[18 * 512..19 * 512].copy_from_slice(&one_sec);

    // Read across multiple blocks starting at an unaligned sector (LBA 9, 20 sectors).
    let mut got = vec![0u8; 20 * 512];
    engine.read_sectors(9, &mut got).expect("split read");
    assert_eq!(got, &model[9 * 512..29 * 512]);

    // Full volume read matches model byte for byte.
    assert_eq!(read_volume_blocks(&engine, 16), model);
}

#[test]
fn ab_table_torn_write_falls_back_to_intact_copy() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    engine.take_snapshot_with_base_marker("one", 100).expect("snap 1"); // writes slot B (seq 1)
    engine.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(7, 2)).expect("write");
    engine.take_snapshot_with_base_marker("two", 200).expect("snap 2"); // writes slot A (seq 2)
    engine.mark_clean().expect("clean"); // writes slot B (seq 3)
    drop(engine);

    // Corrupt slot B (the newest copy, seq 3) as a torn write would.
    let mut snap = store.durable_snapshot();
    let slot_b_off = (1 + TABLE_BLOCKS) as usize * BLOCK_SIZE;
    snap[slot_b_off + 128] ^= 0x55;
    store.seed(0, &snap);

    // Recovery ignores corrupt slot B and recovers cleanly from intact slot A (seq 2).
    let (recovered, report) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("recover");
    assert_eq!(report, RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, dropped_blocks: 0 });
    assert_eq!(recovered.list_layers().len(), 2);
    let mut got = [0u8; BLOCK_SIZE];
    recovered.read_sectors(2 * SECTORS_PER_BLOCK, &mut got).expect("read");
    assert_eq!(got, block_pattern(7, 2));

    // Corrupting BOTH tables fails open with CorruptTables.
    let slot_a_off = BLOCK_SIZE;
    snap[slot_a_off + 64] ^= 0xff;
    store.seed(0, &snap);
    assert!(matches!(SnapEngine::open_and_recover(base, store), Err(OpenError::CorruptTables)));
}

#[test]
fn layer_limit_64_and_store_full_90_percent_and_write_exhaustion() {
    // 64-layer limit.
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base, store).expect("open");
    for i in 0..MAX_LAYERS {
        let id = engine.take_snapshot_with_base_marker("l", i as i64).expect("snap");
        assert_eq!(id as usize, i + 1);
    }
    assert_eq!(engine.take_snapshot_with_base_marker("overflow", 99), Err(SnapError::TooManyLayers));

    // >90% use refuses `snap`, and filling the remaining blocks returns `StoreFull` on write.
    let pool = 20u64;
    let total = 1 + 2 * TABLE_BLOCKS + pool + 8;
    let base2 = make_base(32, false);
    let store2 = make_store(total, 8, STORE_ID);
    let (mut engine2, _) = SnapEngine::open_and_recover(base2, store2).expect("open");
    engine2.take_snapshot_with_base_marker("s1", 1).expect("snap 1");
    // 18 / 20 = 90% -> still allowed (check can_take_snapshot with room for map page: 18 data + 1 map = 19 <= 20).
    for b in 1..=18u64 {
        engine2.write_sectors(b * SECTORS_PER_BLOCK, &block_pattern(1, b)).expect("write");
    }
    assert!(engine2.can_take_snapshot().is_ok());
    // 19 / 20 = 95% > 90% -> `snap` refuses with StoreFull!
    engine2.write_sectors(19 * SECTORS_PER_BLOCK, &block_pattern(1, 19)).expect("write 19");
    assert_eq!(engine2.take_snapshot_with_base_marker("too-full", 2), Err(SnapError::StoreFull));
    // 20th block fills the store; 21st distinct block fails with StoreFull.
    engine2.write_sectors(20 * SECTORS_PER_BLOCK, &block_pattern(1, 20)).expect("write 20");
    assert_eq!(engine2.write_sectors(21 * SECTORS_PER_BLOCK, &block_pattern(1, 21)), Err(SnapError::StoreFull));
    // Rewriting an already-mapped Open-layer block still succeeds even when free == 0!
    engine2.write_sectors(20 * SECTORS_PER_BLOCK, &block_pattern(2, 20)).expect("rewrite in place");
}

#[test]
fn pairing_mismatch_is_rejected_without_touching_either_disk() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    engine.take_snapshot_with_base_marker("s1", 10).expect("snap 1");
    engine.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(9, 3)).expect("write");
    engine.mark_clean().expect("clean");
    drop(engine);

    // Pair that non-empty store with an unmarked foreign base -> ForeignStore, zero writes!
    let foreign_base = make_base(16, false);
    foreign_base.clear_logs();
    store.clear_logs();
    assert!(matches!(SnapEngine::open_and_recover(foreign_base.clone(), store.clone()), Err(OpenError::ForeignStore)));
    assert!(foreign_base.write_log().is_empty());
    assert!(store.write_log().is_empty());

    // Pair with a base marked with a different store id -> ForeignStore, zero writes!
    write_base_marker(&*foreign_base, Some(OTHER_STORE_ID)).expect("mark foreign");
    foreign_base.clear_logs();
    store.clear_logs();
    assert!(matches!(SnapEngine::open_and_recover(foreign_base.clone(), store.clone()), Err(OpenError::ForeignStore)));
    assert!(foreign_base.write_log().is_empty());
    assert!(store.write_log().is_empty());
}

#[test]
fn power_loss_at_every_flush_boundary_of_snap() {
    // Baseline: take snap 1, write blocks 2 and 3, then run snap 2 cutting power
    // at EVERY flush boundary (0, 1, 2, ..., total).
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut setup, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    let snap1_vol = read_volume_blocks(&setup, 16);
    setup.take_snapshot_with_base_marker("s1", 100).expect("snap 1");
    let base_marked_snap1 = read_volume_blocks(&setup, 16);
    assert_ne!(snap1_vol, base_marked_snap1); // block 0 now has base marker
    setup.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(11, 2)).expect("w2");
    setup.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(12, 3)).expect("w3");
    let expected_snap2 = read_volume_blocks(&setup, 16);
    drop(setup);

    // First measure how many flushes `take_snapshot` performs.
    let probe_base = clone_mem_volatile_and_durable(&base);
    let probe_store = clone_mem_volatile_and_durable(&store);
    let counter = CutBudget::count_only();
    {
        let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
        eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(11, 2)).expect("w2");
        eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(12, 3)).expect("w3");
        // Replay onto counted devices:
        let mut eng_c = SnapEngine::open_and_recover(
            CutDevice { inner: probe_base.clone(), budget: counter.clone() },
            CutDevice { inner: probe_store.clone(), budget: counter.clone() },
        )
        .expect("open")
        .0;
        eng_c.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(11, 2)).expect("w2");
        eng_c.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(12, 3)).expect("w3");
        counter.total_flushes.store(0, Ordering::SeqCst);
        eng_c.take_snapshot("s2", 200).expect("snap 2");
    }
    let total_flushes = counter.total_flushes.load(Ordering::SeqCst);
    assert!(total_flushes >= 4, "expected >= 4 flushes in snap 2, got {total_flushes}");

    let mut saw_snap1 = false;
    let mut saw_snap2 = false;
    for cut in 0..=total_flushes {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let budget = CutBudget::new(usize::MAX);
        let (mut eng, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b.clone(), budget: budget.clone() },
            CutDevice { inner: s.clone(), budget: budget.clone() },
        )
        .expect("open");
        eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(11, 2)).expect("w2");
        eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(12, 3)).expect("w3");

        budget.remaining.store(cut, Ordering::SeqCst);
        let res = eng.take_snapshot("s2", 200);
        if cut < total_flushes {
            assert!(res.is_err(), "cut {cut}/{total_flushes} should fail");
        } else {
            assert_eq!(res, Ok(2));
        }
        drop(eng);
        b.simulate_power_loss();
        s.simulate_power_loss();

        let (rec, _rep) = SnapEngine::open_and_recover(b, s).expect("recover after snap cut");
        let got = read_volume_blocks(&rec, 16);
        if got == base_marked_snap1 {
            saw_snap1 = true;
            assert_eq!(rec.list_layers().len(), 1);
            assert_eq!(rec.status().used_blocks, 0);
        } else if got == expected_snap2 {
            saw_snap2 = true;
            assert_eq!(rec.list_layers().len(), 2);
        } else {
            panic!("cut {cut}: recovered volume matched neither snap 1 nor snap 2");
        }
    }
    assert!(saw_snap1 && saw_snap2);
}

#[test]
fn power_loss_at_every_flush_boundary_of_commit_and_newest_copy_wins() {
    // Three layers ALL modifying block 4 (plus unique blocks 2, 3, 5) so that
    // the mutant "commit copies the oldest copy last" leaves block 4 stale and
    // fails this test!
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    let pre_snap_base = read_volume_blocks(&eng, 16);

    // Layer 1: block 2 = A, block 4 = v1
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x10, 2)).expect("w");
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x11, 4)).expect("w");

    // Layer 2: block 3 = B, block 4 = v2
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x20, 3)).expect("w");
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x22, 4)).expect("w");

    // Layer 3 (Open): block 4 = v3, block 5 = C
    eng.take_snapshot_with_base_marker("s3", 30).expect("s3");
    let expected_snap3 = read_volume_blocks(&eng, 16);
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x33, 4)).expect("w");
    eng.write_sectors(5 * SECTORS_PER_BLOCK, &block_pattern(0x30, 5)).expect("w");

    let mut expected_committed = read_volume_blocks(&eng, 16);
    // After full commit, the base marker in block 0 is cleared.
    expected_committed[EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET
        ..EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN]
        .fill(0);
    // Keep a variant with base marker still set (valid between step 5a and 5b).
    let expected_committed_marked = read_volume_blocks(&eng, 16);
    assert_ne!(pre_snap_base, expected_committed);
    drop(eng);

    // Measure total flushes in `commit_with_base_marker`.
    let counter = CutBudget::count_only();
    {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b, budget: counter.clone() },
            CutDevice { inner: s, budget: counter.clone() },
        )
        .expect("open");
        e.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x33, 4)).expect("w");
        e.write_sectors(5 * SECTORS_PER_BLOCK, &block_pattern(0x30, 5)).expect("w");
        counter.total_flushes.store(0, Ordering::SeqCst);
        let rep = e.commit_with_base_marker().expect("commit");
        assert_eq!(rep, CommitReport { layers: 3, blocks: 4 });
    }
    let total_flushes = counter.total_flushes.load(Ordering::SeqCst);
    assert!(total_flushes >= 6, "expected >= 6 flushes in commit, got {total_flushes}");

    let mut saw_pre_commit = false;
    let mut saw_redo_commit = false;
    let mut saw_marked_empty = false;
    let mut saw_clean_empty = false;

    for cut in 0..=total_flushes {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let budget = CutBudget::new(usize::MAX);
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b.clone(), budget: budget.clone() },
            CutDevice { inner: s.clone(), budget: budget.clone() },
        )
        .expect("open");
        e.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x33, 4)).expect("w");
        e.write_sectors(5 * SECTORS_PER_BLOCK, &block_pattern(0x30, 5)).expect("w");

        budget.remaining.store(cut, Ordering::SeqCst);
        let res = e.commit_with_base_marker();
        if cut < total_flushes {
            assert!(res.is_err(), "cut {cut}/{total_flushes} should fail");
        } else {
            assert_eq!(res, Ok(CommitReport { layers: 3, blocks: 4 }));
        }
        drop(e);
        b.simulate_power_loss();
        s.simulate_power_loss();

        let (rec, rep) = SnapEngine::open_and_recover(b.clone(), s.clone()).expect("recover after commit cut");
        let got = read_volume_blocks(&rec, 16);
        match rep {
            RecoveryReport::CrashEmptiedOpen { snapshot_id: 3, .. } => {
                saw_pre_commit = true;
                assert_eq!(got, expected_snap3);
            }
            RecoveryReport::Committed { layers: 3, blocks: 4 } => {
                saw_redo_commit = true;
                assert_eq!(got, expected_committed);
                assert_eq!(b.durable_snapshot(), expected_committed);
                assert_eq!(rec.status().used_blocks, 0);
                // Block 4 MUST hold v3 (newest copy), NOT v1 or v2!
                assert_eq!(&got[4 * BLOCK_SIZE..5 * BLOCK_SIZE], &block_pattern(0x33, 4));
            }
            RecoveryReport::Empty { base_marked_matching: true } => {
                saw_marked_empty = true;
                assert_eq!(got, expected_committed_marked);
                assert_eq!(&got[4 * BLOCK_SIZE..5 * BLOCK_SIZE], &block_pattern(0x33, 4));
            }
            RecoveryReport::Empty { base_marked_matching: false } => {
                saw_clean_empty = true;
                assert_eq!(got, expected_committed);
                assert_eq!(b.durable_snapshot(), expected_committed);
                assert_eq!(&got[4 * BLOCK_SIZE..5 * BLOCK_SIZE], &block_pattern(0x33, 4));
            }
            other => panic!("unexpected recovery report at cut {cut}: {other:?}"),
        }
    }
    assert!(saw_pre_commit && saw_redo_commit && saw_marked_empty && saw_clean_empty);
}

#[test]
fn power_loss_at_every_flush_boundary_of_n1_undo_and_clean_mark() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    let expected_s1 = read_volume_blocks(&eng, 16);
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x41, 2)).expect("w2");

    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    let expected_s2 = read_volume_blocks(&eng, 16);
    eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x42, 3)).expect("w3");
    let expected_with_open = read_volume_blocks(&eng, 16);
    drop(eng);

    // 1. Clean mark power loss at every flush boundary.
    let counter = CutBudget::count_only();
    {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b, budget: counter.clone() },
            CutDevice { inner: s, budget: counter.clone() },
        )
        .expect("open");
        e.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x42, 3)).expect("w3");
        counter.total_flushes.store(0, Ordering::SeqCst);
        e.mark_clean().expect("mark clean");
    }
    let clean_flushes = counter.total_flushes.load(Ordering::SeqCst);
    assert!(clean_flushes >= 4);

    let mut saw_crash_emptied = false;
    let mut saw_clean_kept = false;
    for cut in 0..=clean_flushes {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let budget = CutBudget::new(usize::MAX);
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b.clone(), budget: budget.clone() },
            CutDevice { inner: s.clone(), budget: budget.clone() },
        )
        .expect("open");
        e.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x42, 3)).expect("w3");
        budget.remaining.store(cut, Ordering::SeqCst);
        let _ = e.mark_clean();
        drop(e);
        b.simulate_power_loss();
        s.simulate_power_loss();

        let (rec, rep) = SnapEngine::open_and_recover(b, s).expect("recover");
        let got = read_volume_blocks(&rec, 16);
        match rep {
            RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, .. } => {
                saw_crash_emptied = true;
                assert_eq!(got, expected_s2);
            }
            RecoveryReport::Clean => {
                saw_clean_kept = true;
                assert_eq!(got, expected_with_open);
                assert!(rec.status().clean);
            }
            other => panic!("unexpected clean cut {cut}: {other:?}"),
        }
    }
    assert!(saw_crash_emptied && saw_clean_kept);

    // 2. N1 schedule_undo(First) power loss at every flush boundary (0 = before flush, 1 = after flush).
    for cut in 0..=1 {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let budget = CutBudget::new(usize::MAX);
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b.clone(), budget: budget.clone() },
            CutDevice { inner: s.clone(), budget: budget.clone() },
        )
        .expect("open");
        budget.remaining.store(cut, Ordering::SeqCst);
        let res = e.schedule_undo(UndoTarget::First);
        if cut == 0 {
            assert!(res.is_err());
        } else {
            assert_eq!(res, Ok(1));
            // While undo is pending, snap/commit/undo/writes are refused with ReadOnly.
            assert_eq!(e.take_snapshot("nope", 99), Err(SnapError::ReadOnly));
            assert_eq!(e.commit_layers(), Err(SnapError::ReadOnly));
            assert_eq!(e.schedule_undo(UndoTarget::Latest), Err(SnapError::ReadOnly));
            assert_eq!(e.write_sectors(0, &[0u8; 512]), Err(SnapError::ReadOnly));
        }
        drop(e);
        b.simulate_power_loss();
        s.simulate_power_loss();

        let (rec, rep) = SnapEngine::open_and_recover(b, s).expect("recover");
        let got = read_volume_blocks(&rec, 16);
        if cut == 0 {
            assert_eq!(rep, RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, dropped_blocks: 0 });
            assert_eq!(got, expected_s2);
        } else {
            assert_eq!(rep, RecoveryReport::Undone { target_id: 1, dropped_layers: 1 });
            assert_eq!(got, expected_s1);
            assert_eq!(rec.list_layers().len(), 1);
            assert_eq!(rec.status().used_blocks, 0);
        }
    }
}

#[test]
fn power_loss_during_recovery_is_idempotent() {
    // 1. Crash during commit recovery (after copying to base, before clearing table).
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x77, 2)).expect("w2");
    let mut expected = read_volume_blocks(&eng, 16);
    expected[EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET
        ..EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN]
        .fill(0);
    drop(eng);

    // Push into Committing state by cutting commit right after step 3's flush (cut = 3).
    let b_committing = clone_mem_durable(&base);
    let s_committing = clone_mem_durable(&store);
    let budget = CutBudget::new(usize::MAX);
    {
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b_committing.clone(), budget: budget.clone() },
            CutDevice { inner: s_committing.clone(), budget: budget.clone() },
        )
        .expect("open");
        e.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x77, 2)).expect("w2");
        // Flushes in commit_with_base_marker: 0=store.flush, 1=map.flush, 2=Committing table.flush,
        // 3=base.flush (cut here so Committing table is durable!).
        budget.remaining.store(3, Ordering::SeqCst);
        assert!(e.commit_with_base_marker().is_err());
    }
    b_committing.simulate_power_loss();
    s_committing.simulate_power_loss();

    // Now cut recovery itself at flush 0, 1, 2, 3!
    for cut in 0..=3 {
        let b = clone_mem_durable(&b_committing);
        let s = clone_mem_durable(&s_committing);
        let rec_budget = CutBudget::new(cut);
        let _ = SnapEngine::open_and_recover(
            CutDevice { inner: b.clone(), budget: rec_budget.clone() },
            CutDevice { inner: s.clone(), budget: rec_budget.clone() },
        );
        b.simulate_power_loss();
        s.simulate_power_loss();

        // Final clean recovery must ALWAYS succeed and reach the exact committed data.
        let (rec, rep) = SnapEngine::open_and_recover(b, s).expect("final recovery");
        assert!(!rec.has_layers());
        let mut got = read_volume_blocks(&rec, 16);
        if matches!(rep, RecoveryReport::Empty { base_marked_matching: true }) {
            got[EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET
                ..EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN]
                .fill(0);
        }
        assert_eq!(got, expected);
    }
}

#[test]
fn unreadable_map_drops_frozen_layers_but_fails_closed_on_commit_recovery() {
    // 1. Frozen base (Open/Sealed): corrupt layer 2's map page -> drops layer 2 and 3, volume at snapshot 2.
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(1, 2)).expect("w2");
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    let expected_s2 = read_volume_blocks(&eng, 16);
    eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(2, 3)).expect("w3");
    eng.take_snapshot_with_base_marker("s3", 30).expect("s3");
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(3, 4)).expect("w4");
    eng.mark_clean().expect("clean");
    drop(eng);

    // Find layer 2's map page from the active table and corrupt it.
    let hdr = probe_header(&*store).unwrap().unwrap();
    let table_bytes = &store.durable_snapshot()[BLOCK_SIZE..BLOCK_SIZE + TABLE_BYTES];
    let table_b_bytes = &store.durable_snapshot()
        [(1 + TABLE_BLOCKS) as usize * BLOCK_SIZE..(1 + 2 * TABLE_BLOCKS) as usize * BLOCK_SIZE];
    let ta = LayerTable::decode(table_bytes, &hdr).ok();
    let tb = LayerTable::decode(table_b_bytes, &hdr).ok();
    let active = match (ta, tb) {
        (Some(a), Some(b)) if b.seq > a.seq => b,
        (Some(a), _) => a,
        (None, Some(b)) => b,
        _ => panic!("no table"),
    };
    let layer2_map_blk = active.layers[1].map_pages[0];

    let mut corrupt_store = store.durable_snapshot();
    corrupt_store[layer2_map_blk as usize * BLOCK_SIZE + 40] ^= 0xff;
    let s1 = clone_mem_durable(&store);
    s1.seed(0, &corrupt_store);

    let (rec, rep) = SnapEngine::open_and_recover(base.clone(), s1).expect("recover corrupt sealed map");
    assert_eq!(rep, RecoveryReport::CorruptMapDropped { snapshot_id: 2, dropped_layers: 2 });
    assert_eq!(read_volume_blocks(&rec, 16), expected_s2);
    assert_eq!(rec.list_layers().len(), 2);
    assert_eq!(rec.list_layers()[1].state, LayerState::Open);
    assert_eq!(rec.list_layers()[1].blocks, 0);

    // 2. Committing state with corrupt layer 2 map page -> fails closed, writes nothing!
    let mut committing = active.clone();
    for l in &mut committing.layers {
        l.state = LayerState::Committing;
    }
    committing.seq += 1;
    let enc = committing.encode().expect("encode");
    let s2 = clone_mem_durable(&store);
    s2.seed(0, &corrupt_store);
    s2.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &enc);
    let b2 = clone_mem_durable(&base);
    b2.clear_logs();
    s2.clear_logs();

    assert!(matches!(
        SnapEngine::open_and_recover(b2.clone(), s2.clone()),
        Err(OpenError::CommitMapUnreadable { layer_id: 2 })
    ));
    assert!(b2.write_log().is_empty());
    assert!(s2.write_log().is_empty());
}

#[test]
fn map_page_validates_layer_id_and_page_index() {
    let hdr = StoreHeader::new(STORE_ID, 256, 16).unwrap();
    let blk = hdr.data_start_block;
    let page = encode_map_page(5, 0, &[(1, blk), (2, blk + 1)]).expect("encode");
    assert_eq!(decode_map_page(&page, 5, 0, &hdr).expect("decode"), vec![(1, blk), (2, blk + 1)]);
    assert_eq!(decode_map_page(&page, 6, 0, &hdr), Err(FormatError::InvalidMapPage));
    assert_eq!(decode_map_page(&page, 5, 1, &hdr), Err(FormatError::InvalidMapPage));
    let mut bad = page;
    bad[48] ^= 1;
    assert_eq!(decode_map_page(&bad, 5, 0, &hdr), Err(FormatError::BadChecksum));
}
