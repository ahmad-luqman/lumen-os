//! Host unit tests for `lumen-snap`, including power loss at every flush
//! boundary via `MemBlockDevice::simulate_power_loss`.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use lumen_bcache::{BlockDevice, BlockError, BlockInfo, MemBlockDevice};

use crate::crc32c::{crc32c, ext4_sb_crc32c};
use crate::format::{
    BASE_MARKER_LEN, BASE_MARKER_SB_OFFSET, BLOCK_SIZE, DEFAULT_AUDIT_BLOCKS, EXT4_RO_COMPAT_METADATA_CSUM,
    EXT4_SB_CHECKSUM_OFFSET, EXT4_SB_MAGIC_OFFSET, EXT4_SB_OFFSET, EXT4_SB_RO_COMPAT_OFFSET, EXT4_SB_SIZE,
    FORMAT_VERSION, FormatError, LayerMeta, LayerState, LayerTable, MAP_ENTRIES_PER_PAGE, MAX_LABEL_LEN, MAX_LAYERS,
    MAX_POOL_BLOCKS, MAX_TABLE_MAP_PAGES, SECTORS_PER_BLOCK, StoreHeader, TABLE_BLOCKS, TABLE_BYTES, TABLE_MAGIC,
    TableSlot, apply_base_marker_to_sb, decode_base_marker, decode_map_page, encode_base_marker, encode_map_page,
    format_store, probe_header, read_base_marker, write_base_marker,
};
use crate::store::{
    CommitReport, EmptyBase, OpenError, RecoveryReport, SnapEngine, SnapError, UndoReport, UndoTarget,
    read_newest_valid_table,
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

fn new_mem_like(src: &MemBlockDevice) -> Arc<MemBlockDevice> {
    let info = src.info();
    Arc::new(MemBlockDevice::with_options(info.sector_size, info.sector_count, info.read_only, info.flush_supported))
}

fn clone_mem_durable(src: &MemBlockDevice) -> Arc<MemBlockDevice> {
    let dst = new_mem_like(src);
    dst.seed(0, &src.durable_snapshot());
    dst
}

fn clone_mem_volatile_and_durable(src: &MemBlockDevice) -> Arc<MemBlockDevice> {
    let dst = new_mem_like(src);
    let dur = src.durable_snapshot();
    dst.seed(0, &dur);
    // Replay volatile state on top without flushing.
    let vol = src.volatile_snapshot();
    if vol != dur {
        dst.write_sectors(0, &vol).expect("replay volatile");
    }
    dst
}

struct CutRecovery {
    engine: SnapEngine<Arc<MemBlockDevice>, Arc<MemBlockDevice>>,
    report: RecoveryReport,
    base: Arc<MemBlockDevice>,
    store: Arc<MemBlockDevice>,
}

/// Clone `(base, store)`, run `open_and_recover` interrupted after `cut` flushes
/// followed by power loss, then run a final clean recovery and return it.
fn recover_after_cut(base: &MemBlockDevice, store: &MemBlockDevice, cut: usize) -> CutRecovery {
    let b = clone_mem_durable(base);
    let s = clone_mem_durable(store);
    let budget = CutBudget::new(cut);
    let _ = SnapEngine::open_and_recover(
        CutDevice { inner: b.clone(), budget: budget.clone() },
        CutDevice { inner: s.clone(), budget },
    );
    b.simulate_power_loss();
    s.simulate_power_loss();
    let (engine, report) = SnapEngine::open_and_recover(b.clone(), s.clone()).expect("final recovery after cut");
    CutRecovery { engine, report, base: b, store: s }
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
    assert_eq!(report, RecoveryReport::Empty { base: EmptyBase::Unmarked });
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

    // M5b: Pairing check also refuses Committing, Dropping, and undo-pending tables!
    let hdr = probe_header(&*store).unwrap().unwrap();
    let active_table = read_newest_valid_table(&*store, &hdr).expect("active table").0;
    let make_variant = |mutate: fn(&mut LayerTable)| {
        let s = clone_mem_durable(&store);
        let mut t = active_table.clone();
        mutate(&mut t);
        t.seq += 10;
        let enc = t.encode().expect("encode variant");
        s.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &enc);
        s.clear_logs();
        s
    };

    // Undo-pending table against foreign base.
    let s_undo = make_variant(|t| {
        t.clean = false;
        t.undo_target = Some(1);
    });
    foreign_base.clear_logs();
    assert!(matches!(SnapEngine::open_and_recover(foreign_base.clone(), s_undo.clone()), Err(OpenError::ForeignStore)));
    assert!(foreign_base.write_log().is_empty() && s_undo.write_log().is_empty());

    // Committing table against foreign base.
    let s_commit = make_variant(|t| {
        t.clean = false;
        t.undo_target = None;
        for l in &mut t.layers {
            l.state = LayerState::Committing;
        }
    });
    foreign_base.clear_logs();
    assert!(matches!(
        SnapEngine::open_and_recover(foreign_base.clone(), s_commit.clone()),
        Err(OpenError::ForeignStore)
    ));
    assert!(foreign_base.write_log().is_empty() && s_commit.write_log().is_empty());

    // Dropping table against foreign base (needs >= 2 layers so layer 0 is Sealed and layer 1 is Dropping).
    let base2 = make_base(16, false);
    let store2 = make_store(256, 16, STORE_ID);
    {
        let (mut e2, _) = SnapEngine::open_and_recover(base2.clone(), store2.clone()).expect("open");
        e2.take_snapshot_with_base_marker("s1", 1).expect("s1");
        e2.take_snapshot_with_base_marker("s2", 2).expect("s2");
    }
    let hdr2 = probe_header(&*store2).unwrap().unwrap();
    let mut t_drop = read_newest_valid_table(&*store2, &hdr2).expect("active table").0;
    t_drop.layers[1].state = LayerState::Dropping;
    t_drop.seq += 10;
    let enc_drop = t_drop.encode().expect("encode drop");
    store2.seed(hdr2.table_block(TableSlot::A) as usize * BLOCK_SIZE, &enc_drop);
    foreign_base.clear_logs();
    store2.clear_logs();
    assert!(matches!(SnapEngine::open_and_recover(foreign_base.clone(), store2.clone()), Err(OpenError::ForeignStore)));
    assert!(foreign_base.write_log().is_empty() && store2.write_log().is_empty());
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
            RecoveryReport::Empty { base: EmptyBase::MarkedOurs } => {
                saw_marked_empty = true;
                assert_eq!(got, expected_committed_marked);
                assert_eq!(&got[4 * BLOCK_SIZE..5 * BLOCK_SIZE], &block_pattern(0x33, 4));
            }
            RecoveryReport::Empty { base: EmptyBase::Unmarked } => {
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
fn power_loss_at_every_flush_boundary_of_live_undo_and_clean_mark() {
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

    // 2. N2 live_undo(First) power loss at every flush boundary:
    //    cut 0 = before step 4 flush (pre-commit: volume stays at s2 after crash recovery);
    //    cut 1 = after step 4 flush, before step 5 flush (post-commit: boot recovery sees
    //            Dropping + undo_target and finishes undo to s1);
    //    cut 2 = after step 5 flush (live undo finished; s1 is already durable & Open empty).
    let mut commit_seq = None;
    for cut in 0..=2 {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let budget = CutBudget::new(usize::MAX);
        let (mut e, _) = SnapEngine::open_and_recover(
            CutDevice { inner: b.clone(), budget: budget.clone() },
            CutDevice { inner: s.clone(), budget: budget.clone() },
        )
        .expect("open");
        budget.remaining.store(cut, Ordering::SeqCst);
        let res = e.live_undo(UndoTarget::First);
        match cut {
            0 => {
                assert!(res.is_err());
                assert_eq!(e.undo_pending(), None);
            }
            1 => {
                // Step 4 durable (`Dropping` + `undo_target`), step 5 failed -> pending undo until reboot.
                assert!(res.is_err());
                assert_eq!(e.undo_pending(), Some(1));
                assert_eq!(e.take_snapshot("nope", 99), Err(SnapError::ReadOnly));
                assert_eq!(e.commit_layers(), Err(SnapError::ReadOnly));
                assert_eq!(e.live_undo(UndoTarget::Latest), Err(SnapError::ReadOnly));
                assert_eq!(e.write_sectors(0, &[0u8; 512]), Err(SnapError::ReadOnly));
            }
            2 => {
                let rep = res.expect("live undo");
                assert_eq!(rep.target_id, 1);
                assert_eq!(rep.dropped_layers, 1);
                assert!(rep.freed_blocks >= 2);
                assert_eq!(e.undo_pending(), None);
                assert_eq!(e.list_layers().len(), 1);
                assert_eq!(e.status().used_blocks, 0);
                assert_eq!(read_volume_blocks(&e, 16), expected_s1);
            }
            _ => unreachable!(),
        }
        drop(e);
        b.simulate_power_loss();
        s.simulate_power_loss();

        // Pin the on-disk commit and final tables (kills S1 Dropping-mark and S3 seq+2 mutants).
        let hdr = probe_header(&s).expect("probe hdr").expect("hdr");
        let (durable_table, _) = crate::store::read_newest_valid_table(&s, &hdr).expect("durable table");
        if cut == 1 {
            assert_eq!(durable_table.undo_target, Some(1));
            assert_eq!(durable_table.layers.len(), 2);
            assert_eq!(durable_table.layers[0].state, LayerState::Sealed);
            assert!(durable_table.layers[1..].iter().all(|l| l.state == LayerState::Dropping));
            commit_seq = Some(durable_table.seq);
        } else if cut == 2 {
            assert_eq!(durable_table.undo_target, None);
            assert_eq!(durable_table.seq, commit_seq.expect("cut 1 ran") + 1);
        }

        let (rec, rep) = SnapEngine::open_and_recover(b, s).expect("recover");
        let got = read_volume_blocks(&rec, 16);
        match cut {
            0 => {
                assert_eq!(rep, RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, dropped_blocks: 0 });
                assert_eq!(got, expected_s2);
            }
            1 => {
                assert_eq!(rep, RecoveryReport::Undone { target_id: 1, dropped_layers: 1 });
                assert_eq!(got, expected_s1);
                assert_eq!(rec.list_layers().len(), 1);
                assert_eq!(rec.status().used_blocks, 0);
            }
            2 => {
                assert_eq!(rep, RecoveryReport::CrashEmptiedOpen { snapshot_id: 1, dropped_blocks: 0 });
                assert_eq!(got, expected_s1);
                assert_eq!(rec.list_layers().len(), 1);
                assert_eq!(rec.status().used_blocks, 0);
            }
            _ => unreachable!(),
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
        let CutRecovery { engine: rec, report: rep, .. } = recover_after_cut(&b_committing, &s_committing, cut);
        assert!(!rec.has_layers());
        let mut got = read_volume_blocks(&rec, 16);
        if matches!(rep, RecoveryReport::Empty { base: EmptyBase::MarkedOurs }) {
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
    let active = read_newest_valid_table(&*store, &hdr).expect("active table").0;
    let layer2_map_blk = active.layers[1].map_pages[0];

    let mut corrupt_store = store.durable_snapshot();
    corrupt_store[layer2_map_blk as usize * BLOCK_SIZE + 40] ^= 0xff;
    let s1 = clone_mem_durable(&store);
    s1.seed(0, &corrupt_store);

    let (rec, rep) = SnapEngine::open_and_recover(base.clone(), s1.clone()).expect("recover corrupt sealed map");
    assert_eq!(rep, RecoveryReport::CorruptMapDropped { snapshot_id: 2, dropped_layers: 1 });
    assert_eq!(read_volume_blocks(&rec, 16), expected_s2);
    assert_eq!(rec.list_layers().len(), 2);
    assert_eq!(rec.list_layers()[1].state, LayerState::Open);
    assert_eq!(rec.list_layers()[1].blocks, 0);
    drop(rec);

    // Reopening a second time with no writes must see the durable truncated table
    // (CrashEmptiedOpen with 0 blocks, NOT CorruptMapDropped again).
    let (rec_again, rep_again) = SnapEngine::open_and_recover(base.clone(), s1).expect("reopen after corrupt drop");
    assert_eq!(rep_again, RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, dropped_blocks: 0 });
    assert_eq!(read_volume_blocks(&rec_again, 16), expected_s2);

    // 2. Committing state with corrupt layer 2 map page -> fails closed, writes nothing!
    let mut committing = active.clone();
    committing.clean = false;
    committing.undo_target = None;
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
    // Map entries pointing below data_start_block or into the audit region must be rejected.
    let below_pool = encode_map_page(5, 0, &[(1, hdr.data_start_block - 1)]).expect("encode below");
    assert_eq!(decode_map_page(&below_pool, 5, 0, &hdr), Err(FormatError::InvalidMapPage));
    let in_audit = encode_map_page(5, 0, &[(1, hdr.audit_start_block)]).expect("encode audit");
    assert_eq!(decode_map_page(&in_audit, 5, 0, &hdr), Err(FormatError::InvalidMapPage));
    let mut bad = page;
    bad[48] ^= 1;
    assert_eq!(decode_map_page(&bad, 5, 0, &hdr), Err(FormatError::BadChecksum));
}

/// Device wrapper that fails reads whose sector range starts at `fail_lba`.
#[derive(Clone)]
struct FailReadAtDevice {
    inner: Arc<MemBlockDevice>,
    fail_lba: u64,
    err: BlockError,
}

impl BlockDevice for FailReadAtDevice {
    fn info(&self) -> BlockInfo {
        self.inner.info()
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if lba == self.fail_lba {
            return Err(self.err);
        }
        self.inner.read_sectors(lba, buf)
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.inner.write_sectors(lba, buf)
    }

    fn flush(&self) -> Result<(), BlockError> {
        self.inner.flush()
    }
}

#[test]
fn empty_store_refuses_base_marked_for_other_store() {
    // Base marked for OTHER_STORE_ID + fresh empty store (STORE_ID) -> ForeignStore, zero writes!
    let base = make_base(16, false);
    write_base_marker(&*base, Some(OTHER_STORE_ID)).expect("mark base");
    let empty_store = make_store(256, 16, STORE_ID);
    base.clear_logs();
    empty_store.clear_logs();
    assert!(matches!(SnapEngine::open_and_recover(base.clone(), empty_store.clone()), Err(OpenError::ForeignStore)));
    assert!(base.write_log().is_empty());
    assert!(empty_store.write_log().is_empty());

    // Empty store with our own store_id marker (commit crash between 5a and 5b) -> Empty(MarkedOurs).
    write_base_marker(&*base, Some(STORE_ID)).expect("mark ours");
    base.clear_logs();
    empty_store.clear_logs();
    let (eng, rep) = SnapEngine::open_and_recover(base.clone(), empty_store.clone()).expect("open marked ours");
    assert_eq!(rep, RecoveryReport::Empty { base: EmptyBase::MarkedOurs });
    assert!(eng.status().base_marked);
    assert!(base.write_log().is_empty());
    assert!(empty_store.write_log().is_empty());
}

#[test]
fn failed_commit_blocks_snap_undo_clean_writes_and_allows_retry() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let budget = CutBudget::new(usize::MAX);
    let (mut eng, _) = SnapEngine::open_and_recover(
        CutDevice { inner: base.clone(), budget: budget.clone() },
        CutDevice { inner: store.clone(), budget: budget.clone() },
    )
    .expect("open");

    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x51, 2)).expect("w2");
    let mut expected_committed = read_volume_blocks(&eng, 16);
    expected_committed[EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET
        ..EXT4_SB_OFFSET as usize + BASE_MARKER_SB_OFFSET + BASE_MARKER_LEN]
        .fill(0);

    // Cut commit at base.flush (cut 3: Committing table is durable, step 4 writes landed).
    budget.remaining.store(3, Ordering::SeqCst);
    assert!(eng.commit_with_base_marker().is_err());
    assert!(eng.is_committing());

    // Probe (a): undo refused while Committing.
    assert_eq!(eng.live_undo(UndoTarget::First), Err(SnapError::ReadOnly));
    // Probe (b): snap, can_take_snapshot, mark_clean, and writes all refused while Committing.
    assert_eq!(eng.can_take_snapshot(), Err(SnapError::ReadOnly));
    assert_eq!(eng.take_snapshot("s2", 20), Err(SnapError::ReadOnly));
    assert_eq!(eng.mark_clean(), Err(SnapError::ReadOnly));
    assert_eq!(eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x99, 3)), Err(SnapError::ReadOnly));

    // Retrying commit succeeds and finishes cleanly!
    budget.remaining.store(usize::MAX, Ordering::SeqCst);
    let report = eng.commit_with_base_marker().expect("retry commit");
    assert_eq!(report, CommitReport { layers: 1, blocks: 1 });
    assert!(!eng.has_layers());
    assert_eq!(read_volume_blocks(&eng, 16), expected_committed);
    assert_eq!(base.durable_snapshot(), expected_committed);
}

#[test]
fn table_flush_failure_keeps_new_map_pages_reserved_and_consistent() {
    // 1. Table write lands but its flush fails: new map pages MUST NOT be freed
    //    (outcome on disk is unknown, so later writes must not reuse them).
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let budget = CutBudget::new(usize::MAX);
    let (mut eng, _) = SnapEngine::open_and_recover(
        CutDevice { inner: base.clone(), budget: budget.clone() },
        CutDevice { inner: store.clone(), budget: budget.clone() },
    )
    .expect("open");
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x61, 2)).expect("w2");
    let used_before_snap = eng.status().used_blocks;
    assert_eq!(used_before_snap, 1);

    // Flushes in take_snapshot: 0=store.flush, 1=base.flush, 2=map_pages.flush, 3=table.flush!
    budget.remaining.store(3, Ordering::SeqCst);
    assert!(matches!(eng.take_snapshot("s2", 20), Err(SnapError::Io(BlockError::Io))));
    // The new map page (1 block) must remain reserved (not freed).
    assert_eq!(eng.status().used_blocks, used_before_snap + 1);
    drop(eng);

    // Even if the table write had actually landed on disk, reopen is consistent.
    store.flush().expect("simulate table landing");
    let (rec, rep) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("reopen");
    assert_eq!(rep, RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, dropped_blocks: 0 });
    let mut got = [0u8; BLOCK_SIZE];
    rec.read_sectors(2 * SECTORS_PER_BLOCK, &mut got).expect("read 2");
    assert_eq!(got, block_pattern(0x61, 2));

    // 2. Map-page write fails BEFORE any table write is issued: those pages ARE freed!
    let base2 = make_base(16, false);
    let store2 = make_store(256, 16, STORE_ID);
    let (mut eng2, _) = SnapEngine::open_and_recover(base2, store2.clone()).expect("open 2");
    eng2.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng2.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x62, 2)).expect("w2");
    let used_before = eng2.status().used_blocks;
    store2.inject_write_error(BlockError::Io);
    assert!(matches!(eng2.take_snapshot("s2", 20), Err(SnapError::Io(BlockError::Io))));
    assert_eq!(eng2.status().used_blocks, used_before);

    // 3. Map-page flush fails BEFORE any table write is issued: those pages ARE freed!
    let base3 = make_base(16, false);
    let store3 = make_store(256, 16, STORE_ID);
    let budget3 = CutBudget::new(usize::MAX);
    let (mut eng3, _) = SnapEngine::open_and_recover(
        CutDevice { inner: base3, budget: budget3.clone() },
        CutDevice { inner: store3, budget: budget3.clone() },
    )
    .expect("open 3");
    eng3.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng3.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x63, 2)).expect("w2");
    let used_before_flush = eng3.status().used_blocks;
    // Flushes: 0=store.flush, 1=base.flush, 2=map_pages.flush (cut right at map flush).
    budget3.remaining.store(2, Ordering::SeqCst);
    assert!(matches!(eng3.take_snapshot("s2", 20), Err(SnapError::Io(BlockError::Io))));
    assert_eq!(eng3.status().used_blocks, used_before_flush);

    // 4. Data-block write failure in `write_block` frees the newly allocated block.
    let base4 = make_base(16, false);
    let store4 = make_store(256, 16, STORE_ID);
    let (mut eng4, _) = SnapEngine::open_and_recover(base4, store4.clone()).expect("open 4");
    eng4.take_snapshot_with_base_marker("s1", 10).expect("s1");
    assert_eq!(eng4.status().used_blocks, 0);
    store4.inject_write_error(BlockError::Io);
    assert!(matches!(
        eng4.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x64, 2)),
        Err(SnapError::Io(BlockError::Io))
    ));
    assert_eq!(eng4.status().used_blocks, 0);

    // 5. Partial map-page allocation failure (`StoreFull` on 2nd map page) frees the 1st map page.
    let pool = (MAP_ENTRIES_PER_PAGE + 2) as u64;
    let total = 1 + 2 * TABLE_BLOCKS + pool + 8;
    let base5 = make_base(pool + 4, false);
    let store5 = make_store(total, 8, STORE_ID);
    let (mut eng5, _) = SnapEngine::open_and_recover(base5, store5).expect("open 5");
    eng5.take_snapshot_with_base_marker("s1", 10).expect("s1");
    // Write 255 blocks (needs 2 map pages), leaving only 1 block free in the 256-block pool.
    let written = (MAP_ENTRIES_PER_PAGE + 1) as u64;
    for b in 1..=written {
        eng5.write_sectors(b * SECTORS_PER_BLOCK, &block_pattern(0x65, b)).expect("write");
    }
    assert_eq!(eng5.status().used_blocks, written);
    assert_eq!(eng5.status().free_blocks, 1);
    assert_eq!(eng5.mark_clean(), Err(SnapError::StoreFull));
    assert_eq!(eng5.status().used_blocks, written);
    assert_eq!(eng5.status().free_blocks, 1);
}

#[test]
fn io_errors_at_open_never_drop_layers_or_fall_back() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(1, 2)).expect("w2");
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(2, 3)).expect("w3");
    eng.take_snapshot_with_base_marker("s3", 30).expect("s3");
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(3, 4)).expect("w4");
    eng.mark_clean().expect("clean");
    drop(eng);

    let hdr = probe_header(&*store).unwrap().unwrap();
    let active = read_newest_valid_table(&*store, &hdr).expect("active table").0;
    let sealed_map_blk = active.layers[0].map_pages[0];
    let open_map_blk = active.layers[2].map_pages[0];

    // 1. I/O error reading table slot A or B returns OpenError::Io (never falls back to older slot).
    for table_blk in [hdr.table_a_block, hdr.table_b_block] {
        let s = FailReadAtDevice {
            inner: store.clone(),
            fail_lba: table_blk * SECTORS_PER_BLOCK,
            err: BlockError::Timeout,
        };
        store.clear_logs();
        base.clear_logs();
        assert!(matches!(SnapEngine::open_and_recover(base.clone(), s), Err(OpenError::Io(BlockError::Timeout))));
        assert!(store.write_log().is_empty() && base.write_log().is_empty());
    }

    // 2. I/O error reading sealed layer map or clean Open layer map returns OpenError::Io (never drops layers!).
    for map_blk in [sealed_map_blk, open_map_blk] {
        let s =
            FailReadAtDevice { inner: store.clone(), fail_lba: map_blk * SECTORS_PER_BLOCK, err: BlockError::Timeout };
        store.clear_logs();
        base.clear_logs();
        assert!(matches!(SnapEngine::open_and_recover(base.clone(), s), Err(OpenError::Io(BlockError::Timeout))));
        assert!(store.write_log().is_empty() && base.write_log().is_empty());
    }

    // 3. I/O error reading map on Committing recovery returns OpenError::Io (not CommitMapUnreadable).
    let mut comm = active.clone();
    comm.clean = false;
    for l in &mut comm.layers {
        l.state = LayerState::Committing;
    }
    comm.seq += 1;
    let enc = comm.encode().expect("encode committing");
    let s_comm = clone_mem_durable(&store);
    s_comm.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &enc);
    let failing = FailReadAtDevice {
        inner: s_comm.clone(),
        fail_lba: sealed_map_blk * SECTORS_PER_BLOCK,
        err: BlockError::Timeout,
    };
    s_comm.clear_logs();
    base.clear_logs();
    assert!(matches!(SnapEngine::open_and_recover(base.clone(), failing), Err(OpenError::Io(BlockError::Timeout))));
    assert!(s_comm.write_log().is_empty() && base.write_log().is_empty());

    // 4. I/O error reading a lower map on pending-undo recovery returns OpenError::Io and writes nothing.
    let mut undo_t = active.clone();
    undo_t.clean = false;
    undo_t.undo_target = Some(2);
    undo_t.seq += 1;
    let s_undo = clone_mem_durable(&store);
    s_undo.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &undo_t.encode().expect("encode undo"));
    let failing_undo = FailReadAtDevice {
        inner: s_undo.clone(),
        fail_lba: sealed_map_blk * SECTORS_PER_BLOCK,
        err: BlockError::Timeout,
    };
    s_undo.clear_logs();
    base.clear_logs();
    assert!(matches!(
        SnapEngine::open_and_recover(base.clone(), failing_undo),
        Err(OpenError::Io(BlockError::Timeout))
    ));
    assert!(s_undo.write_log().is_empty() && base.write_log().is_empty());

    // 5. I/O error reading a lower map on Dropping recovery returns OpenError::Io and writes nothing.
    let mut drop_t = active;
    drop_t.clean = false;
    drop_t.undo_target = None;
    drop_t.layers[2].state = LayerState::Dropping;
    drop_t.seq += 1;
    let s_drop = clone_mem_durable(&store);
    s_drop.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &drop_t.encode().expect("encode drop"));
    let failing_drop = FailReadAtDevice {
        inner: s_drop.clone(),
        fail_lba: sealed_map_blk * SECTORS_PER_BLOCK,
        err: BlockError::Timeout,
    };
    s_drop.clear_logs();
    base.clear_logs();
    assert!(matches!(
        SnapEngine::open_and_recover(base.clone(), failing_drop),
        Err(OpenError::Io(BlockError::Timeout))
    ));
    assert!(s_drop.write_log().is_empty() && base.write_log().is_empty());
}

#[test]
fn store_pool_capped_at_max_table_capacity() {
    let overhead = 1 + 2 * TABLE_BLOCKS;
    let max_ok = StoreHeader::new(STORE_ID, overhead + MAX_POOL_BLOCKS + DEFAULT_AUDIT_BLOCKS, DEFAULT_AUDIT_BLOCKS)
        .expect("max pool fits");
    assert_eq!(max_ok.pool_blocks(), MAX_POOL_BLOCKS);

    let too_big_total = overhead + MAX_POOL_BLOCKS + 1 + DEFAULT_AUDIT_BLOCKS;
    assert_eq!(StoreHeader::new(STORE_ID, too_big_total, DEFAULT_AUDIT_BLOCKS), Err(FormatError::StoreTooLarge));

    // Manually build a CRC-valid header exceeding MAX_POOL_BLOCKS and verify decode rejects it.
    let raw_hdr = StoreHeader {
        version: crate::format::FORMAT_VERSION,
        block_size: BLOCK_SIZE as u32,
        store_id: STORE_ID,
        total_blocks: too_big_total,
        table_a_block: 1,
        table_b_block: 1 + TABLE_BLOCKS,
        table_blocks: TABLE_BLOCKS,
        data_start_block: overhead,
        audit_start_block: overhead + MAX_POOL_BLOCKS + 1,
        audit_block_count: DEFAULT_AUDIT_BLOCKS,
    };
    let encoded = raw_hdr.encode();
    assert_eq!(StoreHeader::decode(&encoded, too_big_total), Err(FormatError::StoreTooLarge));
}

#[test]
fn clean_reopen_reserves_open_blocks_and_write_clears_clean_flag() {
    // Kills M19 (Open blocks not marked used on rebuild) and M2 (clear-clean skipped on write).
    let base = make_base(32, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    for b in 1..=5u64 {
        eng.write_sectors(b * SECTORS_PER_BLOCK, &block_pattern(0xa0, b)).expect("write initial");
    }
    eng.mark_clean().expect("mark clean");
    drop(eng);

    // Reopen Clean, write new blocks 6..=10 without calling clear_clean_if_set first.
    let (mut eng2, rep) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("reopen clean");
    assert_eq!(rep, RecoveryReport::Clean);
    // 5 data blocks + 1 persisted Open map page = 6 used.
    assert_eq!(eng2.status().used_blocks, 6);
    for b in 6..=10u64 {
        eng2.write_sectors(b * SECTORS_PER_BLOCK, &block_pattern(0xb0, b)).expect("write new");
    }
    // Clean flag must now be false, and old blocks 1..=5 must NOT have been overwritten!
    assert!(!eng2.status().clean);
    assert_eq!(eng2.status().used_blocks, 11); // 5 old data + 1 old Open map page + 5 new data
    let mut got = [0u8; BLOCK_SIZE];
    for b in 1..=5u64 {
        eng2.read_sectors(b * SECTORS_PER_BLOCK, &mut got).expect("read old");
        assert_eq!(got, block_pattern(0xa0, b));
    }
    for b in 6..=10u64 {
        eng2.read_sectors(b * SECTORS_PER_BLOCK, &mut got).expect("read new");
        assert_eq!(got, block_pattern(0xb0, b));
    }
    drop(eng2);

    // Simulate power loss after writes: must recover as CrashEmptiedOpen (NOT Clean)!
    base.simulate_power_loss();
    store.simulate_power_loss();
    let (_eng3, rep3) = SnapEngine::open_and_recover(base, store).expect("recover crash");
    assert_eq!(rep3, RecoveryReport::CrashEmptiedOpen { snapshot_id: 1, dropped_blocks: 5 });
}

#[test]
fn undo_latest_and_middle_snapshot_preserve_lower_layers() {
    // Kills M6 (Latest -> first), M20 (Id(n) ignored), and :372 (lower maps not loaded on undo).
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x11, 2)).expect("l1 blk2");
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    let expected_s2 = read_volume_blocks(&eng, 16);
    eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x22, 3)).expect("l2 blk3");
    eng.take_snapshot_with_base_marker("s3", 30).expect("s3");
    let expected_s3 = read_volume_blocks(&eng, 16);
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x33, 4)).expect("l3 blk4");
    eng.mark_clean().expect("clean");
    drop(eng);

    // 1. UndoTarget::Latest reverts live to snapshot 3 (layers 1 & 2 intact, layer 3 emptied,
    //    and snapshot 3 can be written and undone to again).
    {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let (mut e, _) = SnapEngine::open_and_recover(b.clone(), s.clone()).expect("open");
        let rep = e.live_undo(UndoTarget::Latest).expect("live undo latest");
        assert_eq!(rep.target_id, 3);
        assert_eq!(rep.dropped_layers, 0);
        assert!(rep.freed_blocks >= 1);
        assert_eq!(read_volume_blocks(&e, 16), expected_s3);
        assert_eq!(e.list_layers().len(), 3);
        // Write again into layer 3 and undo to snapshot 3 a second time.
        e.write_sectors(5 * SECTORS_PER_BLOCK, &block_pattern(0x55, 5)).expect("rewrite l3");
        let rep2 = e.live_undo(UndoTarget::Latest).expect("second undo latest");
        assert_eq!(rep2, UndoReport { target_id: 3, dropped_layers: 0, freed_blocks: 1 });
        assert_eq!(read_volume_blocks(&e, 16), expected_s3);
    }

    // 2. UndoTarget::Id(2) (middle snapshot) reverts live to snapshot 2 (layer 1 intact, layer 3 dropped).
    {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let (mut e, _) = SnapEngine::open_and_recover(b.clone(), s.clone()).expect("open");
        assert_eq!(e.sealed_map_count(), 2);
        let rep = e.live_undo(UndoTarget::Id(2)).expect("live undo mid");
        assert_eq!(rep.target_id, 2);
        assert_eq!(rep.dropped_layers, 1);
        assert!(rep.freed_blocks >= 2);
        assert_eq!(read_volume_blocks(&e, 16), expected_s2);
        assert_eq!(e.list_layers().len(), 2);
        // Sealed map for layer 2 (now Open) was pruned, keeping only layer 1 (kills S6).
        assert_eq!(e.sealed_map_count(), 1);
        drop(e);
        // Reopening after live undo must NOT report Undone (table already finalized).
        let (rec2, rep2) = SnapEngine::open_and_recover(b, s).expect("reopen after undo");
        assert_eq!(rep2, RecoveryReport::CrashEmptiedOpen { snapshot_id: 2, dropped_blocks: 0 });
        assert_eq!(read_volume_blocks(&rec2, 16), expected_s2);
    }

    // 3. Unknown snapshot id returns NotFound without mutating layers or blocks.
    {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let (mut e, _) = SnapEngine::open_and_recover(b, s).expect("open");
        assert_eq!(e.live_undo(UndoTarget::Id(99)), Err(SnapError::NotFound));
        assert_eq!(e.list_layers().len(), 3);
    }

    // 4. Read-only base refuses prepare_live_undo with SnapError::ReadOnly (kills S2).
    {
        let ro_base = Arc::new(MemBlockDevice::with_options(512, base.info().sector_count, true, true));
        ro_base.seed(0, &base.durable_snapshot());
        let s = clone_mem_durable(&store);
        let (e, _) = SnapEngine::open_and_recover(ro_base, s).expect("open ro");
        assert!(matches!(e.prepare_live_undo(UndoTarget::Latest), Err(SnapError::ReadOnly)));
    }

    // 5. PreparedUndo bound to (store_id, base_seq):
    //    - Publishing TWICE between prepare and execute keeps the same A/B
    //      slot while advancing `seq` by 2 (kills dropping the `base_seq` check).
    //    - Two stores with EQUAL `seq` and EQUAL active slot (both took 1
    //      snapshot from an empty store) refuse a foreign `PreparedUndo`
    //      (kills dropping the `store_id` check).
    {
        let b = clone_mem_durable(&base);
        let s = clone_mem_durable(&store);
        let (mut e, _) = SnapEngine::open_and_recover(b.clone(), s.clone()).expect("open");
        let stale_prep = e.prepare_live_undo(UndoTarget::Latest).expect("prep");
        e.clear_clean_if_set().expect("advance seq +1");
        e.mark_clean().expect("advance seq +2 (same slot)");
        assert_eq!(e.check_prepared_undo(&stale_prep), Err(SnapError::ReadOnly));
        s.clear_logs();
        assert_eq!(e.execute_live_undo(stale_prep), Err(SnapError::ReadOnly));
        assert!(s.write_log().is_empty());

        let a_base = make_base(16, false);
        let a_store = make_store(256, 16, [0x77; 16]);
        let (mut a_eng, _) = SnapEngine::open_and_recover(a_base, a_store).expect("open a");
        a_eng.take_snapshot_with_base_marker("a1", 10).expect("a1");

        let b_base = make_base(16, false);
        let b_store = make_store(256, 16, [0x99; 16]);
        let (mut b_eng, _) = SnapEngine::open_and_recover(b_base, b_store.clone()).expect("open b");
        b_eng.take_snapshot_with_base_marker("b1", 10).expect("b1");

        // Both engines are at seq = 1, active_slot = B, differing only in store_id.
        let foreign_prep = a_eng.prepare_live_undo(UndoTarget::Latest).expect("prep foreign");
        assert_eq!(b_eng.check_prepared_undo(&foreign_prep), Err(SnapError::ReadOnly));
        b_store.clear_logs();
        assert_eq!(b_eng.execute_live_undo(foreign_prep), Err(SnapError::ReadOnly));
        assert!(b_store.write_log().is_empty());
    }
}

#[test]
fn dropping_recovery_and_corrupt_maps_on_undo_and_clean_paths() {
    // Kills M4 (Dropping rposition -> position), M23 (corrupt map on undo path),
    // and tests corrupt Open map on Clean path.
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    let expected_s1 = read_volume_blocks(&eng, 16);
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x11, 2)).expect("l1 blk2");
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    let expected_s2 = read_volume_blocks(&eng, 16);
    eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x22, 3)).expect("l2 blk3");
    eng.take_snapshot_with_base_marker("s3", 30).expect("s3");
    let expected_s3 = read_volume_blocks(&eng, 16);
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x33, 4)).expect("l3 blk4");
    eng.mark_clean().expect("clean");
    drop(eng);

    let hdr = probe_header(&*store).unwrap().unwrap();
    let active = read_newest_valid_table(&*store, &hdr).expect("active table").0;

    // 1. Dropping recovery with [Sealed(1), Sealed(2), Dropping(3)] (no undo_target) -> target is 2!
    {
        let s = clone_mem_durable(&store);
        let mut t = active.clone();
        t.clean = false;
        t.undo_target = None;
        t.layers[2].state = LayerState::Dropping;
        t.seq += 1;
        s.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &t.encode().expect("enc"));
        let (rec, rep) = SnapEngine::open_and_recover(clone_mem_durable(&base), s).expect("recover dropping");
        assert_eq!(rep, RecoveryReport::Undone { target_id: 2, dropped_layers: 1 });
        assert_eq!(read_volume_blocks(&rec, 16), expected_s2);
    }

    // 2. Corrupt layer 1 map on undo path (undo_target = 3) -> drops above layer 1.
    {
        let s = clone_mem_durable(&store);
        let mut t = active.clone();
        t.clean = false;
        t.undo_target = Some(3);
        t.seq += 1;
        s.seed(hdr.table_block(TableSlot::A) as usize * BLOCK_SIZE, &t.encode().expect("enc"));
        let mut bytes = s.durable_snapshot();
        let l1_map_blk = active.layers[0].map_pages[0] as usize;
        bytes[l1_map_blk * BLOCK_SIZE + 40] ^= 0xff;
        s.seed(0, &bytes);
        let (rec, rep) = SnapEngine::open_and_recover(clone_mem_durable(&base), s).expect("recover corrupt undo");
        assert_eq!(rep, RecoveryReport::CorruptMapDropped { snapshot_id: 1, dropped_layers: 2 });
        assert_eq!(read_volume_blocks(&rec, 16), expected_s1);
    }

    // 3. Corrupt Open layer map on Clean path -> drops Open (0 layers above it), volume at snapshot 3.
    {
        let s = clone_mem_durable(&store);
        let mut bytes = s.durable_snapshot();
        let l3_map_blk = active.layers[2].map_pages[0] as usize;
        bytes[l3_map_blk * BLOCK_SIZE + 40] ^= 0xff;
        s.seed(0, &bytes);
        let (rec, rep) = SnapEngine::open_and_recover(clone_mem_durable(&base), s).expect("recover corrupt clean");
        assert_eq!(rep, RecoveryReport::CorruptMapDropped { snapshot_id: 3, dropped_layers: 0 });
        assert_eq!(read_volume_blocks(&rec, 16), expected_s3);
    }
}

#[test]
fn seal_frees_superseded_clean_open_map_pages_and_reopen_keeps_newest_overlap() {
    // Kills M3 (superseded Open map pages leaked after seal) and lead's `.rev()` mutant.
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x11, 4)).expect("l1 blk4");
    eng.mark_clean().expect("clean 1"); // writes 1 Open map page for layer 1
    drop(eng);

    let (mut eng2, rep) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("reopen 1");
    assert_eq!(rep, RecoveryReport::Clean);
    assert_eq!(eng2.status().used_blocks, 2); // 1 data + 1 Open map page

    // Seal layer 1: writes new sealed map page and MUST free superseded Open map page!
    eng2.take_snapshot("s2", 20).expect("s2");
    assert_eq!(eng2.status().used_blocks, 2); // still 1 data + 1 sealed map page (no leak!)

    // Overlap block 4 in layer 2, seal into layer 3, mark clean, reopen, verify layer 2 wins!
    eng2.write_sectors(4 * SECTORS_PER_BLOCK, &block_pattern(0x22, 4)).expect("l2 blk4");
    eng2.take_snapshot("s3", 30).expect("s3");
    eng2.mark_clean().expect("clean 3");
    drop(eng2);

    let (eng3, rep3) = SnapEngine::open_and_recover(base, store).expect("reopen 3");
    assert_eq!(rep3, RecoveryReport::Clean);
    let mut got = [0u8; BLOCK_SIZE];
    eng3.read_sectors(4 * SECTORS_PER_BLOCK, &mut got).expect("read 4");
    assert_eq!(got, block_pattern(0x22, 4));
}

#[test]
fn header_and_table_decode_validation_and_invariants() {
    let hdr = StoreHeader::new(STORE_ID, 256, 16).unwrap();
    let hdr_bytes = hdr.encode();
    // 1. total_blocks > device_blocks rejected, and corrupt header geometry field (`table_blocks`) rejected.
    assert_eq!(StoreHeader::decode(&hdr_bytes, 255), Err(FormatError::InvalidGeometry));
    let mut bad_tb_hdr = hdr_bytes;
    bad_tb_hdr[56..64].copy_from_slice(&(TABLE_BLOCKS + 1).to_le_bytes());
    let bad_tb_crc = crc32c(&bad_tb_hdr[..88]);
    bad_tb_hdr[88..92].copy_from_slice(&bad_tb_crc.to_le_bytes());
    assert_eq!(StoreHeader::decode(&bad_tb_hdr, 256), Err(FormatError::InvalidGeometry));

    // Helper to encode raw table bytes with valid CRC, bypassing `LayerTable::validate()`.
    let re_crc_table = |raw: &mut [u8]| {
        raw[40..44].fill(0);
        let c = crc32c(raw);
        raw[40..44].copy_from_slice(&c.to_le_bytes());
    };
    let encode_raw = |t: &LayerTable| -> Vec<u8> {
        let map_list_off = 64 + MAX_LAYERS * 112;
        let total_pages: usize = t.layers.iter().map(|l| l.map_pages.len()).sum();
        let mut buf = vec![0u8; TABLE_BYTES];
        buf[0..8].copy_from_slice(&TABLE_MAGIC);
        buf[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf[12..20].copy_from_slice(&t.seq.to_le_bytes());
        buf[20..24].copy_from_slice(&t.next_layer_id.to_le_bytes());
        buf[24..28].copy_from_slice(&(t.layers.len() as u32).to_le_bytes());
        buf[28..32].copy_from_slice(&u32::from(t.clean).to_le_bytes());
        buf[32..36].copy_from_slice(&t.undo_target.unwrap_or(0).to_le_bytes());
        buf[36..40].copy_from_slice(&(total_pages as u32).to_le_bytes());
        let mut cursor = 0usize;
        for (i, layer) in t.layers.iter().enumerate() {
            let base = 64 + i * 112;
            let lb = layer.label.as_bytes();
            buf[base..base + 4].copy_from_slice(&layer.id.to_le_bytes());
            buf[base + 4..base + 8].copy_from_slice(&layer.parent.to_le_bytes());
            buf[base + 8] = layer.state as u8;
            buf[base + 9] = lb.len() as u8;
            buf[base + 12..base + 16].copy_from_slice(&(cursor as u32).to_le_bytes());
            buf[base + 16..base + 20].copy_from_slice(&(layer.map_pages.len() as u32).to_le_bytes());
            buf[base + 20..base + 28].copy_from_slice(&layer.created_sec.to_le_bytes());
            buf[base + 28..base + 36].copy_from_slice(&layer.block_count.to_le_bytes());
            buf[base + 36..base + 36 + lb.len()].copy_from_slice(lb);
            for &blk in &layer.map_pages {
                let off = map_list_off + cursor * 8;
                buf[off..off + 8].copy_from_slice(&blk.to_le_bytes());
                cursor += 1;
            }
        }
        re_crc_table(&mut buf);
        buf
    };

    let mk_layer = |id: u32, parent: u32, state: LayerState, map_pages: Vec<u64>| LayerMeta {
        id,
        parent,
        state,
        created_sec: i64::from(id),
        block_count: map_pages.len() as u64,
        label: alloc::string::String::from("l"),
        map_pages,
    };

    // Valid baseline 1-layer table round-trips cleanly.
    let valid_table = LayerTable {
        seq: 1,
        next_layer_id: 2,
        clean: false,
        undo_target: None,
        layers: vec![mk_layer(1, 0, LayerState::Open, vec![hdr.data_start_block])],
    };
    let base_raw = valid_table.encode().expect("encode valid");
    assert_eq!(LayerTable::decode(&base_raw, &hdr), Ok(valid_table.clone()));

    let s1 = mk_layer(1, 0, LayerState::Sealed, vec![hdr.data_start_block]);
    let o2 = mk_layer(2, 1, LayerState::Open, vec![hdr.data_start_block + 1]);
    let d2 = mk_layer(2, 1, LayerState::Dropping, vec![hdr.data_start_block + 1]);
    let c1 = mk_layer(1, 0, LayerState::Committing, vec![hdr.data_start_block]);
    let c2 = mk_layer(2, 1, LayerState::Committing, vec![hdr.data_start_block + 1]);

    // 2. Every illegal LayerTable invariant must fail BOTH `encode()` and `decode()`.
    let illegal_tables: &[(&str, LayerTable)] = &[
        (
            "next_layer_id == 0",
            LayerTable { seq: 1, next_layer_id: 0, clean: false, undo_target: None, layers: vec![] },
        ),
        ("empty with clean", LayerTable { seq: 1, next_layer_id: 1, clean: true, undo_target: None, layers: vec![] }),
        (
            "empty with undo_target",
            LayerTable { seq: 1, next_layer_id: 1, clean: false, undo_target: Some(1), layers: vec![] },
        ),
        (
            "layer.id == 0",
            LayerTable {
                seq: 1,
                next_layer_id: 2,
                clean: false,
                undo_target: None,
                layers: vec![mk_layer(0, 0, LayerState::Open, vec![hdr.data_start_block])],
            },
        ),
        (
            "layer.id >= next_layer_id",
            LayerTable {
                seq: 1,
                next_layer_id: 1,
                clean: false,
                undo_target: None,
                layers: vec![mk_layer(1, 0, LayerState::Open, vec![hdr.data_start_block])],
            },
        ),
        (
            "first layer parent != 0",
            LayerTable {
                seq: 1,
                next_layer_id: 2,
                clean: false,
                undo_target: None,
                layers: vec![mk_layer(1, 1, LayerState::Open, vec![hdr.data_start_block])],
            },
        ),
        (
            "broken parent chain",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![s1.clone(), mk_layer(2, 0, LayerState::Open, vec![hdr.data_start_block + 1])],
            },
        ),
        (
            "two Open layers",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![mk_layer(1, 0, LayerState::Open, vec![hdr.data_start_block]), o2.clone()],
            },
        ),
        (
            "all Sealed without Open top",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![s1.clone(), mk_layer(2, 1, LayerState::Sealed, vec![hdr.data_start_block + 1])],
            },
        ),
        (
            "mixed Committing and Open",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![c1.clone(), o2.clone()],
            },
        ),
        (
            "Committing with clean",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: true,
                undo_target: None,
                layers: vec![c1.clone(), c2.clone()],
            },
        ),
        (
            "Committing with undo_target",
            LayerTable { seq: 1, next_layer_id: 3, clean: false, undo_target: Some(1), layers: vec![c1, c2] },
        ),
        (
            "all Dropping",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![mk_layer(1, 0, LayerState::Dropping, vec![hdr.data_start_block]), d2.clone()],
            },
        ),
        (
            "Dropping with clean",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: true,
                undo_target: None,
                layers: vec![s1.clone(), d2.clone()],
            },
        ),
        (
            "non-Sealed below first Dropping",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![mk_layer(1, 0, LayerState::Open, vec![hdr.data_start_block]), d2.clone()],
            },
        ),
        (
            "non-Dropping after first Dropping",
            LayerTable {
                seq: 1,
                next_layer_id: 4,
                clean: false,
                undo_target: None,
                layers: vec![s1.clone(), d2, mk_layer(3, 2, LayerState::Open, vec![hdr.data_start_block + 2])],
            },
        ),
        (
            "undo_target with clean",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: true,
                undo_target: Some(1),
                layers: vec![s1.clone(), o2.clone()],
            },
        ),
        (
            "missing undo_target id",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: Some(99),
                layers: vec![s1.clone(), o2.clone()],
            },
        ),
        (
            "duplicate map-page block across layers",
            LayerTable {
                seq: 1,
                next_layer_id: 3,
                clean: false,
                undo_target: None,
                layers: vec![s1, mk_layer(2, 1, LayerState::Open, vec![hdr.data_start_block])],
            },
        ),
    ];
    for (name, bad) in illegal_tables {
        assert_eq!(bad.encode(), Err(FormatError::InvalidTable), "encode should reject: {name}");
        let raw = encode_raw(bad);
        assert_eq!(LayerTable::decode(&raw, &hdr), Err(FormatError::InvalidTable), "decode should reject: {name}");
    }

    // 3. `total_map_pages > MAX_TABLE_MAP_PAGES` rejected on both encode (distinct blocks) and decode.
    let too_many_pages = LayerTable {
        seq: 1,
        next_layer_id: 2,
        clean: false,
        undo_target: None,
        layers: vec![mk_layer(
            1,
            0,
            LayerState::Open,
            (hdr.data_start_block..hdr.data_start_block + MAX_TABLE_MAP_PAGES as u64 + 1).collect(),
        )],
    };
    assert_eq!(too_many_pages.encode(), Err(FormatError::InvalidTable));
    let mut bad_map_count = base_raw.clone();
    bad_map_count[36..40].copy_from_slice(&((MAX_TABLE_MAP_PAGES + 1) as u32).to_le_bytes());
    re_crc_table(&mut bad_map_count);
    assert_eq!(LayerTable::decode(&bad_map_count, &hdr), Err(FormatError::InvalidTable));

    // 4. Label > MAX_LABEL_LEN rejected by both encode (multi-byte UTF-8) and decode (raw wire len = 65).
    let mut overlong = valid_table;
    overlong.layers[0].label = alloc::string::String::from("é").repeat(MAX_LABEL_LEN); // 128 bytes
    assert_eq!(overlong.encode(), Err(FormatError::InvalidTable));
    let mut bad_label_len = base_raw.clone();
    bad_label_len[64 + 9] = (MAX_LABEL_LEN + 1) as u8; // trailing bytes are 0x00 (valid UTF-8)
    re_crc_table(&mut bad_label_len);
    assert_eq!(LayerTable::decode(&bad_label_len, &hdr), Err(FormatError::InvalidTable));

    // 5. Wire-only checks: out-of-range map-page block, unknown flags bits, `map_end > map_list_count` / overflow.
    let map_list_off = 64 + MAX_LAYERS * 112;
    let mut bad_map_blk = base_raw.clone();
    bad_map_blk[map_list_off..map_list_off + 8].copy_from_slice(&hdr.audit_start_block.to_le_bytes());
    re_crc_table(&mut bad_map_blk);
    assert_eq!(LayerTable::decode(&bad_map_blk, &hdr), Err(FormatError::InvalidTable));

    let mut bad_flags = base_raw.clone();
    bad_flags[28..32].copy_from_slice(&(1u32 << 1).to_le_bytes());
    re_crc_table(&mut bad_flags);
    assert_eq!(LayerTable::decode(&bad_flags, &hdr), Err(FormatError::InvalidTable));

    let mut bad_map_end = base_raw.clone();
    bad_map_end[64 + 12..64 + 16].copy_from_slice(&0u32.to_le_bytes()); // map_off = 0
    bad_map_end[64 + 16..64 + 20].copy_from_slice(&2u32.to_le_bytes()); // map_len = 2 > map_list_count (1)
    re_crc_table(&mut bad_map_end);
    assert_eq!(LayerTable::decode(&bad_map_end, &hdr), Err(FormatError::InvalidTable));

    let mut overflow_map_end = base_raw;
    overflow_map_end[64 + 12..64 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    overflow_map_end[64 + 16..64 + 20].copy_from_slice(&1u32.to_le_bytes());
    re_crc_table(&mut overflow_map_end);
    assert_eq!(LayerTable::decode(&overflow_map_end, &hdr), Err(FormatError::InvalidTable));
}

#[test]
fn power_loss_at_every_flush_boundary_of_crash_undo_and_corrupt_recovery() {
    // 1. Crash-empty recovery (needs_table_write = true when clean was cleared after clean shutdown).
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let expected_s1 = {
        let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");
        eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
        let s1 = read_volume_blocks(&eng, 16);
        eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x55, 2)).expect("w2");
        eng.mark_clean().expect("clean");
        eng.clear_clean_if_set().expect("clear clean"); // table still holds Open map_pages with clean=false
        s1
    };
    let hdr1 = probe_header(&*store).unwrap().unwrap();
    for cut in 0..=1 {
        let CutRecovery { engine: rec, base: b, store: s, .. } = recover_after_cut(&base, &store, cut);
        assert_eq!(read_volume_blocks(&rec, 16), expected_s1);
        assert_eq!(rec.status().used_blocks, 0);
        // Active table on disk must have cleared Open's stale map_pages and block_count (kills X4/X5).
        let active = read_newest_valid_table(&*s, &hdr1).expect("active table").0;
        assert!(active.layers[0].map_pages.is_empty());
        assert_eq!(active.layers[0].block_count, 0);
        drop(rec);
        let (_rec2, rep2) = SnapEngine::open_and_recover(b, s).expect("reopen after crash clear");
        assert_eq!(rep2, RecoveryReport::CrashEmptiedOpen { snapshot_id: 1, dropped_blocks: 0 });
    }

    // 2. Undo recovery (crash after live_undo step 4 commit point) power loss at every flush boundary (0, 1).
    let base2 = make_base(16, false);
    let store2 = make_store(256, 16, STORE_ID);
    let expected_u1 = {
        let budget = CutBudget::new(usize::MAX);
        let (mut eng, _) = SnapEngine::open_and_recover(
            CutDevice { inner: base2.clone(), budget: budget.clone() },
            CutDevice { inner: store2.clone(), budget: budget.clone() },
        )
        .expect("open");
        eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
        let s1 = read_volume_blocks(&eng, 16);
        eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x71, 2)).expect("w2");
        eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
        // Cut right after step 4's flush so `Dropping` + `undo_target = Some(1)` is durable.
        budget.remaining.store(1, Ordering::SeqCst);
        assert!(eng.live_undo(UndoTarget::First).is_err());
        assert_eq!(eng.undo_pending(), Some(1));
        s1
    };
    for cut in 0..=1 {
        let CutRecovery { engine: rec, .. } = recover_after_cut(&base2, &store2, cut);
        assert_eq!(read_volume_blocks(&rec, 16), expected_u1);
        assert_eq!(rec.list_layers().len(), 1);
    }

    // 3. Corrupt-map drop recovery power loss at every flush boundary (0, 1).
    let base3 = make_base(16, false);
    let store3 = make_store(256, 16, STORE_ID);
    let expected_c2 = {
        let (mut eng, _) = SnapEngine::open_and_recover(base3.clone(), store3.clone()).expect("open");
        eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
        eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x81, 2)).expect("w2");
        eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
        let s2 = read_volume_blocks(&eng, 16);
        eng.write_sectors(3 * SECTORS_PER_BLOCK, &block_pattern(0x82, 3)).expect("w3");
        eng.take_snapshot_with_base_marker("s3", 30).expect("s3");
        s2
    };
    let hdr3 = probe_header(&*store3).unwrap().unwrap();
    let active3 = read_newest_valid_table(&*store3, &hdr3).expect("active table").0;
    let mut corrupt = store3.durable_snapshot();
    corrupt[active3.layers[1].map_pages[0] as usize * BLOCK_SIZE + 40] ^= 0xff;
    store3.seed(0, &corrupt);
    for cut in 0..=1 {
        let CutRecovery { engine: rec, .. } = recover_after_cut(&base3, &store3, cut);
        assert_eq!(read_volume_blocks(&rec, 16), expected_c2);
        assert_eq!(rec.list_layers().len(), 2);
    }
}

#[test]
fn golden_header_and_one_layer_table_vectors() {
    // Pinned identically in tests/harness/test_mksnapstore.py to lock Python
    // and Rust on-disk encodings together byte for byte.
    let store_id: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let hdr = StoreHeader::new(store_id, 8192, 4096).expect("golden header");
    let hdr_bytes = hdr.encode();
    let hdr_crc = u32::from_le_bytes(hdr_bytes[88..92].try_into().unwrap());
    assert_eq!(hdr_crc, crc32c(&hdr_bytes[..88]));
    assert_eq!(hdr_crc, 0xa316_b48a);
    assert_eq!(
        &hdr_bytes[..92],
        &[
            0x4c, 0x55, 0x4d, 0x53, 0x4e, 0x41, 0x50, 0x00, // LUMSNAP\0
            0x01, 0x00, 0x00, 0x00, // version = 1
            0x00, 0x10, 0x00, 0x00, // block_size = 4096
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // store_id[0..8]
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, // store_id[8..16]
            0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // total_blocks = 8192
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // table_a_block = 1
            0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // table_b_block = 17
            0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // table_blocks = 16
            0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // data_start_block = 33
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // audit_start_block = 4096
            0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // audit_block_count = 4096
            0x8a, 0xb4, 0x16, 0xa3, // crc32c
        ]
    );

    let empty_table = LayerTable::empty().encode().expect("empty table");
    let empty_crc = u32::from_le_bytes(empty_table[40..44].try_into().unwrap());
    assert_eq!(empty_crc, 0x5ed1_9af5);

    let one_layer = LayerTable {
        seq: 1,
        next_layer_id: 2,
        clean: false,
        undo_target: None,
        layers: vec![LayerMeta {
            id: 1,
            parent: 0,
            state: LayerState::Open,
            created_sec: 1_700_000_000,
            block_count: 1,
            label: alloc::string::String::from("boot"),
            map_pages: vec![33],
        }],
    }
    .encode()
    .expect("one-layer table");
    let one_crc = u32::from_le_bytes(one_layer[40..44].try_into().unwrap());
    assert_eq!(one_crc, 0xb06a_86e0);
    assert_eq!(u32::from_le_bytes(one_layer[36..40].try_into().unwrap()), 1); // map_list_count
    assert_eq!(u32::from_le_bytes(one_layer[64 + 12..64 + 16].try_into().unwrap()), 0); // map_off
    assert_eq!(u32::from_le_bytes(one_layer[64 + 16..64 + 20].try_into().unwrap()), 1); // map_len
    assert_eq!(&one_layer[64 + 36..64 + 40], b"boot");
    assert_eq!(u64::from_le_bytes(one_layer[7232..7240].try_into().unwrap()), 33); // map_pages[0] at 64 + 64*112
}

#[test]
fn audit_sector_io_is_bounded_direct_flushed_and_independent_of_undo() {
    let base = make_base(8, false);
    let store = make_store(64, 2, STORE_ID);
    let (mut engine, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).unwrap();
    write_base_marker(&*base, Some(STORE_ID)).unwrap();
    engine.set_base_marked(true);
    engine.take_snapshot("audit", 0).unwrap();
    let original = read_volume_blocks(&engine, 8);
    engine.write_sectors(SECTORS_PER_BLOCK, &[0x33; 512]).unwrap();
    base.clear_logs();
    store.clear_logs();
    engine.write_audit_sector(0, &[0x55; 512]).unwrap();
    engine.write_audit_sector(15, &[0xaa; 512]).unwrap();
    assert_eq!(store.write_log(), [(62 * 8, 512), (64 * 8 - 1, 512)]);
    assert!(store.read_log().is_empty());
    assert_eq!(store.flush_calls(), 2);
    assert!(base.read_log().is_empty() && base.write_log().is_empty());
    assert_eq!(base.flush_calls(), 0);
    assert_eq!(engine.write_audit_sector(16, &[0; 512]), Err(BlockError::OutOfRange));
    assert!(!engine.audit_io_failed());
    assert_eq!(engine.read_audit_sectors(u64::MAX, &mut [0; 512]), Err(BlockError::OutOfRange));
    assert_eq!(engine.read_audit_sectors(15, &mut [0; 1024]), Err(BlockError::OutOfRange));
    assert_eq!(engine.read_audit_sectors(0, &mut [0; 513]), Err(BlockError::Unaligned));
    assert_eq!(engine.read_audit_sectors(0, &mut []), Err(BlockError::Unaligned));
    let mut batch = [0; 16 * 512];
    engine.read_audit_sectors(0, &mut batch).unwrap();
    assert_eq!(&batch[..512], &[0x55; 512]);
    assert_eq!(&batch[15 * 512..], &[0xaa; 512]);
    assert_eq!(store.read_log(), [(62 * 8, 16 * 512)]);
    // Live undo discards the volume write, but leaves both audit sectors intact.
    let undo = engine.live_undo(UndoTarget::Latest).unwrap();
    assert_eq!(undo, UndoReport { target_id: 1, dropped_layers: 0, freed_blocks: 1 });
    assert_eq!(read_volume_blocks(&engine, 8), original);
    let mut after_undo = [0; 16 * 512];
    engine.read_audit_sectors(0, &mut after_undo).unwrap();
    assert_eq!(after_undo, batch);
    drop(engine);
    store.simulate_power_loss();
    let (mut reopened, report) = SnapEngine::open_and_recover(base.clone(), store.clone()).unwrap();
    assert_eq!(report, RecoveryReport::CrashEmptiedOpen { snapshot_id: 1, dropped_blocks: 0 });
    assert_eq!(read_volume_blocks(&reopened, 8), original);
    let mut bytes = [0; 512];
    reopened.read_audit_sectors(0, &mut bytes).unwrap();
    assert_eq!(bytes, [0x55; 512]);
    reopened.read_audit_sectors(15, &mut bytes).unwrap();
    assert_eq!(bytes, [0xaa; 512]);
    store.inject_write_error(BlockError::Io);
    assert_eq!(reopened.write_audit_sector(1, &[1; 512]), Err(BlockError::Io));
    assert!(reopened.audit_io_failed());
    drop(reopened);
    let (mut reopened, _) = SnapEngine::open_and_recover(base, store.clone()).unwrap();
    assert!(!reopened.audit_io_failed());
    store.inject_flush_error(BlockError::Io);
    assert_eq!(reopened.write_audit_sector(1, &[1; 512]), Err(BlockError::Io));
    assert!(reopened.audit_io_failed());
    store.inject_read_error(BlockError::Io);
    assert_eq!(reopened.read_audit_sectors(1, &mut bytes), Err(BlockError::Io));
}

#[test]
fn audit_store_without_flush_support_refuses_before_writing() {
    let base = make_base(8, false);
    let store = Arc::new(MemBlockDevice::with_options(512, 64 * 8, false, false));
    format_store(&*store, STORE_ID, 2).unwrap();
    let (mut engine, _) = SnapEngine::open_and_recover(base, store.clone()).unwrap();
    store.clear_logs();
    assert!(!engine.audit_flush_supported());
    assert_eq!(engine.write_audit_sector(0, &[0x55; 512]), Err(BlockError::Io));
    assert!(!engine.audit_io_failed());
    assert!(store.write_log().is_empty());
    assert_eq!(store.flush_calls(), 0);
}

#[test]
fn try_clone_preserves_undo_target_and_all_fields() {
    let t = LayerTable {
        seq: 42,
        next_layer_id: 5,
        clean: true,
        undo_target: Some(3),
        layers: vec![
            LayerMeta {
                id: 1,
                parent: 0,
                state: LayerState::Sealed,
                created_sec: 100,
                block_count: 2,
                label: alloc::string::String::from("first"),
                map_pages: vec![33, 34],
            },
            LayerMeta {
                id: 3,
                parent: 1,
                state: LayerState::Dropping,
                created_sec: 200,
                block_count: 1,
                label: alloc::string::String::from("target"),
                map_pages: vec![35],
            },
        ],
    };
    assert_eq!(t.try_clone().expect("try_clone"), t.clone());
}

#[test]
fn oom_during_merge_refuses_snapshot_commit_and_open_without_serving_stale_blocks() {
    let base = make_base(16, false);
    let store = make_store(256, 16, STORE_ID);
    let (mut eng, _) = SnapEngine::open_and_recover(base.clone(), store.clone()).expect("open");

    // Snapshot 1 -> write block 1 -> snapshot 2 -> write block 2 (Open).
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    eng.write_sectors(SECTORS_PER_BLOCK, &block_pattern(0x11, 1)).expect("write blk 1");
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &block_pattern(0x22, 2)).expect("write blk 2");
    let before_blocks = read_volume_blocks(&eng, 16);

    // 1. OOM during `take_snapshot` fails BEFORE publishing or moving open_map;
    //    store writes are empty, layer list is unchanged, and reads are intact.
    store.clear_logs();
    crate::store::arm_merge_oom();
    assert_eq!(eng.take_snapshot("s3", 30), Err(SnapError::NoMem));
    assert!(store.write_log().is_empty(), "snapshot OOM must not publish");
    assert_eq!(eng.list_layers().len(), 2);
    assert_eq!(read_volume_blocks(&eng, 16), before_blocks);

    // 2. OOM during `commit_layers` fails BEFORE `Committing` is durable;
    //    store writes are empty, `!is_committing()`, and reads are intact.
    store.clear_logs();
    crate::store::arm_merge_oom();
    assert_eq!(eng.commit_layers(), Err(SnapError::NoMem));
    assert!(store.write_log().is_empty(), "commit OOM must not publish Committing");
    assert!(!eng.is_committing());
    assert_eq!(read_volume_blocks(&eng, 16), before_blocks);

    // 3. OOM during `open_and_recover`'s `rebuild_index_and_free_pool` refuses
    //    with `OpenError::Format(FormatError::NoMem)` instead of attaching with
    //    an empty `sealed_merged`.
    eng.mark_clean().expect("mark clean");
    drop(eng);
    crate::store::arm_merge_oom();
    let res = SnapEngine::open_and_recover(base.clone(), store.clone());
    assert!(matches!(res, Err(OpenError::Format(FormatError::NoMem))));

    // Reopening normally succeeds and reads back the exact same blocks.
    let (eng2, rep) = SnapEngine::open_and_recover(base, store).expect("clean reopen");
    assert_eq!(rep, RecoveryReport::Clean);
    assert_eq!(read_volume_blocks(&eng2, 16), before_blocks);
}

#[test]
fn audit_failure_refuses_prepared_undo_before_table_write() {
    for flush in [false, true] {
        let base = make_base(8, false);
        let store = make_store(64, 2, STORE_ID);
        let (mut engine, _) = SnapEngine::open_and_recover(base, store.clone()).unwrap();
        engine.take_snapshot_with_base_marker("audit-race", 0).unwrap();
        engine.write_sectors(SECTORS_PER_BLOCK, &[0x33; 512]).unwrap();
        let prepared = engine.prepare_live_undo(UndoTarget::Latest).unwrap();
        let volume = read_volume_blocks(&engine, 8);
        if flush {
            store.inject_flush_error(BlockError::Io);
        } else {
            store.inject_write_error(BlockError::Io);
        }
        assert_eq!(engine.write_audit_sector(0, &[1; 512]), Err(BlockError::Io));
        let durable = store.durable_snapshot();
        store.clear_logs();
        assert_eq!(engine.check_prepared_undo(&prepared), Err(SnapError::ReadOnly));
        assert_eq!(engine.execute_live_undo(prepared), Err(SnapError::ReadOnly));
        assert_eq!(engine.undo_pending(), None);
        assert_eq!(read_volume_blocks(&engine, 8), volume);
        assert_eq!(store.durable_snapshot(), durable);
        assert!(store.write_log().is_empty());
        assert_eq!(store.flush_calls(), 0);
    }
}
