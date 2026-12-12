//! Virtio-blk and NVMe drivers, GPT partitions, the [`lumen_bcache`] registry,
//! and the `blk` shell command.

pub mod nvme;
pub mod snap;
mod virtio_blk;

use crate::sync::{SleepMutex, SpinLock};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;
use lumen_bcache::{BlockCache, BlockCacheStats, BlockError, BlockInfo, DEFAULT_CAPACITY};
use lumen_pci::PciAddr;

use lumen_bcache::BlockDevice;
#[cfg(feature = "ktest")]
use lumen_bcache::SECTOR_SIZE;
use lumen_shell::pipe::{self, Align, Column, Kind, Value};

use crate::shell::{Ctx, sysinfo, write_in_chunks};

pub use snap::SnapDevice;
pub use virtio_blk::DRIVER;

/// A live block device, including failure reporting independent of its bus.
pub trait RegisteredBlock: BlockDevice {
    fn is_failed(&self) -> bool;
    /// Controller serial, inherited by partitions when available.
    fn serial(&self) -> Option<String> {
        None
    }
}

/// Device transport or the parent and GPT index of a partition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlkKind {
    Virtio,
    Nvme,
    Partition { parent: usize, index: u32 },
}

pub type BlkAddr = lumen_part::BlkAddr<PciAddr>;

type Cache = Arc<SleepMutex<BlockCache<Arc<dyn BlockDevice>>>>;

/// Registered disk or partition with a stable id and optional independent cache.
#[derive(Clone)]
pub struct BlkEntry {
    pub id: usize,
    pub kind: BlkKind,
    pub addr: BlkAddr,
    pub dev: Arc<dyn RegisteredBlock>,
    pub guid: Option<lumen_part::Guid>,
    /// #349 cache seam: expose only stats or ownership transfer, so VFS mounts
    /// the cache behind the volume's LatchedCache seam without bypassing it.
    cache: Option<Cache>,
    protected: bool,
    scan_failed: bool,
}
impl BlkEntry {
    pub fn stats(&self) -> Option<BlockCacheStats> {
        self.cache.as_ref().map(|c| c.lock().stats())
    }
    pub fn into_cache(self) -> Option<Cache> {
        self.cache
    }
    pub fn mountable(&self) -> bool {
        self.cache.is_some()
    }
    pub fn parent(&self) -> usize {
        match self.kind {
            BlkKind::Partition { parent, .. } => parent,
            _ => self.id,
        }
    }
}
static REGISTRY: SpinLock<Vec<BlkEntry>> = SpinLock::new(Vec::new());

pub fn devices() -> Vec<BlkEntry> {
    REGISTRY.lock().clone()
}
pub fn device(id: usize) -> Option<Arc<dyn RegisteredBlock>> {
    REGISTRY.lock().get(id).map(|e| e.dev.clone())
}
pub fn replace_cache(id: usize, cache: Cache) {
    let mut incoming = Some(cache);
    let old = { REGISTRY.lock().get_mut(id).and_then(|e| core::mem::replace(&mut e.cache, incoming.take())) };
    drop(old);
    drop(incoming);
}
pub fn set_write_protected(id: usize, protected: bool) {
    if let Some(e) = REGISTRY.lock().get_mut(id) {
        e.protected = protected;
    }
}
pub fn is_write_protected(id: usize) -> bool {
    REGISTRY.lock().get(id).is_some_and(|e| e.protected)
}

/// Scan outside the registry lock, then publish the disk and all children atomically.
pub fn register(kind: BlkKind, addr: BlkAddr, dev: Arc<dyn RegisteredBlock>) -> Result<usize, BlockError> {
    let info = dev.info();
    let mut sector = vec![0; info.sector_size as usize];
    let mut warnings = Vec::new();
    let scan = lumen_part::scan(
        info.sector_count,
        &mut sector,
        |lba, buf| dev.read_sectors(lba, buf).map_err(|_| lumen_part::Error::Io),
        |w| warnings.push(w),
    );
    let scan_error = scan.as_ref().err().copied();
    let io_failed = scan_error == Some(lumen_part::Error::Io);
    let table = scan.ok().flatten();
    let make_cache = |d: Arc<dyn RegisteredBlock>| -> Result<Cache, BlockError> {
        Ok(Arc::new(SleepMutex::new(BlockCache::new(d as Arc<dyn BlockDevice>, DEFAULT_CAPACITY)?)))
    };
    let cache = if table.is_none() && !io_failed { Some(make_cache(dev.clone())?) } else { None };
    let mut children = Vec::new();
    if let Some(t) = &table {
        for p in &t.partitions[..t.len] {
            let child: Arc<dyn RegisteredBlock> =
                Arc::new(PartitionDevice { parent: dev.clone(), start: p.first, len: p.last - p.first + 1 });
            let cache = make_cache(child.clone())?;
            children.push((*p, child, cache));
        }
    }
    let id = {
        let mut registry = REGISTRY.lock();
        let id = registry.len();
        registry.push(BlkEntry { id, kind, addr, dev, guid: None, cache, protected: false, scan_failed: io_failed });
        for (p, dev, cache) in children {
            let child_id = registry.len();
            registry.push(BlkEntry {
                id: child_id,
                kind: BlkKind::Partition { parent: id, index: p.index },
                addr: BlkAddr { partition: p.index, ..addr },
                dev,
                guid: Some(p.guid),
                cache: Some(cache),
                protected: false,
                scan_failed: false,
            });
        }
        id
    };
    if let Some(error) = scan_error {
        if io_failed {
            log::warn!(target: "blk", "blk{id}: GPT read failed ({error:?}); disk protected, no cache");
        } else {
            log::warn!(target: "blk", "blk{id}: GPT rejected ({error:?}); using whole disk");
        }
    }
    if let Some(t) = table
        && let Some(error) = t.primary_error
    {
        log::warn!(target: "blk", "blk{id}: GPT primary header bad ({error:?}); using the backup");
    }
    for warning in warnings {
        use lumen_part::Warning;
        match warning {
            Warning::Invalid(n) => log::warn!(target: "blk", "blk{id}: GPT entry {n} skipped (invalid extent or GUID)"),
            Warning::Duplicate(n) => log::warn!(target: "blk", "blk{id}: GPT entry {n} skipped (duplicate GUID)"),
            Warning::Overlap(n) => log::warn!(target: "blk", "blk{id}: GPT entry {n} skipped (overlap)"),
            Warning::Ignored(k) => log::warn!(target: "blk", "blk{id}: {k} partitions past the first 8 ignored"),
            Warning::AlternateLba => {
                log::warn!(target: "blk", "blk{id}: GPT alternate LBA differs from the expected header")
            }
            Warning::EntriesBeyond128 => log::warn!(target: "blk", "blk{id}: GPT entries past 128 are not parsed"),
        }
    }
    Ok(id)
}

/// A checked sector view of a parent device; it never acquires a parent's cache.
pub struct PartitionDevice {
    parent: Arc<dyn RegisteredBlock>,
    start: u64,
    len: u64,
}
impl PartitionDevice {
    fn offset(&self, lba: u64, bytes: usize) -> Result<u64, BlockError> {
        let size = self.parent.info().sector_size as usize;
        if bytes == 0 || size == 0 || !bytes.is_multiple_of(size) {
            return Err(BlockError::Unaligned);
        }
        if lba.checked_add((bytes / size) as u64).is_none_or(|end| end > self.len) {
            return Err(BlockError::OutOfRange);
        }
        self.start.checked_add(lba).ok_or(BlockError::OutOfRange)
    }
}
impl BlockDevice for PartitionDevice {
    fn info(&self) -> BlockInfo {
        BlockInfo { sector_count: self.len, ..self.parent.info() }
    }
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.parent.read_sectors(self.offset(lba, buf.len())?, buf)
    }
    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        if self.info().read_only {
            return Err(BlockError::ReadOnly);
        }
        self.parent.write_sectors(self.offset(lba, buf.len())?, buf)
    }
    fn flush(&self) -> Result<(), BlockError> {
        self.parent.flush()
    }
}
impl RegisteredBlock for PartitionDevice {
    fn serial(&self) -> Option<String> {
        self.parent.serial()
    }
    fn is_failed(&self) -> bool {
        self.parent.is_failed()
    }
}

/// Usage string for the `blk` shell command (matching `Command::usage`).
const USAGE: &str = "usage: blk [read <id> <lba> [sectors] | write <id> <lba> <hex> [sectors] | flush <id>]";

/// Maximum sectors transferred in one `blk read` / `blk write` shell invocation.
const MAX_SHELL_SECTORS: usize = 16;

/// Maximum decoded pattern bytes accepted by `blk write` (fits comfortably inside `shell::MAX_LINE = 160`).
const MAX_WRITE_PATTERN_BYTES: usize = 64;

fn format_size(bytes: u64) -> String {
    const UNITS: [(u64, &str); 3] = [(1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")];
    match UNITS.into_iter().find(|&(s, _)| bytes >= s) {
        Some((scale, unit)) => {
            let tenths = (u128::from(bytes) * 10 + u128::from(scale / 2)) / u128::from(scale);
            format!("{}.{} {unit}", tenths / 10, tenths % 10)
        }
        None => format!("{bytes} B"),
    }
}

/// `blk`'s records table: one row per registered whole disk or partition, including cacheless GPT parents.
pub fn table() -> pipe::Table {
    const COLUMNS: [Column; 11] = [
        Column::new("id", Kind::Int, Align::Right, 2),
        Column::new("kind", Kind::Text, Align::Left, 6),
        Column::new("addr", Kind::Text, Align::Left, 12),
        Column::new("sectors", Kind::Int, Align::Right, 7),
        Column::new("size", Kind::Text, Align::Right, 8),
        Column::new("mode", Kind::Text, Align::Left, 4),
        Column::new("flush", Kind::Text, Align::Left, 5),
        Column::new("hits", Kind::Int, Align::Right, 4),
        Column::new("misses", Kind::Int, Align::Right, 6),
        Column::new("dirty", Kind::Int, Align::Right, 5),
        Column::new("serial", Kind::Text, Align::Left, 6),
    ];
    let mut t = pipe::Table::new(&COLUMNS);
    for entry in devices() {
        let info = entry.dev.info();
        let bytes = info.sector_count.saturating_mul(u64::from(info.sector_size));
        let stats = entry.stats();
        let mode = if entry.dev.is_failed() {
            "failed"
        } else if info.read_only {
            "ro"
        } else {
            "rw"
        };
        t.push(vec![
            sysinfo::int(entry.id),
            sysinfo::text(match entry.kind {
                BlkKind::Virtio => "virtio",
                BlkKind::Nvme => "nvme",
                BlkKind::Partition { .. } => "part",
            }),
            Value::Text(format!("{}", entry.addr)),
            sysinfo::int(info.sector_count),
            Value::Text(format_size(bytes)),
            sysinfo::text(mode),
            sysinfo::text(if info.flush_supported { "yes" } else { "no" }),
            stats.map_or(sysinfo::DASH, |s| sysinfo::int(s.hits)),
            stats.map_or(sysinfo::DASH, |s| sysinfo::int(s.misses)),
            stats.map_or(sysinfo::DASH, |s| sysinfo::int(s.dirty)),
            entry.dev.serial().map_or(sysinfo::DASH, Value::Text),
        ]);
    }
    t
}

/// Pipeline records provider for `blk`: yields [`table`] only when given no arguments.
pub fn records(args: &[String]) -> Option<Result<pipe::Table, String>> {
    args.is_empty().then(|| Ok(table()))
}

/// Note shown before an empty `blk` pipeline result when no devices are bound.
pub fn records_note() -> Option<String> {
    devices().is_empty().then(|| String::from("blk: no block devices"))
}

fn parse_sectors(arg: Option<&String>) -> Option<usize> {
    match arg {
        None => Some(1),
        Some(s) => s.parse::<usize>().ok().filter(|&n| (1..=MAX_SHELL_SECTORS).contains(&n)),
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || s.len() > MAX_WRITE_PATTERN_BYTES * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `blk` shell command handler.
pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    match args {
        [] => {
            let entries = devices();
            if entries.is_empty() {
                let _ = ctx.out.write_str("blk: no block devices\n");
                return;
            }
            let mut out = String::new();
            let s = if entries.len() == 1 { "" } else { "s" };
            let _ = writeln!(out, "blk: {} device{s}", entries.len());
            table().render(&mut out);
            let _ = ctx.out.write_str(&out);
        }
        [sub, id_str, lba_str, rest @ ..] if sub == "read" && rest.len() <= 1 => {
            let (Some(id), Some(lba), Some(sectors)) =
                (id_str.parse::<usize>().ok(), lba_str.parse::<u64>().ok(), parse_sectors(rest.first()))
            else {
                return ctx.fail(USAGE);
            };
            let Some(dev) = device(id) else {
                return ctx.fail(format_args!("blk read: no device {id}"));
            };
            let mut buf = vec![0u8; sectors * dev.info().sector_size as usize];
            if let Err(e) = dev.read_sectors(lba, &mut buf) {
                return ctx.fail(format_args!("blk read: {e}"));
            }
            let mut out = String::with_capacity(buf.len() * 2 + sectors * 128);
            for (i, chunk) in buf.chunks(32).enumerate() {
                let _ = write!(out, "{:04x}: ", i * 32);
                for b in chunk {
                    let _ = write!(out, "{b:02x}");
                }
                out.push('\n');
            }
            write_in_chunks(ctx.out, &out);
        }
        [sub, id_str, lba_str, hex_str, rest @ ..] if sub == "write" && rest.len() <= 1 => {
            let (Some(id), Some(lba), Some(pattern), Some(sectors)) = (
                id_str.parse::<usize>().ok(),
                lba_str.parse::<u64>().ok(),
                decode_hex(hex_str),
                parse_sectors(rest.first()),
            ) else {
                return ctx.fail(USAGE);
            };
            let Some(dev) = device(id) else {
                return ctx.fail(format_args!("blk write: no device {id}"));
            };
            let refusal = {
                let registry = REGISTRY.lock();
                registry.get(id).filter(|e| e.cache.is_none()).map(|e| {
                    if e.scan_failed {
                        "was unreadable at registration and is protected"
                    } else {
                        "is a GPT parent and is protected"
                    }
                })
            };
            if let Some(why) = refusal {
                return ctx.fail(format_args!("blk write: blk{id} {why}"));
            }
            if is_write_protected(id) {
                return ctx.fail(format_args!("blk write: blk{id} is protected by the snapshot store"));
            }
            let total = sectors * dev.info().sector_size as usize;
            let mut buf = vec![0u8; total];
            for (i, dst) in buf.iter_mut().enumerate() {
                *dst = pattern[i % pattern.len()];
            }
            if let Err(e) = dev.write_sectors(lba, &buf) {
                return ctx.fail(format_args!("blk write: {e}"));
            }
            let _ = writeln!(ctx.out, "blk {id}: wrote {sectors} sector(s) at lba {lba}");
        }
        [sub, id_str] if sub == "flush" => {
            let Ok(id) = id_str.parse::<usize>() else {
                return ctx.fail(USAGE);
            };
            let Some(dev) = device(id) else {
                return ctx.fail(format_args!("blk flush: no device {id}"));
            };
            if let Err(e) = dev.flush() {
                return ctx.fail(format_args!("blk flush: {e}"));
            }
            let _ = writeln!(ctx.out, "blk {id}: flushed");
        }
        _ => ctx.fail(USAGE),
    }
}

crate::ktest!(
    fn virtio_blk_reads_writes_flushes_and_checks_bounds() {
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockError;

        let dev = device(0).ok_or("no bound virtio-blk device 0")?;
        let info = dev.info();
        kassert_eq!(info.sector_size, SECTOR_SIZE as u32);
        kassert!(info.sector_count >= 2048);
        kassert!(!info.read_only);

        let before_runs = crate::virtio::outstanding_runs();

        // Bounds & alignment checks.
        let mut one = [0u8; SECTOR_SIZE];
        kassert_eq!(dev.read_sectors(info.sector_count, &mut one), Err(BlockError::OutOfRange));
        kassert_eq!(dev.read_sectors(u64::MAX, &mut one), Err(BlockError::OutOfRange));
        kassert_eq!(dev.read_sectors(0, &mut []), Err(BlockError::Unaligned));
        kassert_eq!(dev.read_sectors(0, &mut [0u8; 511]), Err(BlockError::Unaligned));
        kassert_eq!(dev.write_sectors(info.sector_count, &one), Err(BlockError::OutOfRange));
        kassert_eq!(dev.write_sectors(0, &[]), Err(BlockError::Unaligned));

        // Multi-sector (> 4 KiB) round-trip exercising <= 4 KiB chunking.
        let sectors = 10usize;
        let test_lba = 128;
        let mut orig = vec![0u8; sectors * SECTOR_SIZE];
        dev.read_sectors(test_lba, &mut orig).map_err(|_| "read orig failed")?;

        let mut pattern = vec![0u8; sectors * SECTOR_SIZE];
        for (i, b) in pattern.iter_mut().enumerate() {
            *b = ((i * 31) ^ (i >> 8) ^ 0x5a) as u8;
        }
        dev.write_sectors(test_lba, &pattern).map_err(|_| "multi-chunk write failed")?;
        dev.flush().map_err(|_| "flush failed")?;

        let mut read_back = vec![0u8; sectors * SECTOR_SIZE];
        dev.read_sectors(test_lba, &mut read_back).map_err(|_| "multi-chunk read failed")?;
        kassert_eq!(read_back, pattern);

        // Restore original disk contents cleanly.
        dev.write_sectors(test_lba, &orig).map_err(|_| "restore failed")?;
        dev.flush().map_err(|_| "restore flush failed")?;

        kassert_eq!(crate::virtio::outstanding_runs(), before_runs);
        Ok(())
    }
);

crate::ktest!(
    fn block_cache_over_virtio_blk_persists_through_sync() {
        use crate::{kassert, kassert_eq};
        use lumen_bcache::BlockCache;

        let dev = device(0).ok_or("no bound virtio-blk device 0")?;
        let before_runs = crate::virtio::outstanding_runs();

        let off = 200u64 * SECTOR_SIZE as u64 + 17;
        let mut payload = [0u8; 4100];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(17) ^ 0x3c) as u8;
        }

        {
            let cache = BlockCache::new(dev.clone(), 4).map_err(|_| "cache init")?;
            cache.write_at(off, &payload).map_err(|_| "cache write_at")?;
            cache.sync().map_err(|_| "cache sync")?;
        }

        let verify_cache = BlockCache::new(dev.clone(), 4).map_err(|_| "verify cache init")?;
        let mut got = [0u8; 4100];
        verify_cache.read_at(off, &mut got).map_err(|_| "cache read_at")?;
        kassert_eq!(&got[..], &payload[..]);

        // The registry's entry for the bound device reports its cache.
        kassert!(devices().iter().any(|e| e.id == 0 && e.stats().is_some_and(|s| s.capacity > 0)));

        kassert_eq!(crate::virtio::outstanding_runs(), before_runs);
        Ok(())
    }
);

crate::ktest!(
    fn snap_device_splits_multi_and_partial_block_requests() {
        use crate::{kassert, kassert_eq};
        use alloc::sync::Arc;
        use lumen_bcache::MemBlockDevice;

        let base_blocks = 16u64;
        let base = Arc::new(MemBlockDevice::new(512, base_blocks * lumen_snap::SECTORS_PER_BLOCK));
        let mut model = vec![0u8; base_blocks as usize * lumen_snap::BLOCK_SIZE];
        for (i, b) in model.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xff) as u8;
        }
        // Plant an ext4 magic at superblock offset so base marker writes succeed.
        model[1024 + 0x38..1024 + 0x3a].copy_from_slice(&0xef53u16.to_le_bytes());
        base.seed(0, &model);

        let store = Arc::new(MemBlockDevice::new(512, 128 * lumen_snap::SECTORS_PER_BLOCK));
        lumen_snap::format_store(&*store, [0x7au8; 16], 16).map_err(|_| "format store")?;

        let (snap_dev, _) =
            SnapDevice::open_and_recover(base.clone() as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
                .map_err(|_| "open snap")?;
        lumen_snap::write_base_marker(&*base, Some(snap_dev.store_id())).map_err(|_| "mark base")?;
        model[..4096].copy_from_slice(&base.durable_snapshot()[..4096]);
        snap_dev.take_snapshot("split-ktest", 1).map_err(|_| "snap 1")?;
        base.clear_logs();

        // Cross-block unaligned write (LBA 11, 13 sectors spanning blocks 1, 2, and 3).
        let mut w1 = vec![0u8; 13 * SECTOR_SIZE];
        for (i, b) in w1.iter_mut().enumerate() {
            *b = ((i * 29) ^ 0xa5) as u8;
        }
        snap_dev.write_sectors(11, &w1).map_err(|_| "split write 1")?;
        model[11 * SECTOR_SIZE..24 * SECTOR_SIZE].copy_from_slice(&w1);

        // Single-sector write inside an already-mapped block (LBA 18).
        let w2 = [0x5cu8; SECTOR_SIZE];
        snap_dev.write_sectors(18, &w2).map_err(|_| "single sector write")?;
        model[18 * SECTOR_SIZE..19 * SECTOR_SIZE].copy_from_slice(&w2);

        // Multi-block unaligned read spanning blocks 1..4 (LBA 9, 20 sectors).
        let mut got = vec![0u8; 20 * SECTOR_SIZE];
        snap_dev.read_sectors(9, &mut got).map_err(|_| "split read")?;
        kassert_eq!(got.as_slice(), &model[9 * SECTOR_SIZE..29 * SECTOR_SIZE]);
        // Base stayed frozen throughout.
        kassert!(base.write_log().is_empty());
        Ok(())
    }
);

crate::ktest!(
    fn blk_write_refuses_protected_store_and_base() {
        use crate::shell::Captured;
        use crate::{kassert, kassert_eq};

        let dev = virtio_blk::device(0).ok_or("no bound virtio-blk device 0")?;
        kassert_eq!(devices().first().ok_or("registry 0")?.addr.pci, dev.addr);
        let was_protected = is_write_protected(0);
        let writes_before = dev.io_counts().1;

        set_write_protected(0, true);
        let mut console = Captured::default();
        let history = lumen_shell::History::new(0);
        let args = vec![String::from("write"), String::from("0"), String::from("0"), String::from("aa")];
        command(&mut Ctx::new(&mut console, false, &history), &args);
        set_write_protected(0, was_protected);

        kassert!(console.text.contains("protected by the snapshot store"));
        kassert_eq!(dev.io_counts().1, writes_before);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
impl RegisteredBlock for lumen_bcache::MemBlockDevice {
    fn is_failed(&self) -> bool {
        false
    }
}
crate::ktest!(
    fn partition_bounds_offset_and_read_only() {
        use crate::{kassert, kassert_eq};
        let parent = Arc::new(lumen_bcache::MemBlockDevice::new(512, 64));
        parent.seed(12 * 512, &[0x7a; 512]);
        let p = PartitionDevice { parent: parent.clone(), start: 10, len: 3 };
        kassert_eq!(p.info().sector_count, 3);
        kassert!(!p.is_failed());
        let mut buf = [0; 512];
        p.read_sectors(2, &mut buf).map_err(|_| "last LBA")?;
        kassert_eq!(buf, [0x7a; 512]);
        for (lba, len) in [(3, 512), (2, 1024), (u64::MAX - 1, 1024)] {
            kassert_eq!(p.read_sectors(lba, &mut vec![0; len]), Err(BlockError::OutOfRange));
            kassert_eq!(p.write_sectors(lba, &vec![0; len]), Err(BlockError::OutOfRange));
        }
        p.write_sectors(1, &[0x42; 512]).map_err(|_| "offset write")?;
        parent.read_sectors(11, &mut buf).map_err(|_| "parent read")?;
        kassert_eq!(buf, [0x42; 512]);
        p.flush().map_err(|_| "flush")?;
        kassert_eq!(&parent.durable_snapshot()[11 * 512..12 * 512], &buf);
        let ro = PartitionDevice {
            parent: Arc::new(lumen_bcache::MemBlockDevice::with_options(512, 64, true, true)),
            start: 10,
            len: 3,
        };
        kassert!(ro.info().read_only);
        kassert_eq!(ro.write_sectors(0, &buf), Err(BlockError::ReadOnly));
        Ok(())
    }
);
crate::ktest!(
    fn registry_ids_follow_bringup_without_reusing_slots() {
        let before = devices().len();
        // Only this test's appended tail is removed, even on an assertion failure.
        struct Cleanup(usize);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                loop {
                    let old = {
                        let mut r = REGISTRY.lock();
                        if r.len() > self.0 { r.pop() } else { None }
                    };
                    if old.is_none() {
                        break;
                    }
                    drop(old);
                }
            }
        }
        let _cleanup = Cleanup(before);
        let addr = BlkAddr { pci: PciAddr::new(0, 0x80, 31, 7).ok_or("addr")?, namespace: 0, partition: 0 };
        let dev = Arc::new(lumen_bcache::MemBlockDevice::new(512, 64));
        let id = register(BlkKind::Virtio, addr, dev).map_err(|_| "register")?;
        crate::kassert_eq!(id, before);
        crate::kassert_eq!(devices().len(), before + 1);
        crate::kassert!(device(id).is_some());
        // Simulate the GPT-parent cache decision on the one unmounted fake entry.
        let old = { REGISTRY.lock()[id].cache.take() };
        crate::kassert!(!is_write_protected(id)); // Only the explicit parent guard refuses it.
        let dev = device(id).ok_or("fake device")?;
        let mut console = crate::shell::Captured::default();
        let history = lumen_shell::History::new(0);
        command(
            &mut Ctx::new(&mut console, false, &history),
            &[String::from("write"), format!("{id}"), String::from("0"), String::from("aa")],
        );
        let mut bytes = [0; 512];
        dev.read_sectors(0, &mut bytes).map_err(|_| "fake read")?;
        let replaced = { core::mem::replace(&mut REGISTRY.lock()[id].cache, old) };
        drop(replaced);
        crate::kassert!(console.text.contains("is a GPT parent and is protected"));
        crate::kassert_eq!(bytes, [0; 512]);
        crate::kassert!(devices().last().is_some_and(|e| e.id == id && e.mountable()));
        let next = register(
            BlkKind::Virtio,
            BlkAddr { namespace: 1, ..addr },
            Arc::new(lumen_bcache::MemBlockDevice::new(512, 2)),
        )
        .map_err(|_| "second register")?;
        crate::kassert_eq!(next, id + 1);
        crate::kassert_eq!(devices()[id].id, id);
        Ok(())
    }
);

#[cfg(feature = "ktest")]
struct ScanDevice {
    sectors: u64,
    reads: core::sync::atomic::AtomicUsize,
}
#[cfg(feature = "ktest")]
impl BlockDevice for ScanDevice {
    fn info(&self) -> BlockInfo {
        BlockInfo { sector_size: 512, sector_count: self.sectors, read_only: false, flush_supported: true }
    }
    fn read_sectors(&self, _: u64, _: &mut [u8]) -> Result<(), BlockError> {
        self.reads.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Err(BlockError::OutOfRange)
    }
    fn write_sectors(&self, _: u64, _: &[u8]) -> Result<(), BlockError> {
        Err(BlockError::ReadOnly)
    }
    fn flush(&self) -> Result<(), BlockError> {
        Ok(())
    }
}
#[cfg(feature = "ktest")]
impl RegisteredBlock for ScanDevice {
    fn is_failed(&self) -> bool {
        true
    }
}
crate::ktest!(
    fn partition_forwards_failed_parent() {
        let parent = Arc::new(ScanDevice { sectors: 64, reads: core::sync::atomic::AtomicUsize::new(0) });
        let p = PartitionDevice { parent, start: 10, len: 3 };
        crate::kassert!(p.is_failed());
        crate::kassert_eq!(p.info().sector_count, 3);
        Ok(())
    }
);
crate::ktest!(
    fn registry_scan_io_is_protected_and_tiny_disks_skip_scan() {
        for sectors in [1, 2, 64] {
            let dev = Arc::new(ScanDevice { sectors, reads: core::sync::atomic::AtomicUsize::new(0) });
            let addr = BlkAddr { pci: PciAddr::new(0, 0x80, 31, 4).ok_or("addr")?, namespace: 0, partition: 0 };
            let id = register(BlkKind::Virtio, addr, dev.clone()).map_err(|_| "register")?;
            let mut console = crate::shell::Captured::default();
            if sectors >= 3 {
                let history = lumen_shell::History::new(0);
                command(
                    &mut Ctx::new(&mut console, false, &history),
                    &[String::from("write"), format!("{id}"), String::from("0"), String::from("aa")],
                );
            }
            let entry = { REGISTRY.lock().pop().ok_or("entry")? };
            if sectors >= 3 {
                crate::kassert!(
                    console
                        .text
                        .contains(&format!("blk write: blk{id} was unreadable at registration and is protected"))
                );
            }
            crate::kassert_eq!(entry.id, id);
            crate::kassert_eq!(entry.mountable(), sectors < 3);
            crate::kassert_eq!(dev.reads.load(core::sync::atomic::Ordering::Relaxed), usize::from(sectors >= 3));
        }
        Ok(())
    }
);

crate::ktest!(
    fn registry_rejected_gpt_uses_whole_disk() {
        let before = devices().len();
        let dev = Arc::new(lumen_bcache::MemBlockDevice::new(512, 64));
        dev.seed(510, &[0x55, 0xaa]);
        dev.seed(450, &[0xee]);
        let addr = BlkAddr { pci: PciAddr::new(0, 0x80, 31, 4).ok_or("addr")?, namespace: 0, partition: 0 };
        let id = register(BlkKind::Virtio, addr, dev).map_err(|_| "register")?;
        let count = devices().len();
        let entry = { REGISTRY.lock().pop().ok_or("entry")? };
        crate::kassert_eq!(count, before + 1); // No partition children.
        crate::kassert_eq!(entry.id, id);
        crate::kassert_eq!(entry.kind, BlkKind::Virtio);
        crate::kassert!(entry.mountable());
        Ok(())
    }
);
