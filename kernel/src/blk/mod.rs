//! Block device subsystem: `virtio-blk` driver, [`lumen_bcache`] cache registry,
//! and the `blk` shell command.

pub mod snap;
mod virtio_blk;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, Ordering};

use lumen_bcache::{BlockDevice, SECTOR_SIZE};
use lumen_shell::pipe::{self, Align, Column, Kind, Value};

use crate::shell::{Ctx, sysinfo, write_in_chunks};

pub use snap::SnapDevice;
#[allow(unused_imports, reason = "public block subsystem API for VFS (#253)")]
pub use virtio_blk::{BlkEntry, MAX_BLK_DEVICES, VirtioBlkDevice};
pub use virtio_blk::{DRIVER, device, devices, replace_cache};

/// Devices isolated from raw `blk write`: snapshot stores and any snapshotted
/// volume's base device (#655).
static WRITE_PROTECTED: [AtomicBool; MAX_BLK_DEVICES] = [const { AtomicBool::new(false) }; MAX_BLK_DEVICES];

/// Mark logical device `id` as isolated from `blk write`.
pub fn mark_write_protected(id: usize) {
    if let Some(slot) = WRITE_PROTECTED.get(id) {
        slot.store(true, Ordering::Release);
    }
}

/// Whether `blk write` must refuse logical device `id`.
pub fn is_write_protected(id: usize) -> bool {
    WRITE_PROTECTED.get(id).is_some_and(|slot| slot.load(Ordering::Acquire))
}

#[cfg(feature = "ktest")]
pub(crate) fn set_write_protected_for_test(id: usize, protected: bool) {
    if let Some(slot) = WRITE_PROTECTED.get(id) {
        slot.store(protected, Ordering::Release);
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

/// `blk`'s records table: one row per bound block device.
pub fn table() -> pipe::Table {
    const COLUMNS: [Column; 9] = [
        Column::new("id", Kind::Int, Align::Right, 2),
        Column::new("addr", Kind::Text, Align::Left, 12),
        Column::new("sectors", Kind::Int, Align::Right, 7),
        Column::new("size", Kind::Text, Align::Right, 8),
        Column::new("mode", Kind::Text, Align::Left, 4),
        Column::new("flush", Kind::Text, Align::Left, 5),
        Column::new("hits", Kind::Int, Align::Right, 4),
        Column::new("misses", Kind::Int, Align::Right, 6),
        Column::new("dirty", Kind::Int, Align::Right, 5),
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
            Value::Text(format!("{}", entry.dev.addr())),
            sysinfo::int(info.sector_count),
            Value::Text(format_size(bytes)),
            sysinfo::text(mode),
            sysinfo::text(if info.flush_supported { "yes" } else { "no" }),
            sysinfo::int(stats.hits),
            sysinfo::int(stats.misses),
            sysinfo::int(stats.dirty),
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
            let mut buf = vec![0u8; sectors * SECTOR_SIZE];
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
            if is_write_protected(id) {
                return ctx.fail(format_args!("blk write: blk{id} is protected by the snapshot store"));
            }
            let total = sectors * SECTOR_SIZE;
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
        kassert!(devices().iter().any(|e| e.id == 0 && e.stats().capacity > 0));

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

        let (snap_dev, _) = SnapDevice::open_and_recover(
            0,
            base.clone() as Arc<dyn BlockDevice>,
            1,
            store.clone() as Arc<dyn BlockDevice>,
        )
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

        let dev = device(0).ok_or("no bound virtio-blk device 0")?;
        let was_protected = is_write_protected(0);
        let writes_before = dev.io_counts().1;

        set_write_protected_for_test(0, true);
        let mut console = Captured::default();
        let history = lumen_shell::History::new(0);
        let args = vec![String::from("write"), String::from("0"), String::from("0"), String::from("aa")];
        command(&mut Ctx::new(&mut console, false, &history), &args);
        set_write_protected_for_test(0, was_protected);

        kassert!(console.text.contains("protected by the snapshot store"));
        kassert_eq!(dev.io_counts().1, writes_before);
        Ok(())
    }
);
