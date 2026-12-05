//! `snap` and `undo` shell commands (M11 N1, #655).
//!
//! - `snap [label]`: take a volume snapshot and print its id;
//! - `snap status`: store size and use, layer count, open layer, and clean mark;
//! - `snap list`: `ID, STATE, PARENT, BLOCKS, TIME, LABEL`;
//! - `snap commit`: fold every layer into the base volume;
//! - `undo [all | <N>]`: record N1 next-boot undo and set volume read-only.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;

use log::{info, warn};
use lumen_snap::{BLOCK_SIZE, CommitReport, SnapError, UndoTarget};
use lumen_vfs::{FileSystem, VfsError};

use super::Ctx;
use crate::blk::SnapDevice;
use crate::time;
use crate::vfs::ext4::{CloseWritableError, Ext4FileSystem, TripCause};
use crate::vfs::snap_gate::GateClosed;

pub(super) const SNAP_USAGE: &str = "usage: snap [label | status | list | commit]";
pub(super) const UNDO_USAGE: &str = "usage: undo [all | <id>]";

fn root_snap() -> Result<(Arc<Ext4FileSystem>, Arc<SnapDevice>), &'static str> {
    let fs = crate::vfs::root_ext4().ok_or("no ext4 root filesystem mounted")?;
    let snap = fs.snap_device().cloned().ok_or("no snapshot store attached")?;
    Ok((fs, snap))
}

fn closed_writable(
    fs: &Ext4FileSystem,
    snap: &SnapDevice,
    precheck: impl FnOnce(&SnapDevice) -> Result<(), String>,
) -> Result<GateClosed, String> {
    if fs.read_only() || snap.undo_pending().is_some() {
        return Err(String::from("volume is read-only (EROFS)"));
    }
    precheck(snap)?;
    fs.close_gate_and_sync_writable().map_err(|e| match e {
        CloseWritableError::ReadOnly => String::from("volume is read-only (EROFS)"),
        CloseWritableError::GateOrSync(err) => format!("close gate/sync failed: {err:?}"),
        CloseWritableError::ErroredDuringSync => String::from("volume errored during sync (EROFS)"),
    })
}

fn format_store_id(id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in id {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Take a snapshot of `(fs, snap)`, returning the new snapshot id.
pub(crate) fn take_snapshot_on(fs: &Ext4FileSystem, snap: &SnapDevice, label: &str) -> Result<u32, String> {
    // Dropping `_closed` reopens the snap gate on every exit path.
    let _closed = closed_writable(fs, snap, |snap| {
        snap.can_take_snapshot().map_err(|e| match e {
            SnapError::TooManyLayers => String::from("too many snapshots (ENOSPC: limit 64)"),
            SnapError::StoreFull => String::from("snapshot store >90% full (ENOSPC)"),
            SnapError::ReadOnly => String::from("volume is read-only (EROFS)"),
            other => format!("{other}"),
        })
    })?;

    if !snap.has_layers()
        && let Err(e) = fs.update_base_marker(Some(snap.store_id()))
    {
        fs.trip_device("snap");
        return Err(format!("failed to mark base superblock: {e:?}"));
    }
    let (sec, _) = time::realtime_sec_nsec();
    let id = match snap.take_snapshot(label, sec as i64) {
        Ok(id) => id,
        Err(e) => {
            fs.trip_if_snap_io("snap", &e);
            return Err(format!("{e}"));
        }
    };
    drop(_closed);

    let shown = if label.is_empty() { "-" } else { label };
    info!(target: "snap", "snapshot {id} taken (label {shown})");
    Ok(id)
}

/// Take a snapshot of the root ext4 volume, returning the new snapshot id.
pub fn take_snapshot(label: &str) -> Result<u32, String> {
    let (fs, snap) = root_snap().map_err(String::from)?;
    take_snapshot_on(&fs, &snap, label)
}

/// Fold every snapshot layer on `(fs, snap)` into the base volume.
pub(crate) fn commit_snapshots_on(fs: &Ext4FileSystem, snap: &SnapDevice) -> Result<CommitReport, String> {
    // Dropping `_closed` reopens the snap gate on every exit path.
    let _closed = closed_writable(fs, snap, |_| Ok(()))?;
    if !snap.has_layers() {
        return Ok(CommitReport { layers: 0, blocks: 0 });
    }
    let report = match snap.commit_layers() {
        Ok(report) => report,
        Err(e) => {
            fs.trip_if_snap_io("snap commit", &e);
            return Err(format!("{e}"));
        }
    };
    if let Err(e) = fs.update_base_marker(None) {
        fs.trip_device("snap commit");
        return Err(format!(
            "committed {} layer(s); clearing the base marker failed ({e:?}); volume read-only until reboot",
            report.layers
        ));
    }
    drop(_closed);

    info!(target: "snap", "committed {} layer(s), {} blocks", report.layers, report.blocks);
    Ok(report)
}

/// Fold every snapshot layer into the base volume.
pub fn commit_snapshots() -> Result<CommitReport, String> {
    let (fs, snap) = root_snap().map_err(String::from)?;
    commit_snapshots_on(&fs, &snap)
}

/// Schedule an N1 next-boot undo on `(fs, snap)` and set the volume read-only until reboot.
pub(crate) fn schedule_undo_on(fs: &Ext4FileSystem, snap: &SnapDevice, target: UndoTarget) -> Result<u32, String> {
    if snap.undo_pending().is_some() {
        return Err(String::from("undo already pending (EROFS)"));
    }
    // A FROZEN/TRIPPED volume refuses undo unless the cause was StoreFull.
    if fs.read_only() && fs.trip_cause() != Some(TripCause::StoreFull) {
        return Err(String::from("volume is read-only (EROFS)"));
    }
    // Dropping `_closed` reopens the snap gate on every exit path.
    let _closed = fs.gate().close().map_err(|e: VfsError| format!("close gate failed: {e:?}"))?;
    if let Err(e) = fs.write_protect_shared_mappings() {
        warn!(target: "snap", "undo: write-protect shared mappings failed: {e:?}");
    }
    if !fs.read_only()
        && let Err(e) = fs.sync_for_closed_gate()
    {
        warn!(target: "snap", "undo: sync before scheduling undo failed: {e:?}");
    }
    let target_id = match snap.schedule_undo(target) {
        Ok(id) => id,
        Err(e) => {
            fs.trip_if_snap_io("undo", &e);
            return Err(match e {
                SnapError::ReadOnly => String::from("volume is read-only (EROFS)"),
                other => format!("{other}"),
            });
        }
    };
    fs.set_undo_readonly();
    drop(_closed);

    info!(target: "snap", "undo to snapshot {target_id} takes effect at the next boot");
    Ok(target_id)
}

/// Schedule an N1 next-boot undo and set the volume read-only until reboot.
pub fn schedule_undo(target: UndoTarget) -> Result<u32, String> {
    let (fs, snap) = root_snap().map_err(String::from)?;
    schedule_undo_on(&fs, &snap, target)
}

/// `snap [label | status | list | commit]` shell command handler.
pub fn snap_command(ctx: &mut Ctx<'_>, args: &[String]) {
    match args {
        [sub] if sub == "status" || sub == "list" => {
            let (_fs, snap) = match root_snap() {
                Ok(pair) => pair,
                Err(why) => return ctx.fail(format_args!("snap {sub}: {why}")),
            };
            if sub == "status" {
                let st = snap.status();
                let total_mib = (st.total_blocks * BLOCK_SIZE as u64) / (1024 * 1024);
                let pct = (st.used_blocks * 100).checked_div(st.pool_blocks).unwrap_or(0);
                let _ = writeln!(ctx.out, "store_id: {}", format_store_id(&st.store_id));
                let _ = writeln!(
                    ctx.out,
                    "store: {} MiB ({}/{} pool blocks used, {}%, {} free, {} audit)",
                    total_mib, st.used_blocks, st.pool_blocks, pct, st.free_blocks, st.audit_blocks
                );
                let _ = writeln!(ctx.out, "layers: {}", st.layer_count);
                if let Some(open_id) = st.open_layer_id {
                    let _ = writeln!(ctx.out, "open: layer {open_id} ({} blocks)", st.open_layer_blocks);
                } else {
                    let _ = writeln!(ctx.out, "open: none");
                }
                let _ = writeln!(ctx.out, "clean: {}", if st.clean { "yes" } else { "no" });
                let _ = writeln!(ctx.out, "base_marker: {}", if st.base_marked { "set" } else { "clear" });
                if let Some(target) = st.undo_target {
                    let _ = writeln!(ctx.out, "undo_pending: snapshot {target}");
                }
            } else {
                let layers = snap.list_layers();
                if layers.is_empty() {
                    let _ = writeln!(ctx.out, "snap: no snapshots");
                    return;
                }
                let _ = writeln!(
                    ctx.out,
                    "{:<4} {:<8} {:<10} {:>8} {:>12}  LABEL",
                    "ID", "STATE", "PARENT", "BLOCKS", "TIME"
                );
                for l in layers {
                    let label = if l.label.is_empty() { "-" } else { &l.label };
                    let _ = writeln!(
                        ctx.out,
                        "{:<4} {:<8} {:<10} {:>8} {:>12}  {}",
                        l.id,
                        l.state.as_str(),
                        l.parent,
                        l.blocks,
                        l.created_sec,
                        label
                    );
                }
            }
        }
        [sub] if sub == "commit" => match commit_snapshots() {
            Ok(CommitReport { layers: 0, .. }) => {
                let _ = writeln!(ctx.out, "snap: nothing to commit");
            }
            Ok(report) => {
                let _ = writeln!(ctx.out, "snap: committed {} layer(s), {} blocks", report.layers, report.blocks);
            }
            Err(why) => ctx.fail(format_args!("snap commit: {why}")),
        },
        [] | [_] => {
            let label = args.first().map_or("", String::as_str);
            match take_snapshot(label) {
                Ok(id) if label.is_empty() => {
                    let _ = writeln!(ctx.out, "snap: snapshot {id} taken");
                }
                Ok(id) => {
                    let _ = writeln!(ctx.out, "snap: snapshot {id} taken (label {label})");
                }
                Err(why) => ctx.fail(format_args!("snap: {why}")),
            }
        }
        _ => ctx.fail(SNAP_USAGE),
    }
}

/// `undo [all | <id>]` shell command handler (N1: takes effect at next boot).
pub fn undo_command(ctx: &mut Ctx<'_>, args: &[String]) {
    let target = match args {
        [] => UndoTarget::Latest,
        [arg] if arg == "all" => UndoTarget::First,
        [arg] => match arg.parse::<u32>() {
            Ok(n) if n > 0 => UndoTarget::Id(n),
            _ => return ctx.fail(UNDO_USAGE),
        },
        _ => return ctx.fail(UNDO_USAGE),
    };
    match schedule_undo(target) {
        Ok(id) => {
            let _ = writeln!(ctx.out, "undo: undo to snapshot {id} takes effect at the next boot");
        }
        Err(why) => ctx.fail(format_args!("undo: {why}")),
    }
}

#[cfg(feature = "ktest")]
crate::ktest!(
    fn snap_engine_io_errors_trip_device_latch_and_store_full_allows_undo() {
        use crate::sync::SleepMutex;
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, BlockError, MemBlockDevice};
        use lumen_vfs::DevId;

        struct SnapMountPair {
            fs: Arc<Ext4FileSystem>,
            snap: Arc<SnapDevice>,
            base: Arc<MemBlockDevice>,
            store: Arc<MemBlockDevice>,
        }

        let mount_pair = |pool_blocks: u64, cache_cap: usize, minor: u32| -> Result<SnapMountPair, &'static str> {
            let img = crate::vfs::build_minimal_ext4_image_blocks(256);
            let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
            base.seed(0, &img);
            let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + pool_blocks;
            let store = Arc::new(MemBlockDevice::new(512, store_blocks * lumen_snap::SECTORS_PER_BLOCK));
            lumen_snap::format_store(&*store, [minor as u8; 16], 0).map_err(|_| "format store")?;
            let (snap, _) = SnapDevice::open_and_recover(
                base.clone() as Arc<dyn BlockDevice>,
                store.clone() as Arc<dyn BlockDevice>,
            )
            .map_err(|_| "open snap")?;
            let bcache = Arc::new(SleepMutex::new(
                BlockCache::new(snap.clone() as Arc<dyn BlockDevice>, cache_cap).map_err(|_| "bcache")?,
            ));
            let fs = Ext4FileSystem::mount_with_snap(bcache, DevId::makedev(0, minor), false, Some(snap.clone()))
                .map_err(|_| "mount")?;
            Ok(SnapMountPair { fs, snap, base, store })
        };

        let assert_device_tripped = |fs: &Ext4FileSystem| -> Result<(), &'static str> {
            kassert!(fs.read_only());
            kassert_eq!(fs.trip_cause(), Some(TripCause::Device));
            kassert_eq!(fs.root_inode().create(b"after-trip", 0o644).err(), Some(VfsError::RoFs));
            Ok(())
        };

        // 1. take_snapshot_on store I/O error trips Device latch.
        {
            let SnapMountPair { fs, snap, store, .. } = mount_pair(64, 64, 230)?;
            fs.sync().map_err(|_| "sync 1")?;
            store.inject_write_error(BlockError::Io);
            let err = take_snapshot_on(&fs, &snap, "s1").err().ok_or("snap should fail")?;
            kassert!(err.contains("block I/O error"));
            assert_device_tripped(&fs)?;
        }

        // 2. commit_snapshots_on store I/O error trips Device latch.
        {
            let SnapMountPair { fs, snap, store, .. } = mount_pair(64, 64, 231)?;
            take_snapshot_on(&fs, &snap, "s1").map_err(|_| "s1")?;
            let f = fs.root_inode().create(b"cfile", 0o644).map_err(|_| "create")?;
            f.write_at(0, b"commit-io").map_err(|_| "write")?;
            fs.sync().map_err(|_| "sync 2")?;
            store.inject_write_error(BlockError::Io);
            let err = commit_snapshots_on(&fs, &snap).err().ok_or("commit should fail")?;
            kassert!(err.contains("block I/O error"));
            assert_device_tripped(&fs)?;
        }

        // 3. schedule_undo_on store I/O error trips Device latch.
        {
            let SnapMountPair { fs, snap, store, .. } = mount_pair(64, 64, 232)?;
            take_snapshot_on(&fs, &snap, "s1").map_err(|_| "s1")?;
            fs.sync().map_err(|_| "sync 3")?;
            store.inject_write_error(BlockError::Io);
            let err = schedule_undo_on(&fs, &snap, UndoTarget::Latest).err().ok_or("undo should fail")?;
            kassert!(err.contains("block I/O error"));
            assert_device_tripped(&fs)?;
        }

        // 4. prepare_clean_shutdown_on (`mark_clean`) store I/O error trips Device latch.
        {
            let SnapMountPair { fs, snap, store, .. } = mount_pair(64, 64, 233)?;
            take_snapshot_on(&fs, &snap, "s1").map_err(|_| "s1")?;
            let f = fs.root_inode().create(b"mfile", 0o644).map_err(|_| "create")?;
            f.write_at(0, b"mark-clean-io").map_err(|_| "write")?;
            fs.sync().map_err(|_| "sync 4")?;
            store.inject_write_error(BlockError::Io);
            kassert!(crate::power::prepare_clean_shutdown_on(&fs, &snap).is_none());
            assert_device_tripped(&fs)?;
        }

        // 5. mount_ext4_with_outcome (`clear_clean_if_set`) store I/O error trips Device latch.
        {
            let SnapMountPair { fs, snap, base, store } = mount_pair(64, 64, 234)?;
            take_snapshot_on(&fs, &snap, "s1").map_err(|_| "s1")?;
            fs.sync().map_err(|_| "sync 5")?;
            snap.mark_clean().map_err(|_| "mark_clean")?;
            drop(fs);
            drop(snap);

            let (snap2, rep) =
                SnapDevice::open_and_recover(base as Arc<dyn BlockDevice>, store.clone() as Arc<dyn BlockDevice>)
                    .map_err(|_| "reopen clean")?;
            kassert_eq!(rep, lumen_snap::RecoveryReport::Clean);
            let bcache2 = Arc::new(SleepMutex::new(
                BlockCache::new(snap2.clone() as Arc<dyn BlockDevice>, 64).map_err(|_| "bcache2")?,
            ));
            let outcome = crate::vfs::AttachOutcome { snap: Some(snap2), force_ro: false, protect_base: true };
            store.inject_write_error(BlockError::Io);
            let fs2 = crate::vfs::mount_ext4_with_outcome(0, bcache2, DevId::makedev(0, 235), &outcome)
                .map_err(|_| "remount")?;
            assert_device_tripped(&fs2)?;
        }

        // 6. StoreFull latch trip STILL permits `schedule_undo_on` (kills dropping
        //    `&& fs.trip_cause() != Some(TripCause::StoreFull)`).
        {
            let SnapMountPair { fs, snap, .. } = mount_pair(2, 4, 236)?;
            take_snapshot_on(&fs, &snap, "s1").map_err(|_| "s1")?;
            let root = fs.root_inode();
            for i in 0..32u32 {
                let name = alloc::format!("sf{i}");
                if root.create(name.as_bytes(), 0o644).is_err() {
                    break;
                }
            }
            let _ = fs.sync();
            kassert_eq!(fs.trip_cause(), Some(TripCause::StoreFull));
            kassert!(fs.read_only());
            kassert_eq!(schedule_undo_on(&fs, &snap, UndoTarget::Latest), Ok(1));
            kassert_eq!(snap.undo_pending(), Some(1));
        }
        Ok(())
    }
);
