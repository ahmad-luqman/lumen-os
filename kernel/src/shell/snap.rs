//! `snap` and `undo` shell commands (M11 N1 #655, N2 #658).
//!
//! - `snap [label]`: take a volume snapshot and print its id;
//! - `snap status`: store size and use, layer count, open layer, and clean mark;
//! - `snap list`: `ID, STATE, PARENT, BLOCKS, TIME, LABEL`;
//! - `snap commit`: fold every layer into the base volume;
//! - `undo [all | <N>]`: live volume rollback to snapshot `N` (or latest / first).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;

use log::info;
use lumen_snap::{BLOCK_SIZE, CommitReport, SnapError, UndoTarget};
use lumen_vfs::FileSystem;

use super::Ctx;
use crate::blk::SnapDevice;
use crate::time;
use crate::vfs::ext4::{CloseWritableError, Ext4FileSystem, LiveUndoError, LiveUndoReport, RefuseReason};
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

/// Perform a live `undo` on `(fs, snap)` (M11 N2, #658).
pub(crate) fn live_undo_on(
    fs: &Ext4FileSystem,
    snap: &SnapDevice,
    target: UndoTarget,
) -> Result<LiveUndoReport, String> {
    let report = fs.live_undo(snap, target).map_err(|e| match e {
        LiveUndoError::Refused(RefuseReason::ReadOnly) => String::from("volume is read-only (EROFS)"),
        LiveUndoError::Refused(RefuseReason::NoMem) => String::from("out of memory (ENOMEM)"),
        LiveUndoError::Refused(RefuseReason::Busy) => String::from("volume busy (EBUSY)"),
        LiveUndoError::Refused(RefuseReason::NoSnapshots) => String::from("no snapshots"),
        LiveUndoError::Refused(RefuseReason::NotFound) => String::from("snapshot not found"),
        LiveUndoError::Refused(RefuseReason::RecoveryJournal) => {
            String::from("volume has an active recovery journal (EROFS)")
        }
        LiveUndoError::Refused(RefuseReason::Gate(err)) => format!("close gate failed: {err:?}"),
        LiveUndoError::Refused(RefuseReason::Snap(err)) => format!("snapshot store error: {err}"),
        LiveUndoError::Frozen { step, target, cause } => {
            if snap.undo_pending().is_some() {
                String::from("undo committed; it completes at the next boot")
            } else {
                match step.durable() {
                    Some(true) => format!(
                        "undo to {target} is done on disk; refreshing memory failed at {step} ({cause:?}); \
                         read-only until reboot"
                    ),
                    None => format!(
                        "undo failed at {step} ({cause:?}); the undo may complete at the next boot; \
                         volume read-only until reboot"
                    ),
                    Some(false) => format!("undo failed at {step} ({cause:?}); volume read-only until reboot"),
                }
            }
        }
    })?;
    info!(
        target: "snap",
        "undo to snapshot {}: dropped {} layer(s), {} blocks; {} stale inode(s)",
        report.snap.target_id, report.snap.dropped_layers, report.snap.freed_blocks, report.stale_inodes
    );
    Ok(report)
}

/// Perform a live `undo` on the root ext4 volume (M11 N2, #658).
pub fn live_undo(target: UndoTarget) -> Result<LiveUndoReport, String> {
    let (fs, snap) = root_snap().map_err(String::from)?;
    live_undo_on(&fs, &snap, target)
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

/// `undo [all | <id>]` shell command handler (M11 N2 live undo, #658).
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
    match live_undo(target) {
        Ok(report) => {
            let _ = writeln!(
                ctx.out,
                "undo: restored snapshot {} (dropped {} layer(s), {} blocks; {} stale inode(s))",
                report.snap.target_id, report.snap.dropped_layers, report.snap.freed_blocks, report.stale_inodes
            );
        }
        Err(why) => ctx.fail(format_args!("undo: {why}")),
    }
}

#[cfg(feature = "ktest")]
crate::ktest!(
    fn snap_engine_io_errors_trip_device_latch_and_store_full_allows_undo() {
        use crate::sync::SleepMutex;
        use crate::vfs::ext4::TripCause;
        use crate::vfs::ext4::ktest_util::{prepare_store_full_fixtures, snap_ext4, trip_store_full};
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, BlockError};
        use lumen_vfs::{DevId, VfsError};

        let assert_device_tripped = |fs: &Ext4FileSystem| -> Result<(), &'static str> {
            kassert!(fs.read_only());
            kassert_eq!(fs.trip_cause(), Some(TripCause::Device));
            kassert_eq!(
                fs.root_inode().create(b"after-trip", lumen_vfs::NewInode::root(0o644)).err(),
                Some(VfsError::RoFs)
            );
            Ok(())
        };

        // 1. take_snapshot_on store I/O error trips Device latch.
        {
            let s = snap_ext4(230, 64, 64, 230, false)?;
            s.fs.sync().map_err(|_| "sync 1")?;
            s.store.inject_write_error(BlockError::Io);
            let err = take_snapshot_on(&s.fs, &s.snap, "s1").err().ok_or("snap should fail")?;
            kassert!(err.contains("block I/O error"));
            assert_device_tripped(&s.fs)?;
        }

        // 2. commit_snapshots_on store I/O error trips Device latch.
        {
            let s = snap_ext4(231, 64, 64, 231, false)?;
            take_snapshot_on(&s.fs, &s.snap, "s1").map_err(|_| "s1")?;
            let f = s.root.create(b"cfile", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create")?;
            f.write_at(0, b"commit-io").map_err(|_| "write")?;
            s.fs.sync().map_err(|_| "sync 2")?;
            s.store.inject_write_error(BlockError::Io);
            let err = commit_snapshots_on(&s.fs, &s.snap).err().ok_or("commit should fail")?;
            kassert!(err.contains("block I/O error"));
            assert_device_tripped(&s.fs)?;
        }

        // 3. live_undo_on store I/O error trips Device latch, and FROZEN refuses a second undo.
        {
            let s = snap_ext4(232, 64, 64, 232, false)?;
            take_snapshot_on(&s.fs, &s.snap, "s1").map_err(|_| "s1")?;
            s.fs.sync().map_err(|_| "sync 3")?;
            s.store.inject_write_error(BlockError::Io);
            let err = live_undo_on(&s.fs, &s.snap, UndoTarget::Latest).err().ok_or("undo should fail")?;
            kassert!(err.contains("Io") || err.contains("read-only"));
            assert_device_tripped(&s.fs)?;
            let frozen_err = live_undo_on(&s.fs, &s.snap, UndoTarget::Latest).err().ok_or("FROZEN must refuse undo")?;
            kassert!(frozen_err.contains("EROFS"));
        }

        // 4. prepare_clean_shutdown_on (`mark_clean`) store I/O error trips Device latch.
        {
            let s = snap_ext4(233, 64, 64, 233, false)?;
            take_snapshot_on(&s.fs, &s.snap, "s1").map_err(|_| "s1")?;
            let f = s.root.create(b"mfile", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create")?;
            f.write_at(0, b"mark-clean-io").map_err(|_| "write")?;
            s.fs.sync().map_err(|_| "sync 4")?;
            s.store.inject_write_error(BlockError::Io);
            kassert!(crate::power::prepare_clean_shutdown_on(&s.fs, &s.snap).is_none());
            assert_device_tripped(&s.fs)?;
        }

        // 5. mount_ext4_with_outcome (`clear_clean_if_set`) store I/O error trips Device latch.
        {
            let s = snap_ext4(234, 64, 64, 234, false)?;
            take_snapshot_on(&s.fs, &s.snap, "s1").map_err(|_| "s1")?;
            s.fs.sync().map_err(|_| "sync 5")?;
            s.snap.mark_clean().map_err(|_| "mark_clean")?;
            let base = s.base;
            let store = s.store;
            drop(s.root);
            drop(s.fs);
            drop(s.snap);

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

        // 6. StoreFull latch trip STILL permits `live_undo_on` and resets the latch so
        //    writes work again afterward.
        {
            let s = snap_ext4(236, 12, 4, 236, false)?;
            let fixtures = prepare_store_full_fixtures(&s.fs, 12)?;
            take_snapshot_on(&s.fs, &s.snap, "s1").map_err(|_| "s1")?;

            trip_store_full(&s.fs, &s.snap, &fixtures, 12)?;

            let rep = live_undo_on(&s.fs, &s.snap, UndoTarget::Latest).map_err(|_| "live undo from StoreFull")?;
            kassert_eq!(rep.snap.target_id, 1);
            kassert_eq!(rep.snap.dropped_layers, 0);
            kassert_eq!(rep.snap.freed_blocks, 12);
            kassert_eq!(s.snap.undo_pending(), None);
            kassert_eq!(s.fs.trip_cause(), None);
            kassert!(!s.fs.read_only());
            kassert!(!s.fs.errored());
            let after =
                s.root.create(b"after-reset", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create after reset")?;
            kassert_eq!(after.write_at(0, b"ok"), Ok(2));
            s.fs.sync().map_err(|_| "sync after reset")?;
        }
        Ok(())
    }
);

#[cfg(feature = "ktest")]
crate::ktest!(
    fn snap_step5_failure_recovers_via_boot_attach_undone() {
        use crate::sync::SleepMutex;
        use crate::vfs::ext4::TripCause;
        use crate::vfs::ext4::ktest_util::FaultBlockDevice;
        use crate::{kassert, kassert_eq};
        use lumen_bcache::{BlockCache, BlockDevice, MemBlockDevice};
        use lumen_vfs::{DevId, VfsError};

        // Item 6: fail the step-5 final table write AFTER step 4's commit table
        // is durable -> shell reports "undo committed; it completes at the next boot"
        // and volume freezes; boot-attach recovery completes the undo, emits the
        // boot-recovery log line, and restores snapshot 1's bytes.
        let img = crate::vfs::build_minimal_ext4_image_blocks(256);
        let base = Arc::new(MemBlockDevice::new(512, (img.len() / 512) as u64));
        base.seed(0, &img);
        let store_blocks = 1 + 2 * lumen_snap::TABLE_BLOCKS + 64;
        let raw_store = Arc::new(MemBlockDevice::new(512, store_blocks * lumen_snap::SECTORS_PER_BLOCK));
        lumen_snap::format_store(&*raw_store, [0x7b; 16], 0).map_err(|_| "format store")?;
        let fault_store = Arc::new(FaultBlockDevice::new(raw_store as Arc<dyn BlockDevice>));

        let (snap, fs, root) = crate::vfs::ext4::ktest_util::snap_ext4_on(
            base.clone() as Arc<dyn BlockDevice>,
            fault_store.clone() as Arc<dyn BlockDevice>,
            64,
            |c| Arc::new(SleepMutex::new(c)),
            486,
            false,
        )?;

        let keep = root.create(b"keep", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create keep")?;
        keep.write_at(0, b"before-step5").map_err(|_| "write keep")?;
        take_snapshot_on(&fs, &snap, "s1").map_err(|_| "snap 1")?;

        keep.write_at(0, b"after-s1").map_err(|_| "mutate keep 1")?;
        let post = root.create(b"post", lumen_vfs::NewInode::root(0o644)).map_err(|_| "create post")?;
        post.write_at(0, b"post-bytes").map_err(|_| "write post")?;
        take_snapshot_on(&fs, &snap, "s2").map_err(|_| "snap 2")?;

        keep.write_at(0, b"after-s2").map_err(|_| "mutate keep 2")?;
        fs.sync().map_err(|_| "sync")?;

        // Write 1 = step 4 commit table (succeeds & flushes); Write 2 = step 5 final table (fails).
        fault_store.fail_write_on(2);
        let err = live_undo_on(&fs, &snap, UndoTarget::Id(1)).err().ok_or("step 5 must fail")?;
        fault_store.clear();

        kassert_eq!(err, "undo committed; it completes at the next boot");
        kassert_eq!(snap.undo_pending(), Some(1));
        kassert!(fs.errored());
        kassert!(fs.read_only());
        kassert_eq!(fs.trip_cause(), Some(TripCause::Device));

        drop(post);
        drop(keep);
        drop(root);
        drop(fs);
        drop(snap);

        // Simulate reboot: reopen through the boot recovery + log path.
        let (snap2, report) = crate::vfs::open_and_log_snap_recovery_for_ktest(
            0,
            base as Arc<dyn BlockDevice>,
            1,
            fault_store as Arc<dyn BlockDevice>,
        )
        .map_err(|_| "boot recovery")?;
        kassert_eq!(report, lumen_snap::RecoveryReport::Undone { target_id: 1, dropped_layers: 1 });
        kassert_eq!(
            crate::desktop::logged("INFO  snap: boot recovery completed undo to snapshot 1 (dropped 1 layer(s))")?,
            1
        );

        let bcache2 = Arc::new(SleepMutex::new(
            BlockCache::new(snap2.clone() as Arc<dyn BlockDevice>, 64).map_err(|_| "bcache2")?,
        ));
        let fs2 = Ext4FileSystem::mount_with_snap(bcache2, DevId::makedev(0, 487), false, Some(snap2))
            .map_err(|_| "remount")?;
        kassert!(!fs2.read_only());
        let root2 = fs2.root_inode();
        let keep2 = root2.lookup(b"keep").map_err(|_| "lookup keep")?;
        let mut buf = [0u8; 32];
        let n = keep2.read_at(0, &mut buf).map_err(|_| "read keep")?;
        kassert_eq!(&buf[..n], b"before-step5");
        kassert_eq!(root2.lookup(b"post").err(), Some(VfsError::NoEnt));
        Ok(())
    }
);
