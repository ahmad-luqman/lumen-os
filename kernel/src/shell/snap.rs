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

use log::info;
use lumen_snap::{BLOCK_SIZE, CommitReport, SnapError, UndoTarget};
use lumen_vfs::{FileSystem, VfsError};

use super::Ctx;
use crate::blk::SnapDevice;
use crate::time;
use crate::vfs::ext4::{Ext4FileSystem, TripCause};
use crate::vfs::snap_gate::GateClosed;

pub(super) const SNAP_USAGE: &str = "usage: snap [label | status | list | commit]";
pub(super) const UNDO_USAGE: &str = "usage: undo [all | <id>]";

fn root_snap() -> Result<(Arc<Ext4FileSystem>, Arc<SnapDevice>), &'static str> {
    let fs = crate::vfs::root_ext4().ok_or("no ext4 root filesystem mounted")?;
    let snap = fs.snap_device().cloned().ok_or("no snapshot store attached")?;
    Ok((fs, snap))
}

fn closed_writable_root(
    precheck: impl FnOnce(&SnapDevice) -> Result<(), String>,
) -> Result<(Arc<Ext4FileSystem>, Arc<SnapDevice>, GateClosed), String> {
    let (fs, snap) = root_snap().map_err(String::from)?;
    if fs.read_only() || snap.undo_pending().is_some() {
        return Err(String::from("volume is read-only (EROFS)"));
    }
    precheck(&snap)?;
    let closed = fs.close_gate_and_sync().map_err(|e| format!("close gate/sync failed: {e:?}"))?;
    if fs.read_only() {
        return Err(String::from("volume errored during sync (EROFS)"));
    }
    Ok((fs, snap, closed))
}

fn format_store_id(id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in id {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Take a snapshot of the root ext4 volume, returning the new snapshot id.
pub fn take_snapshot(label: &str) -> Result<u32, String> {
    let (fs, snap, closed) = closed_writable_root(|snap| {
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
        drop(closed);
        return Err(format!("failed to mark base superblock: {e:?}"));
    }
    let (sec, _) = time::realtime_sec_nsec();
    let id = match snap.take_snapshot(label, sec as i64) {
        Ok(id) => id,
        Err(e) => {
            if matches!(e, SnapError::Io(_)) {
                fs.trip_device("snap");
            }
            drop(closed);
            return Err(format!("{e}"));
        }
    };
    drop(closed);

    let shown = if label.is_empty() { "-" } else { label };
    info!(target: "snap", "snapshot {id} taken (label {shown})");
    Ok(id)
}

/// Fold every snapshot layer into the base volume.
pub fn commit_snapshots() -> Result<CommitReport, String> {
    let (fs, snap, closed) = closed_writable_root(|_| Ok(()))?;
    if !snap.has_layers() {
        drop(closed);
        return Ok(CommitReport { layers: 0, blocks: 0 });
    }
    let report = match snap.commit_layers() {
        Ok(report) => report,
        Err(e) => {
            if matches!(e, SnapError::Io(_)) {
                fs.trip_device("snap commit");
            }
            drop(closed);
            return Err(format!("{e}"));
        }
    };
    if let Err(e) = fs.update_base_marker(None) {
        fs.trip_device("snap commit");
        drop(closed);
        return Err(format!("failed to clear base marker: {e:?}"));
    }
    drop(closed);

    info!(target: "snap", "committed {} layer(s), {} blocks", report.layers, report.blocks);
    Ok(report)
}

/// Schedule an N1 next-boot undo and set the volume read-only until reboot.
pub fn schedule_undo(target: UndoTarget) -> Result<u32, String> {
    let (fs, snap) = root_snap().map_err(String::from)?;
    if snap.undo_pending().is_some() {
        return Err(String::from("undo already pending (EROFS)"));
    }
    // A FROZEN/TRIPPED volume refuses undo unless the cause was StoreFull.
    if fs.read_only() && fs.trip_cause() != Some(TripCause::StoreFull) {
        return Err(String::from("volume is read-only (EROFS)"));
    }
    let closed = fs.gate().close().map_err(|e: VfsError| format!("close gate failed: {e:?}"))?;
    let _ = fs.write_protect_shared_mappings();
    if !fs.read_only() {
        let _ = fs.sync_for_closed_gate();
    }
    let target_id = match snap.schedule_undo(target) {
        Ok(id) => id,
        Err(e) => {
            if matches!(e, SnapError::Io(_)) {
                fs.trip_device("undo");
            }
            drop(closed);
            return Err(match e {
                SnapError::ReadOnly => String::from("volume is read-only (EROFS)"),
                other => format!("{other}"),
            });
        }
    };
    fs.set_undo_readonly();
    drop(closed);

    info!(target: "snap", "undo to snapshot {target_id} takes effect at the next boot");
    Ok(target_id)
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
