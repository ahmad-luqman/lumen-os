//! Rebooting and powering off (the shell's `reboot` and `shutdown`).
//!
//! - Reboot tries a full reset through port 0xCF9, then the 8042's reset
//!   pulse, then a triple fault, waiting half a second after each of the
//!   first two for the reset to take. `lumen.reboot=8042` or
//!   `lumen.reboot=triple` on the command line starts further down that
//!   list (for the tests, and for a machine whose 0xCF9 misbehaves).
//! - Power-off enters ACPI S5 (soft off): the sleep type values from the
//!   DSDT's `_S5_` package (found at boot, `acpi::PowerOff`) go into the
//!   PM1a (and PM1b) control registers, then SLP_EN. If the chipset isn't
//!   in ACPI mode yet (SCI_EN clear), the firmware is asked for it first
//!   (the FADT's SMI command).
//!
//! Both run with interrupts off on the calling CPU; the other CPUs aren't
//! stopped first (a reset or power-off takes them too). Neither syncs the
//! filesystems: the shell's `reboot` and `shutdown` do that before calling
//! them (`vfs::sync_all`, while sleeping still works; #352).

use crate::acpi::{self, PowerOff};
use crate::arch::{irq, reset};
use crate::blk::SnapDevice;
use crate::vfs::ext4::{CloseWritableError, Ext4FileSystem};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use log::{error, info, warn};
use lumen_acpi::{AcpiMode, Fadt};

/// Holds the root volume's snap gate closed across shutdown/reboot after
/// durably writing the Open layer map and `clean` mark (M11 N1, #655).
///
/// If power-off returns, dropping this guard clears `clean` durably before
/// dropping `_closed` (which reopens the gate).
pub(crate) struct CleanShutdownGuard {
    fs: Arc<Ext4FileSystem>,
    snap: Arc<SnapDevice>,
    _closed: crate::vfs::snap_gate::GateClosed,
}

impl Drop for CleanShutdownGuard {
    fn drop(&mut self) {
        // Even if clearing fails, `SnapEngine::write_sectors` clears `clean`
        // before writing any block; a store I/O error also trips the latch.
        if let Err(err) = self.snap.clear_clean_if_set() {
            warn!(target: "snap", "failed to clear clean mark after power-off returned: {err}");
            self.fs.trip_if_snap_io("clear_clean", &err);
        }
    }
}

fn log_unclean_shutdown_loss(snap: &SnapDevice, why: core::fmt::Arguments<'_>) {
    if snap.is_committing() {
        error!(target: "snap", "clean shutdown mark not written ({why}); commit will be redone at the next boot");
        return;
    }
    let st = snap.status();
    // Already clean (e.g. a hardware read-only base attached Clean): nothing will be lost.
    if st.clean {
        return;
    }
    let layer_id = st.open_layer_id.unwrap_or(0);
    error!(
        target: "snap",
        "clean shutdown mark not written ({why}); open layer {layer_id} ({} blocks) \
         will be discarded at the next boot",
        st.open_layer_blocks
    );
}

/// Close `fs`'s snap gate, sync ext4, persist the Open map, and durably set
/// `clean = true` when a healthy snapshotted volume is mounted.
pub(crate) fn prepare_clean_shutdown_on(
    fs: &Arc<Ext4FileSystem>,
    snap: &Arc<SnapDevice>,
) -> Option<CleanShutdownGuard> {
    if !snap.has_layers() || snap.undo_pending().is_some() {
        return None;
    }
    let closed = match fs.close_gate_and_sync_writable() {
        Ok(c) => c,
        Err(CloseWritableError::ReadOnly) => {
            log_unclean_shutdown_loss(snap, format_args!("volume is read-only or errored"));
            return None;
        }
        Err(CloseWritableError::GateOrSync(err)) => {
            log_unclean_shutdown_loss(snap, format_args!("close gate/sync failed: {err:?}"));
            return None;
        }
        Err(CloseWritableError::ErroredDuringSync) => {
            log_unclean_shutdown_loss(snap, format_args!("volume errored during sync"));
            return None;
        }
    };
    if let Err(err) = snap.mark_clean() {
        log_unclean_shutdown_loss(snap, format_args!("mark_clean failed: {err}"));
        fs.trip_if_snap_io("mark_clean", &err);
        return None;
    }
    Some(CleanShutdownGuard { fs: Arc::clone(fs), snap: Arc::clone(snap), _closed: closed })
}

/// Close the root volume's snap gate, sync ext4, persist the Open map, and
/// durably set `clean = true` when a healthy snapshotted root is mounted.
fn prepare_clean_shutdown() -> Option<CleanShutdownGuard> {
    let fs = crate::vfs::root_ext4()?;
    let snap = fs.snap_device()?.clone();
    prepare_clean_shutdown_on(&fs, &snap)
}

/// How long to wait for a reset method, or S5, to take effect.
const SETTLE_NS: u64 = 500_000_000;
/// How long the firmware gets to switch to ACPI mode.
const ACPI_MODE_NS: u64 = 3_000_000_000;

/// The ways to reset, in the order they are tried.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Method {
    ResetControl,
    KeyboardController,
    TripleFault,
}

/// The first method to try: `lumen.reboot=`'s (`8042` or `triple`), else
/// port 0xCF9 (also for a value it doesn't know, with a warning).
fn first_method() -> Method {
    match crate::cmdline::value("lumen.reboot") {
        None | Some("cf9") => Method::ResetControl,
        Some("8042") => Method::KeyboardController,
        Some("triple") => Method::TripleFault,
        Some(other) => {
            warn!(target: "power", "lumen.reboot={other}: not cf9, 8042 or triple; starting with 0xcf9");
            Method::ResetControl
        }
    }
}

/// Reset the machine.
pub fn reboot() -> ! {
    let first = first_method();
    // Hold `GateClosed` across reset so no write follows the clean mark (#655).
    let _clean = prepare_clean_shutdown();
    // For good: nothing below may be interrupted by a thread switch, and
    // nothing runs after a reset.
    irq::disable_for_good();
    crate::blk::nvme::shutdown_notice();
    if first <= Method::ResetControl {
        info!(target: "power", "rebooting: reset through port 0xcf9");
        reset::reset_control();
        crate::time::spin(SETTLE_NS);
        warn!(target: "power", "port 0xcf9 didn't reset the machine");
    }
    if first <= Method::KeyboardController {
        info!(target: "power", "rebooting: pulsing the 8042's reset line");
        let ready = reset::keyboard_controller();
        crate::time::spin(SETTLE_NS);
        if ready {
            warn!(target: "power", "the 8042 didn't reset the machine");
        } else {
            warn!(target: "power", "the 8042 didn't reset the machine (it never became ready for the command)");
        }
    }
    info!(target: "power", "rebooting: triple fault");
    reset::triple_fault()
}

/// What powering off takes, or why it can't be done.
pub fn power_off_plan() -> Result<&'static PowerOff, String> {
    let info = acpi::info().ok_or_else(|| String::from("ACPI wasn't usable at boot (see the boot log)"))?;
    info.power_off.as_ref().map_err(|e| format!("{e}"))
}

/// Enter ACPI S5 as `plan` says. Returns (interrupts as they were) only if
/// the machine is still on half a second later, with what it tried (also
/// logged as a warning).
pub fn power_off(plan: &PowerOff) -> String {
    let (fadt, s5) = (plan.fadt(), plan.s5());
    // Close the gate, sync, and set `clean` durably before disabling IRQs;
    // keep `_clean` alive across S5 so no write follows the mark. If S5
    // returns, `_off` drops first (re-enabling IRQs) and then `_clean`'s Drop
    // clears `clean` durably before reopening the gate (#655).
    let _clean = prepare_clean_shutdown();
    info!(
        target: "power",
        "powering off: ACPI S5, SLP_TYP {}/{} into PM1a control {:#x}{}",
        s5.a,
        s5.b,
        fadt.pm1a_control.port(),
        if fadt.pm1b_control.is_some() { " and PM1b" } else { "" }
    );
    let sci_en = {
        let _off = irq::push_off();
        if !reset::acpi_mode(fadt.pm1a_control) {
            switch_to_acpi_mode(fadt);
        }
        crate::blk::nvme::shutdown_notice();
        reset::enter_sleep(fadt.pm1a_control, fadt.pm1b_control, s5);
        crate::time::spin(SETTLE_NS);
        reset::acpi_mode(fadt.pm1a_control)
    };
    crate::blk::nvme::power_off_returned();
    let why = format!(
        "still on after ACPI S5 (SLP_TYP {}/{} into PM1a control {:#x}, SCI_EN {})",
        s5.a,
        s5.b,
        fadt.pm1a_control.port(),
        if sci_en { "set" } else { "clear" }
    );
    warn!(target: "power", "{why}");
    why
}

/// The chipset isn't in ACPI mode (SCI_EN clear): ask the firmware for it
/// as the FADT says, waiting up to [`ACPI_MODE_NS`]; warn if that can't be
/// done or didn't work (S5 is tried anyway).
fn switch_to_acpi_mode(fadt: Fadt) {
    let enable = match fadt.acpi_mode {
        AcpiMode::Ask(enable) => enable,
        mode => {
            warn!(target: "power", "not in ACPI mode, and the FADT gives {mode}; trying S5 anyway");
            return;
        }
    };
    info!(target: "power", "switching to ACPI mode (SMI command {:#x})", enable.port());
    reset::enable_acpi(enable);
    let deadline = crate::time::now_ns() + ACPI_MODE_NS;
    while !reset::acpi_mode(fadt.pm1a_control) && crate::time::now_ns() < deadline {
        core::hint::spin_loop();
    }
    if !reset::acpi_mode(fadt.pm1a_control) {
        warn!(target: "power", "the firmware didn't switch to ACPI mode; trying S5 anyway");
    }
}
