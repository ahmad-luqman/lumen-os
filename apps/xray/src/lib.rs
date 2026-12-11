//! X-ray (#208, M11 X #654): a live view of what the kernel and Linux
//! workloads are doing, read from the trace rings through the `Trace`
//! capability (ARCHITECTURE section 8).
//!
//! - **Pages (tabs in `Controls`):**
//!   - **CPU** (default): Pause and Resume (what piled up while paused is a
//!     backlog, not counted), a `State` label (`live`, `paused` or `replay`),
//!     per-CPU labels (`cpu <n>` or `cpu <n> off` when offline; `runq`,
//!     `thread`, `switches`, `irqs`, `locks`, `missed`, each `-` until read or
//!     while offline), and per-CPU activity lanes on the right (50 columns
//!     swept in place at a 1-pixel cursor line — newest to its left, oldest to
//!     its right — showing each interval's longest run-queue bar, handled
//!     device interrupts, locks that waited in orange, and context switches).
//!     The CPU page shows at most eight lanes (indices 0–7), with a
//!     `CPUs 0-7 of 0-<last> shown` note beyond that; Linux drains all CPUs.
//!   - **Linux** (M11, X): `Trace all` / `Trace off` controls (`trace_linux`),
//!     `LinuxTrace` (reflecting the kernel's global filter: `off`, `all`,
//!     `pid P`, or `replay`) and `Lost` labels (`"N lost"` = exact counters
//!     minus events read), and a `table` automation node (`Role::Table`, name
//!     `"Linux"`) sorted by `syscalls/s` descending (ties by `pid`). The
//!     painted table shows the top 3 syscalls per process and a `+N more` row
//!     when processes exceed the table's height; the automation value exposes
//!     the top 5 syscalls in whole tab-separated rows up to `TABLE_TEXT_BYTES`
//!     (with `+N more` when capped), and a scrolling list of the latest
//!     `Stream::Linux` events merged by TSC sits below it.
//! - **Frozen** (`run xray --replay`): `lumen_xray::replay`'s fixed CPU and
//!   Linux traces, read once: no period, live controls disabled, for the
//!   goldens (`app-xray.png` and `app-xray-linux.png`).
//! - **Grants:** `trace` (live only), `desktop`, and `time` for the
//!   toolkit's loop. Without `trace` (`run --without trace xray`), live
//!   X-ray logs one ERROR and exits with 1, opening nothing.

#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use lumen_app::api::kind::Stream;
use lumen_app::api::limits::{TABLE_TEXT_BYTES as API_TABLE_TEXT_BYTES, TRACE_EVENTS_PER_READ};
use lumen_app::api::trace::{
    EVENT_SIZE, HEADER_SIZE, LinuxTraceMode, decode_event, decode_header, decode_linux_counts,
    decode_linux_counts_header,
};
use lumen_app::gfx::Rect as Area;
use lumen_app::ui::{Flow, Taken, Ticking, Toolkit};
use lumen_app::{Desktop, Error, Event as WindowEvent, Time, Trace, log};
use lumen_trace::Event;
use lumen_ui::{App, Over, Stack, Then, Ui, UiEvent, Widget};
use lumen_xray::{COLUMNS, Cpu, LinuxView, Span, TABLE_TEXT_BYTES, TABLE_TOP_SYSCALLS, View, replay};

lumen_app::manifest!(time, desktop, trace);
lumen_app::main!(run);

const _: () = assert!(TABLE_TEXT_BYTES == API_TABLE_TEXT_BYTES);

/// How often live X-ray reads the rings.
const REFRESH_NS: u64 = 500_000_000;
/// Reads of one ring a refresh at most: 16 × `TRACE_EVENTS_PER_READ` (256)
/// = 4096 events, a whole ring (the kernel's `trace::EVENTS`), so a busy
/// ring still drains cleanly without starving the UI loop; what the reads
/// can't keep up with, the kernel counts as missed.
const READS_PER_RING: usize = 16;
const _: () = assert!(READS_PER_RING * TRACE_EVENTS_PER_READ == 4096);
/// Initial buffer for `trace_linux_counts`; grows on `BufferTooSmall` up to
/// [`MAX_COUNTS_BUF`].
const INITIAL_COUNTS_BUF: usize = 64 * 1024;
/// Upper bound on `counts_buf` growth (1 MiB).
const MAX_COUNTS_BUF: usize = 1024 * 1024;

/// The CPU tree's part of the window, on the left.
const TREE_W: u32 = 424;
/// Where the lanes start, and each column's width.
const LANES_X: i32 = TREE_W as i32 + 4;
const COL_W: u32 = 4;
const LANES_W: u32 = COLUMNS as u32 * COL_W;
const WIDTH: u32 = LANES_X as u32 + LANES_W + 8;
/// The first lane's top, each lane's height and the space below it.
const LANE_Y0: i32 = 10;
const LANE_H: u32 = 56;
const LANE_GAP: u32 = 6;
/// The tree's height above its first CPU row, and each CPU row's height.
const TREE_HEAD_H: u32 = 107;
const TREE_ROW_H: u32 = 29;
/// Minimum window height so the Linux table and recent events have room.
const MIN_HEIGHT: u32 = 280;
/// The tallest window (`WINDOW_PIXELS` allows 640 × 480).
const MAX_HEIGHT: u32 = 480;
/// Height reserved above the Linux table widget (Controls + LinuxControls + gaps).
const LINUX_HEAD_H: u32 = 96;
/// A run-queue length's pixels in a bar, and the longest a bar shows.
const RUNQ_UNIT: u32 = 3;
const RUNQ_CAP: u64 = 8;
/// The interrupt mark cap, in pixels.
const IRQ_CAP: u32 = 8;
/// The switch mark cap, in pixels.
const SWITCH_CAP: u32 = 6;
/// A lock that waited: an orange mark.
const LOCK_RGB: u32 = 0x00d8_3b01;
/// The labels' widths in a CPU's row.
const CPU_W: u32 = 64;
const RUNQ_W: u32 = 40;
const THREAD_W: u32 = 48;
const SWITCHES_W: u32 = 72;
const IRQS_W: u32 = 48;
const LOCKS_W: u32 = 40;
const MISSED_W: u32 = 56;

/// Live, paused or the frozen view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Live,
    Paused,
    Replay,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Mode::Live => "live",
            Mode::Paused => "paused",
            Mode::Replay => "replay",
        }
    }
}

/// One CPU's labels.
struct Row {
    cpu: Widget,
    runq: Widget,
    thread: Widget,
    switches: Widget,
    irqs: Widget,
    locks: Widget,
    missed: Widget,
}

/// Widgets belonging to the currently active page.
enum PageWidgets {
    Cpu { root: Stack, state: Widget, rows: Vec<Row> },
    Linux { root: Stack, trace_all: Widget, trace_off: Widget, trace_state: Widget, lost: Widget, table: Widget },
}

/// The app: see the crate's doc.
struct Xray {
    ui: Ui,
    view: View,
    linux: LinuxView,
    height: u32,
    pause: Widget,
    resume: Widget,
    tab_cpu: Widget,
    tab_linux: Widget,
    page: PageWidgets,
    mode: Mode,
    /// The rings (live; `None` for the frozen view).
    trace: Option<Trace>,
    /// One read's bytes, and its events decoded.
    buf: Vec<u8>,
    counts_buf: Vec<u8>,
    events: Vec<Event>,
    drawn: Vec<Area>,
    /// Whether a read failed (logged; the loop ends then and the app exits with 1).
    failed: bool,
    /// Whether an odd event was logged.
    warned_odd: bool,
    /// Whether a `trace_linux_counts` cap warning was already logged.
    warned_counts_cap: bool,
    /// Whether a `trace_linux_counts` decode warning was already logged.
    warned_counts_decode: bool,
}

/// CPU `cpu`'s lane.
fn lane(cpu: usize) -> Area {
    Area::new(LANES_X, LANE_Y0 + cpu as i32 * LANE_H as i32, LANES_W, LANE_H - LANE_GAP)
}

/// Column `c`'s left edge.
fn column_x(c: usize) -> i32 {
    LANES_X + (c as u32 * COL_W) as i32
}

/// Column `c`'s strip across `cpus` lanes.
fn strip(c: usize, cpus: usize) -> Area {
    Area::new(column_x(c), LANE_Y0, COL_W, cpus as u32 * LANE_H)
}

/// A ring's name in a log line.
fn ring_name(stream: Stream) -> &'static str {
    match stream {
        Stream::Main => "main",
        Stream::Xray => "X-ray",
        Stream::Linux => "Linux",
    }
}

/// A count or `-` for one not known yet.
fn shown(v: Option<u64>) -> String {
    v.map_or_else(|| String::from("-"), |v| format!("{v}"))
}

fn linux_trace_label(mode: Mode, linux: &LinuxView) -> String {
    if mode == Mode::Replay { String::from("replay") } else { linux.filter_label() }
}

fn build_cpu_page(ui: &mut Ui, n: usize, total: usize, mode: Mode) -> PageWidgets {
    let root = ui.vstack(None, "CPU Page");
    let state = ui.fixed_label(Some(root), "State", mode.name(), CPU_W);
    if n < total {
        ui.fixed_label(Some(root), "CPUs shown", &format!("CPUs 0-{} of 0-{} shown", n - 1, total - 1), TREE_W);
    }
    let heading = ui.hstack(Some(root), "Heading");
    for (name, w) in [
        ("cpu", CPU_W),
        ("runq", RUNQ_W),
        ("thread", THREAD_W),
        ("switches", SWITCHES_W),
        ("irqs", IRQS_W),
        ("locks", LOCKS_W),
        ("missed", MISSED_W),
    ] {
        ui.fixed_label(Some(heading), name, name, w);
    }
    let rows = (0..n)
        .map(|i| {
            let row = ui.hstack(Some(root), &format!("CPU {i}"));
            Row {
                cpu: ui.fixed_label(Some(row), &format!("cpu {i}"), &format!("cpu {i}"), CPU_W),
                runq: ui.fixed_label(Some(row), &format!("cpu {i} runq"), "-", RUNQ_W),
                thread: ui.fixed_label(Some(row), &format!("cpu {i} thread"), "-", THREAD_W),
                switches: ui.fixed_label(Some(row), &format!("cpu {i} switches"), "-", SWITCHES_W),
                irqs: ui.fixed_label(Some(row), &format!("cpu {i} irqs"), "-", IRQS_W),
                locks: ui.fixed_label(Some(row), &format!("cpu {i} locks"), "-", LOCKS_W),
                missed: ui.fixed_label(Some(row), &format!("cpu {i} missed"), "-", MISSED_W),
            }
        })
        .collect();
    PageWidgets::Cpu { root, state, rows }
}

fn build_linux_page(ui: &mut Ui, height: u32, mode: Mode, linux: &LinuxView) -> PageWidgets {
    let root = ui.vstack(None, "Linux Page");
    let bar = ui.hstack(Some(root), "Linux Controls");
    let trace_all = ui.button(Some(bar), "Trace all");
    let trace_off = ui.button(Some(bar), "Trace off");
    if mode == Mode::Replay {
        ui.set_disabled(trace_all, true);
        ui.set_disabled(trace_off, true);
    }
    let trace_state = ui.fixed_label(Some(bar), "LinuxTrace", &linux_trace_label(mode, linux), 72);
    let lost = ui.fixed_label(Some(bar), "Lost", &format!("{} lost", linux.lost()), 96);
    let table_h = height.saturating_sub(LINUX_HEAD_H).max(80);
    let table = ui.table(Some(root), "Linux", &linux.table_text(), WIDTH - 16, table_h);
    PageWidgets::Linux { root, trace_all, trace_off, trace_state, lost, table }
}

impl Xray {
    fn new(view: View, linux: LinuxView, height: u32, mode: Mode, trace: Option<Trace>) -> Xray {
        let mut ui = Ui::new();
        let controls = ui.hstack(None, "Controls");
        let pause = ui.button(Some(controls), "Pause");
        let resume = ui.button(Some(controls), "Resume");
        let tab_cpu = ui.button(Some(controls), "CPU");
        let tab_linux = ui.button(Some(controls), "Linux");
        if mode == Mode::Replay {
            ui.set_disabled(pause, true);
            ui.set_disabled(resume, true);
        }
        let n = view.cpus().len();
        let page = build_cpu_page(&mut ui, n, linux.cpus(), mode);
        let mut x = Xray {
            ui,
            view,
            linux,
            height,
            pause,
            resume,
            tab_cpu,
            tab_linux,
            page,
            mode,
            trace,
            buf: vec![0; HEADER_SIZE + EVENT_SIZE * TRACE_EVENTS_PER_READ],
            counts_buf: vec![0; INITIAL_COUNTS_BUF],
            events: Vec::with_capacity(TRACE_EVENTS_PER_READ),
            drawn: Vec::new(),
            failed: false,
            warned_odd: false,
            warned_counts_cap: false,
            warned_counts_decode: false,
        };
        x.show();
        x
    }

    fn is_linux_page(&self) -> bool {
        matches!(self.page, PageWidgets::Linux { .. })
    }

    fn switch_page(&mut self, to_linux: bool) {
        let old_root = match (&self.page, to_linux) {
            (PageWidgets::Cpu { root, .. }, true) | (PageWidgets::Linux { root, .. }, false) => root.widget(),
            _ => return,
        };
        self.ui.remove(old_root);
        self.page = if to_linux {
            build_linux_page(&mut self.ui, self.height, self.mode, &self.linux)
        } else {
            build_cpu_page(&mut self.ui, self.view.cpus().len(), self.linux.cpus(), self.mode)
        };
        self.ui.invalidate();
        self.show();
    }

    /// Update the active page's labels/table from the views.
    fn show(&mut self) {
        match &self.page {
            PageWidgets::Cpu { state, rows, .. } => {
                for (i, (row, c)) in rows.iter().zip(self.view.cpus()).enumerate() {
                    self.ui.set_text(row.cpu, &c.label(i));
                    self.ui.set_text(row.runq, &shown(c.runq));
                    self.ui.set_text(row.thread, &shown(c.thread));
                    self.ui.set_text(row.switches, &shown(c.switches));
                    self.ui.set_text(row.irqs, &shown(c.irqs));
                    self.ui.set_text(row.locks, &shown(c.locks));
                    self.ui.set_text(row.missed, &shown(c.missed));
                }
                self.ui.set_text(*state, self.mode.name());
            }
            PageWidgets::Linux { trace_state, lost, table, .. } => {
                self.ui.set_text(*trace_state, &linux_trace_label(self.mode, &self.linux));
                self.ui.set_text(*lost, &format!("{} lost", self.linux.lost()));
                let text = self.linux.table_text();
                self.ui.set_text(*table, &text);
            }
        }
    }

    /// Read one batch from CPU `cpu`'s `stream` ring starting at `since`.
    ///
    /// Returns:
    /// - `Ok(Some((next, missed)))` with decoded events in `self.events`;
    /// - `Ok(None)` when the CPU is offline (`trace_read` refused both `since`
    ///   and a retry from `0` with `BadArgument`);
    /// - `Err(())` after logging an error on any unexpected host failure or
    ///   when a non-zero `since` was refused while `0` succeeded (a bug).
    fn read_ring(&mut self, trace: Trace, cpu: usize, stream: Stream, since: u64) -> Result<Option<(u64, u64)>, ()> {
        let copied = match trace.read(stream, cpu as u32, since, &mut self.buf) {
            Ok(n) => n as usize,
            Err(Error::BadArgument) => {
                // `trace_read` answers `BadArgument` for both an offline CPU
                // and a `since` past the ring's head. Retry from 0 once: if
                // that also refuses with `BadArgument`, the CPU is offline.
                let retry =
                    if since == 0 { Err(Error::BadArgument) } else { trace.read(stream, cpu as u32, 0, &mut self.buf) };
                match retry {
                    Err(Error::BadArgument) => return Ok(None),
                    Ok(_) => {
                        log::error(&format!(
                            "cpu {cpu}: its {} ring refused a read from {since} (its last next) but not one from 0",
                            ring_name(stream)
                        ));
                        return Err(());
                    }
                    Err(e) => {
                        log::error(&format!(
                            "cpu {cpu}: reading its {} ring from 0 after a refused read from {since}: {e}",
                            ring_name(stream)
                        ));
                        return Err(());
                    }
                }
            }
            Err(e) => {
                log::error(&format!("cpu {cpu}: reading its {} ring from {since}: {e}", ring_name(stream)));
                return Err(());
            }
        };
        let (header, rest) = self.buf.split_first_chunk::<HEADER_SIZE>().expect("a header's room");
        let (next, missed) = decode_header(header);
        self.events.clear();
        self.events.extend(rest.as_chunks::<EVENT_SIZE>().0.iter().take(copied).map(decode_event));
        Ok(Some((next, missed)))
    }

    /// Drain up to `READS_PER_RING` batches from CPU `cpu`'s `stream` ring.
    /// Returns `Ok(false)` if the CPU is offline.
    fn drain_ring(&mut self, trace: Trace, cpu: usize, stream: Stream) -> Result<bool, ()> {
        for _ in 0..READS_PER_RING {
            let since = if stream == Stream::Linux { self.linux.since(cpu) } else { self.view.since(cpu, stream) };
            let Some((next, missed)) = self.read_ring(trace, cpu, stream, since)? else {
                return Ok(false);
            };
            let copied = self.events.len();
            if stream == Stream::Linux {
                self.linux.read(cpu, next, missed, &self.events);
            } else {
                self.view.read(cpu, stream, next, missed, &self.events);
            }
            if copied < TRACE_EVENTS_PER_READ {
                break;
            }
        }
        Ok(true)
    }

    /// Read live Linux per-process counters, growing `counts_buf` up to
    /// [`MAX_COUNTS_BUF`] on `BufferTooSmall` and retrying once in the same
    /// tick. Always updates the tracked filter state from the kernel's header.
    fn read_linux_counts(&mut self, trace: Trace, now_ns: u64) -> Result<(), ()> {
        for attempt in 0..2 {
            match trace.linux_counts(&mut self.counts_buf) {
                Ok(n) => {
                    if let Some((hdr, procs)) = decode_linux_counts(&self.counts_buf[..n]) {
                        self.linux.update_counts(now_ns, &hdr, &procs);
                    } else if !self.warned_counts_decode {
                        self.warned_counts_decode = true;
                        log::warn(&format!("trace_linux_counts: failed to decode {n}-byte reply"));
                    }
                    return Ok(());
                }
                Err(Error::BufferTooSmall) => {
                    if let Some(hdr) = decode_linux_counts_header(&self.counts_buf) {
                        self.linux.update_header(&hdr);
                        let needed = hdr.needed as usize;
                        if needed <= MAX_COUNTS_BUF {
                            let target = (needed + needed / 4).min(MAX_COUNTS_BUF).max(self.counts_buf.len());
                            if target > self.counts_buf.len() {
                                self.counts_buf.resize(target, 0);
                            }
                            if attempt == 0 {
                                continue;
                            }
                        } else if !self.warned_counts_cap {
                            self.warned_counts_cap = true;
                            log::warn(&format!(
                                "trace_linux_counts: needed {needed} bytes (capped at {MAX_COUNTS_BUF})"
                            ));
                        }
                    } else if !self.warned_counts_decode {
                        self.warned_counts_decode = true;
                        log::warn("trace_linux_counts: failed to decode header on BufferTooSmall");
                    }
                    return Ok(());
                }
                Err(e) => {
                    log::error(&format!("trace_linux_counts: {e}"));
                    return Err(());
                }
            }
        }
        Ok(())
    }

    /// Each CPU's Main and Xray rings read on from where the last read stopped.
    /// Live Linux counts are read on every tick (on both pages) so `LinuxTrace`
    /// always reflects the kernel's filter; `Stream::Linux` rings are drained
    /// while on the Linux page or while the kernel filter is enabled.
    fn read_all(&mut self, now_ns: u64) -> Result<(), ()> {
        let Some(trace) = self.trace else { return Ok(()) };
        self.read_linux_counts(trace, now_ns)?;
        let read_linux = self.is_linux_page() || self.linux.is_tracing();
        for cpu in 0..self.view.cpus().len() {
            for stream in [Stream::Main, Stream::Xray] {
                if !self.drain_ring(trace, cpu, stream)? {
                    self.view.offline(cpu);
                    break;
                }
            }
        }
        if read_linux {
            for cpu in self.linux.drain_cpus() {
                let _ = self.drain_ring(trace, cpu, Stream::Linux)?;
            }
        }
        Ok(())
    }
}

/// Fill `rect` clipped to each damaged rect in `over.rects`.
fn fill_clipped(over: &mut Over<'_>, rect: Area, rgb: u32) {
    for r in over.rects {
        if let Some(part) = rect.intersect(r) {
            over.surface.fill_rect(part, rgb);
        }
    }
}

/// Draw `text` at `cell`'s top-left corner, clipped to both `cell` and each
/// damaged rect in `over.rects`.
fn draw_cell(over: &mut Over<'_>, cell: Area, text: &str, rgb: u32) {
    for r in over.rects {
        if let Some(clip) = cell.intersect(r) {
            over.text.draw(over.surface, cell.x(), cell.y(), text, rgb, clip);
        }
    }
}

/// One CPU's column `c` drawn where `part` (inside its lane) reaches.
fn draw_column(over: &mut Over<'_>, lane: Area, part: Area, cpu: &Cpu, c: usize, cursor: usize) {
    let x = LANES_X + (c as u32 * COL_W) as i32;
    let top = lane.y();
    let mut fill = |r: Area, rgb: u32| {
        if let Some(r) = r.intersect(&part) {
            over.surface.fill_rect(r, rgb);
        }
    };
    // The cursor column separates the newest sample (to its left) from the
    // oldest still on screen (to its right).
    if c == cursor {
        fill(Area::new(x, top, 1, LANE_H - LANE_GAP), over.palette.border);
        return;
    }
    let col = cpu.column(c);
    if col.span != Span::Counted {
        return;
    }
    let base = lane.bottom() - 2;
    let h = col.runq.min(RUNQ_CAP) as u32 * RUNQ_UNIT;
    if h > 0 {
        fill(Area::new(x, base - h as i32, COL_W - 1, h), over.palette.accent);
    }
    let irqs = col.irqs.min(IRQ_CAP);
    if irqs > 0 {
        fill(Area::new(x, top + 1, COL_W - 1, irqs), over.palette.text);
    }
    if col.locks > 0 {
        fill(Area::new(x, top + 1 + IRQ_CAP as i32 + 1, COL_W - 1, 3), LOCK_RGB);
    }
    let switches = col.switches.min(SWITCH_CAP);
    if switches > 0 {
        fill(Area::new(x, top + IRQ_CAP as i32 + 6, COL_W - 1, switches), over.palette.disabled);
    }
}

/// Paint the Linux page's process table and recent-events list inside `bounds`.
fn paint_linux_table(over: &mut Over<'_>, bounds: Area, linux: &LinuxView) {
    let inner = Area::new(bounds.x() + 4, bounds.y() + 4, bounds.w().saturating_sub(8), bounds.h().saturating_sub(8));
    if inner.w() == 0 || inner.h() == 0 {
        return;
    }
    let line_h = over.text.line_height().max(16) as i32;
    let row_h = line_h + 2;

    // Columns inside inner.w() (612px at default WIDTH):
    // pid (30), rate (56), top 3 syscalls (238), faults (188), futex (rest = 78).
    let cols: [(i32, u32, &str); 5] = [
        (0, 30, "pid"),
        (34, 56, "sysc/s"),
        (96, 238, "top syscalls"),
        (340, 188, "faults"),
        (534, inner.w().saturating_sub(534), "futex"),
    ];

    let mut y = inner.y();
    for &(dx, cw, title) in &cols {
        draw_cell(over, Area::new(inner.x() + dx, y, cw, line_h as u32), title, over.palette.accent);
    }
    y += row_h;
    fill_clipped(over, Area::new(inner.x(), y - 1, inner.w(), 1), over.palette.border);
    y += 2;

    // Reserve roughly the lower 45% for recent events.
    let events_top = inner.y() + (inner.h() as i32 * 55) / 100;
    let tsc_hz = linux.tsc_hz();
    let procs = linux.procs();
    let room = events_top - 4 - y;
    // When `room < line_h`, `max_rows` is 0: no process row or `+N more` row fits.
    let max_rows = if room >= line_h { 1 + ((room - line_h) / row_h) as usize } else { 0 };
    let overflow = procs.len() > max_rows && max_rows > 0;
    let show = if overflow { max_rows - 1 } else { procs.len().min(max_rows) };

    for p in &procs[..show] {
        let values = [
            format!("{}", p.pid),
            format!("{}/s", p.syscalls_per_sec),
            p.format_top_syscalls(TABLE_TOP_SYSCALLS),
            p.format_faults(),
            p.format_futex(tsc_hz),
        ];
        for (&(dx, cw, _), val) in cols.iter().zip(&values) {
            draw_cell(over, Area::new(inner.x() + dx, y, cw, line_h as u32), val, over.palette.text);
        }
        y += row_h;
    }
    if overflow {
        let more = format!("+{} more", procs.len() - show);
        draw_cell(over, Area::new(inner.x(), y, inner.w(), line_h as u32), &more, over.palette.disabled);
    }

    // Divider before recent events.
    fill_clipped(over, Area::new(inner.x(), events_top, inner.w(), 1), over.palette.border);
    let mut ey = events_top + 4;
    if ey + line_h <= inner.bottom() {
        draw_cell(over, Area::new(inner.x(), ey, inner.w(), line_h as u32), "recent events", over.palette.accent);
        ey += row_h;
    }
    let avail = ((inner.bottom() - ey).max(0) / row_h) as usize;
    let recent = linux.recent();
    let skip = recent.len().saturating_sub(avail);
    for ev in recent.iter().skip(skip) {
        if ey + line_h > inner.bottom() {
            break;
        }
        let line = ev.format_line(tsc_hz);
        draw_cell(over, Area::new(inner.x(), ey, inner.w(), line_h as u32), &line, over.palette.text);
        ey += row_h;
    }
}

impl App for Xray {
    fn ui_mut(&mut self) -> &mut Ui {
        &mut self.ui
    }

    fn apply(&mut self, events: &[UiEvent]) -> Then {
        let mut set_linux_mode: Option<LinuxTraceMode> = None;
        for e in events {
            if let UiEvent::Pressed(w) = *e {
                if w == self.tab_cpu {
                    self.switch_page(false);
                    continue;
                }
                if w == self.tab_linux {
                    self.switch_page(true);
                    continue;
                }
                if w == self.pause && self.mode == Mode::Live {
                    self.mode = Mode::Paused;
                    continue;
                }
                if w == self.resume && self.mode == Mode::Paused {
                    // What piled up in the rings while paused is a backlog,
                    // not activity: `View::resume` marks the next read of
                    // each ring as catching up so its events aren't counted.
                    self.view.resume();
                    self.mode = Mode::Live;
                    continue;
                }
                if let PageWidgets::Linux { trace_all, trace_off, .. } = self.page
                    && self.mode != Mode::Replay
                {
                    if w == trace_all {
                        set_linux_mode = Some(LinuxTraceMode::All);
                    } else if w == trace_off {
                        set_linux_mode = Some(LinuxTraceMode::Off);
                    }
                }
            }
        }
        if let Some(mode) = set_linux_mode
            && let Some(trace) = self.trace
            && let Err(e) = trace.set_linux(mode, 0)
        {
            log::error(&format!("trace_linux: {e}"));
        }
        self.show();
        Then::Carry
    }

    /// Paint the app's own foreground over the toolkit's background: CPU lanes
    /// on the CPU page, or the process table and recent-events list inside the
    /// `Linux` table widget on the Linux page.
    fn paint_over(&mut self, over: &mut Over<'_>) {
        match self.page {
            PageWidgets::Cpu { .. } => {
                let cursor = self.view.cursor();
                for (i, cpu) in self.view.cpus().iter().enumerate() {
                    let lane = lane(i);
                    let base = Area::new(LANES_X, lane.bottom() - 1, LANES_W, 1);
                    for r in over.rects {
                        let Some(part) = r.intersect(&lane) else { continue };
                        if let Some(b) = base.intersect(&part) {
                            over.surface.fill_rect(b, over.palette.border);
                        }
                        let first = ((part.x() - LANES_X) / COL_W as i32) as usize;
                        let last = ((part.right() - 1 - LANES_X) / COL_W as i32) as usize;
                        for c in first..=last.min(COLUMNS - 1) {
                            draw_column(over, lane, part, cpu, c, cursor);
                        }
                    }
                }
            }
            PageWidgets::Linux { table, .. } => {
                let bounds = self.ui.bounds(table);
                if !bounds.is_empty() {
                    paint_linux_table(over, bounds, &self.linux);
                }
            }
        }
    }

    fn take_drawn(&mut self) -> Vec<Area> {
        core::mem::take(&mut self.drawn)
    }
}

impl Ticking for Xray {
    fn period(&self) -> Option<u64> {
        (self.mode == Mode::Live).then_some(REFRESH_NS)
    }

    fn tick(&mut self, now: u64) -> Flow {
        if self.read_all(now).is_err() {
            self.failed = true;
            return Flow::Quit;
        }
        let n = self.view.cpus().len();
        let written = self.view.end_column();
        match self.page {
            PageWidgets::Cpu { .. } => {
                self.drawn.push(strip(written, n));
                self.drawn.push(strip(self.view.cursor(), n));
            }
            PageWidgets::Linux { table, .. } => {
                let b = self.ui.bounds(table);
                if !b.is_empty() {
                    self.drawn.push(b);
                }
            }
        }
        if !self.warned_odd
            && let Some((i, c)) = self.view.cpus().iter().enumerate().find(|(_, c)| c.odd > 0)
        {
            self.warned_odd = true;
            log::warn(&format!(
                "cpu {i}: {} trace events that didn't decode or were in the wrong ring (left out)",
                c.odd
            ));
        }
        self.show();
        Flow::Carry
    }
}

/// Entry point and exit codes:
/// - `0`: window closed cleanly;
/// - `1`: missing grant, desktop/window failure, or ring-read error (logged);
/// - `2`: unexpected command-line arguments.
fn run() -> i32 {
    let replay = match lumen_app::args().as_deref() {
        Ok([]) => false,
        Ok([a]) if a == "--replay" => true,
        _ => {
            log::error("usage: xray [--replay]");
            return 2;
        }
    };
    match app(replay) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => lumen_app::report(Err(e)),
    }
}

/// Open the window and run X-ray's toolkit loop (live or frozen `--replay`).
/// Returns `Ok(true)` on clean close, `Ok(false)` if a trace read failed mid-run,
/// or `Err` if a required grant or the window could not be acquired.
fn app(replay: bool) -> Result<bool, (&'static str, Error)> {
    let time = Time::get().map_err(|e| ("no time grant", e))?;
    let (view, linux, mode, trace) = if replay {
        (replay::view(), replay::linux_view(), Mode::Replay, None)
    } else {
        let trace = Trace::get().map_err(|e| ("no trace grant", e))?;
        let cpus = trace.cpus().map_err(|e| ("no cpu count", e))? as usize;
        let (view, linux) = lumen_xray::live_views(cpus);
        (view, linux, Mode::Live, Some(trace))
    };
    let n = view.cpus().len();
    let lanes = 2 * LANE_Y0 as u32 + n as u32 * LANE_H;
    let tree = TREE_HEAD_H + n as u32 * TREE_ROW_H;
    let height = lanes.max(tree).clamp(MIN_HEIGHT, MAX_HEIGHT);
    let desktop = Desktop::get().map_err(|e| ("no desktop grant", e))?;
    let window = desktop.open_window("X-ray", WIDTH, height).map_err(|e| ("no window", e))?;
    let app = Xray::new(view, linux, height, mode, trace);
    let mut tk = Toolkit::new(app, window).map_err(|e| ("no toolkit", e))?;
    tk.run_until(time, |_: &mut Xray, _: &WindowEvent| Taken::Pass).map_err(|e| ("toolkit", e))?;
    Ok(!tk.app_mut().failed)
}
