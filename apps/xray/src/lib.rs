//! X-ray (#208, M11 X #654): a live view of what the kernel and Linux
//! workloads are doing, read from the trace rings through the `Trace`
//! capability (ARCHITECTURE section 8).
//!
//! - **Pages (tabs in `Controls`):**
//!   - **CPU** (default): Pause and Resume, a `State` label (`live`, `paused`
//!     or `replay`), per-CPU labels (`cpu <n>`, `runq`, `thread`, `switches`,
//!     `irqs`, `locks`, `missed`), and per-CPU activity lanes on the right.
//!   - **Linux** (M11, X): `Trace all` / `Trace off` controls (`trace_linux`),
//!     `LinuxTrace` and `Lost` labels (`"N lost"` = exact counters minus events
//!     read), and a `table` automation node (`Role::Table`, name `"Linux"`)
//!     showing per-process `syscalls/s`, top five syscalls by count, faults by
//!     outcome, futex waits and total wait time, plus a scrolling list of the
//!     latest `Stream::Linux` events below it.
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
use lumen_app::api::limits::TRACE_EVENTS_PER_READ;
use lumen_app::api::trace::{
    EVENT_SIZE, HEADER_SIZE, LinuxTraceMode, decode_event, decode_header, decode_linux_counts,
};
use lumen_app::gfx::Rect as Area;
use lumen_app::ui::{Flow, Taken, Ticking, Toolkit};
use lumen_app::{Desktop, Error, Event as WindowEvent, Time, Trace, log};
use lumen_trace::Event;
use lumen_ui::{App, Over, Stack, Then, Ui, UiEvent, Widget};
use lumen_xray::{COLUMNS, Cpu, LinuxView, ProcCountsSnapshot, Span, TABLE_TOP_SYSCALLS, View, replay};

lumen_app::manifest!(time, desktop, trace);
lumen_app::main!(run);

/// How often live X-ray reads the rings.
const REFRESH_NS: u64 = 500_000_000;
/// Reads of one ring a refresh at most: 16 × `TRACE_EVENTS_PER_READ`
/// (256) = 4096 events, a whole ring (the kernel's `trace::EVENTS`).
const READS_PER_RING: usize = 16;
const _: () = assert!(READS_PER_RING * TRACE_EVENTS_PER_READ == 4096);
/// Buffer for `trace_linux_counts` (holds hundreds of live processes).
const LINUX_COUNTS_BUF: usize = 64 * 1024;
/// The CPUs shown at most (the kernel's `MAX_CPUS`).
const MAX_SHOWN: usize = 8;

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

/// Active tab page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Cpu,
    Linux,
}

/// Linux tracing toggle state displayed on the Linux page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinuxState {
    Off,
    All,
    Replay,
}

impl LinuxState {
    fn name(self) -> &'static str {
        match self {
            LinuxState::Off => "off",
            LinuxState::All => "all",
            LinuxState::Replay => "replay",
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
    linux_state: LinuxState,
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

fn build_cpu_page(ui: &mut Ui, n: usize, mode: Mode) -> PageWidgets {
    let root = ui.vstack(None, "CPU Page");
    let state = ui.fixed_label(Some(root), "State", mode.name(), CPU_W);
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

fn build_linux_page(ui: &mut Ui, height: u32, mode: Mode, linux_state: LinuxState, linux: &LinuxView) -> PageWidgets {
    let root = ui.vstack(None, "Linux Page");
    let bar = ui.hstack(Some(root), "Linux Controls");
    let trace_all = ui.button(Some(bar), "Trace all");
    let trace_off = ui.button(Some(bar), "Trace off");
    if mode == Mode::Replay {
        ui.set_disabled(trace_all, true);
        ui.set_disabled(trace_off, true);
    }
    let trace_state = ui.fixed_label(Some(bar), "LinuxTrace", linux_state.name(), 64);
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
        let page = build_cpu_page(&mut ui, n, mode);
        let linux_state = if mode == Mode::Replay { LinuxState::Replay } else { LinuxState::Off };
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
            linux_state,
            trace,
            buf: vec![0; HEADER_SIZE + EVENT_SIZE * TRACE_EVENTS_PER_READ],
            counts_buf: vec![0; LINUX_COUNTS_BUF],
            events: Vec::with_capacity(TRACE_EVENTS_PER_READ),
            drawn: Vec::new(),
            failed: false,
            warned_odd: false,
        };
        x.show();
        x
    }

    fn active_page(&self) -> Page {
        match self.page {
            PageWidgets::Cpu { .. } => Page::Cpu,
            PageWidgets::Linux { .. } => Page::Linux,
        }
    }

    fn switch_page(&mut self, to: Page) {
        if self.active_page() == to {
            return;
        }
        let old_root = match self.page {
            PageWidgets::Cpu { root, .. } | PageWidgets::Linux { root, .. } => root,
        };
        self.ui.remove(old_root.widget());
        self.page = match to {
            Page::Cpu => build_cpu_page(&mut self.ui, self.view.cpus().len(), self.mode),
            Page::Linux => build_linux_page(&mut self.ui, self.height, self.mode, self.linux_state, &self.linux),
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
                self.ui.set_text(*trace_state, self.linux_state.name());
                self.ui.set_text(*lost, &format!("{} lost", self.linux.lost()));
                let text = self.linux.table_text();
                self.ui.set_text(*table, &text);
            }
        }
    }

    /// Read one ring on `cpu` from `since`, handling offline CPUs cleanly.
    fn read_ring(&mut self, trace: Trace, cpu: usize, stream: Stream, since: u64) -> Result<Option<(u64, u64)>, ()> {
        let copied = match trace.read(stream, cpu as u32, since, &mut self.buf) {
            Ok(n) => n as usize,
            Err(Error::BadArgument) => {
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

    /// Each CPU's Main and Xray rings read on from where the last read stopped,
    /// plus `Stream::Linux` and live Linux counters when needed.
    fn read_all(&mut self, now_ns: u64) -> Result<(), ()> {
        let Some(trace) = self.trace else { return Ok(()) };
        let read_linux = self.active_page() == Page::Linux || self.linux_state == LinuxState::All;
        for cpu in 0..self.view.cpus().len() {
            'rings: for stream in [Stream::Main, Stream::Xray] {
                for _ in 0..READS_PER_RING {
                    let since = self.view.since(cpu, stream);
                    let Some((next, missed)) = self.read_ring(trace, cpu, stream, since)? else {
                        self.view.offline(cpu);
                        break 'rings;
                    };
                    let copied = self.events.len();
                    self.view.read(cpu, stream, next, missed, &self.events);
                    if copied < TRACE_EVENTS_PER_READ {
                        break;
                    }
                }
            }
            if read_linux {
                for _ in 0..READS_PER_RING {
                    let since = self.linux.since(cpu);
                    let Some((next, missed)) = self.read_ring(trace, cpu, Stream::Linux, since)? else {
                        break;
                    };
                    let copied = self.events.len();
                    self.linux.read(cpu, next, missed, &self.events);
                    if copied < TRACE_EVENTS_PER_READ {
                        break;
                    }
                }
            }
        }
        if read_linux {
            match trace.linux_counts(&mut self.counts_buf) {
                Ok(n) => {
                    if let Some((tsc_hz, procs)) = decode_linux_counts(&self.counts_buf[..n]) {
                        let snaps: Vec<ProcCountsSnapshot> = procs
                            .into_iter()
                            .map(|p| ProcCountsSnapshot {
                                pid: p.pid,
                                syscalls_total: p.syscalls_total,
                                syscalls: p.syscalls,
                                faults: p.faults,
                                futex_waits: p.futex_waits,
                                futex_wait_ticks: p.futex_wait_ticks,
                            })
                            .collect();
                        self.linux.update_counts(now_ns, tsc_hz, &snaps);
                    }
                }
                Err(Error::BufferTooSmall) => {
                    log::warn("trace_linux_counts: output exceeded buffer");
                }
                Err(e) => {
                    log::error(&format!("trace_linux_counts: {e}"));
                    return Err(());
                }
            }
        }
        Ok(())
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

/// Draw `text` clipped to both `cell` and each damaged rect in `over.rects`.
fn draw_cell(over: &mut Over<'_>, cell: Area, x: i32, y: i32, text: &str, rgb: u32) {
    for r in over.rects {
        if let Some(clip) = cell.intersect(r) {
            over.text.draw(over.surface, x, y, text, rgb, clip);
        }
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
    // Header row.
    for &(dx, cw, title) in &cols {
        let cell = Area::new(inner.x() + dx, y, cw, line_h as u32);
        draw_cell(over, cell, cell.x(), cell.y(), title, over.palette.accent);
    }
    y += row_h;
    let sep = Area::new(inner.x(), y - 1, inner.w(), 1);
    for r in over.rects {
        if let Some(part) = sep.intersect(r) {
            over.surface.fill_rect(part, over.palette.border);
        }
    }
    y += 2;

    // Reserve roughly the lower 45% for recent events.
    let events_top = inner.y() + (inner.h() as i32 * 55) / 100;
    let tsc_hz = linux.tsc_hz();
    for p in linux.procs() {
        if y + line_h > events_top - 4 {
            break;
        }
        let values = [
            format!("{}", p.pid),
            format!("{}/s", p.syscalls_per_sec),
            p.format_top_syscalls_n(TABLE_TOP_SYSCALLS),
            p.format_faults(),
            p.format_futex(tsc_hz),
        ];
        for (&(dx, cw, _), val) in cols.iter().zip(&values) {
            let cell = Area::new(inner.x() + dx, y, cw, line_h as u32);
            draw_cell(over, cell, cell.x(), cell.y(), val, over.palette.text);
        }
        y += row_h;
    }

    // Divider before recent events.
    let div = Area::new(inner.x(), events_top, inner.w(), 1);
    for r in over.rects {
        if let Some(part) = div.intersect(r) {
            over.surface.fill_rect(part, over.palette.border);
        }
    }
    let mut ey = events_top + 4;
    if ey + line_h <= inner.bottom() {
        let hdr = Area::new(inner.x(), ey, inner.w(), line_h as u32);
        draw_cell(over, hdr, hdr.x(), hdr.y(), "recent events", over.palette.accent);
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
        let cell = Area::new(inner.x(), ey, inner.w(), line_h as u32);
        draw_cell(over, cell, cell.x(), cell.y(), &line, over.palette.text);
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
                    self.switch_page(Page::Cpu);
                    continue;
                }
                if w == self.tab_linux {
                    self.switch_page(Page::Linux);
                    continue;
                }
                if w == self.pause && self.mode == Mode::Live {
                    self.mode = Mode::Paused;
                    continue;
                }
                if w == self.resume && self.mode == Mode::Paused {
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
        {
            match trace.set_linux(mode, 0) {
                Ok(()) => {
                    self.linux_state = match mode {
                        LinuxTraceMode::All => LinuxState::All,
                        LinuxTraceMode::Off | LinuxTraceMode::Pid => LinuxState::Off,
                    };
                }
                Err(e) => {
                    log::error(&format!("trace_linux: {e}"));
                }
            }
        }
        self.show();
        Then::Carry
    }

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

/// The app's exit code: 0 once its window closes; 1 once a failure is logged;
/// 2 for arguments it doesn't take.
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

fn app(replay: bool) -> Result<bool, (&'static str, Error)> {
    let time = Time::get().map_err(|e| ("no time grant", e))?;
    let (view, linux, mode, trace) = if replay {
        (replay::view(), replay::linux_view(), Mode::Replay, None)
    } else {
        let trace = Trace::get().map_err(|e| ("no trace grant", e))?;
        let cpus = (trace.cpus().map_err(|e| ("no cpu count", e))? as usize).min(MAX_SHOWN);
        (View::new(cpus), LinuxView::new(cpus), Mode::Live, Some(trace))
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
