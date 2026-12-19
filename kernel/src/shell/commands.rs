//! The shell's commands: kmon's, with their names and output (`echo`
//! joins its words with single spaces; `clear` and `colors` need a console
//! that takes escape codes), plus `history`, `term text`, `vt`, `reboot`,
//! `shutdown`, `random`, `screenshot` (`crate::screenshot`), `wasm` (`crate::app`), the system commands (`cpus`, `mem`, `irqs`, `threads`,
//! `lspci`, `mouse`, `dmesg`, `date`, `top`: `sysinfo.rs`) and the filters that come after a
//! `|` (`grep`, `where`, `sort`, `first`, `count`, `select`: `pipe.rs`). A
//! table the line editor completes from. Each writes to the console that
//! ran it (or, at the start of a pipeline, to the next command; a usage or
//! error line goes to the console all the same: `Ctx::fail`).

use super::{Ctx, audit, crash, pipe, snap, sysinfo, xray};
use crate::arch;
use alloc::string::String;
use core::arch::asm;
use core::fmt::Write;
use lumen_shell::{Command, Table, words};

pub type Run = fn(&mut Ctx<'_>, &[String]);

pub(super) const TRACE_USAGE: &str =
    "usage: trace [n | runq [park <n> | spin <n> | spin stop] | xray <cpu> [since] | linux <on [pid] | off>]";

pub static COMMANDS: Table<Run> = Table(&[
    Command { name: "help", args: &[], usage: "", about: "this list", run: help },
    Command { name: "echo", args: &[], usage: "<text>", about: "print text", run: echo },
    Command {
        name: "rhai",
        args: &[&["-e", "demo"], crate::script::DEMO_NAMES],
        usage: "[-e <expr> | demo [name]]",
        about: "rhai scripts: a REPL, an expression, or a built-in demo (Ctrl-C stops one)",
        run: crate::script::command,
    },
    Command { name: "int3", args: &[], usage: "", about: "take a breakpoint and continue", run: int3 },
    Command {
        name: "crash",
        args: &[crash::KINDS, &["thread"]],
        usage: "<kind> [cpu|thread]",
        about: "deliberate fault (on that CPU, or in a new thread):",
        run: crash::run,
    },
    Command {
        name: "trace",
        args: &[&["runq", "xray", "linux"]],
        usage: TRACE_USAGE.split_at("usage: trace ".len()).1,
        about: "this CPU's last n trace events (default 16), run queues by X-ray, X-ray or Linux workload tracing",
        run: trace,
    },
    Command { name: "heap", args: &[], usage: "", about: "heap usage and free-list summary", run: heap },
    Command {
        name: "ticks",
        args: &[],
        usage: "",
        about: "the boot CPU's timer interrupts (and stray ones)",
        run: ticks,
    },
    Command {
        name: "kbd",
        args: &[&["events"]],
        usage: "[events [n]]",
        about: "the keyboard's layout and interrupts (events: the newest key events, presses and releases)",
        run: kbd,
    },
    Command {
        name: "term",
        args: &[&["text", "size"]],
        usage: "[text [window] | size <window> <cols> <rows>]",
        about: "the shown terminal: size, cursor, scrollback (text: its rows, or a terminal window's; size: resize a PTY window)",
        run: term,
    },
    Command {
        name: "terminal",
        args: &[&["linux"]],
        usage: "[linux [cmd args...]]",
        about: "open a terminal window on the desktop (its own shell, or `linux` on a real PTY)",
        run: terminal,
    },
    Command { name: "clear", args: &[], usage: "", about: "clear the screen and its scrollback", run: clear },
    Command {
        name: "vt",
        args: &[&["1", "2", "3", "4"]],
        usage: "[n]",
        about: "the virtual terminal shown (n: show that one, as Alt+Fn does)",
        run: vt,
    },
    Command { name: "colors", args: &[], usage: "", about: "a colour test pattern", run: colors },
    Command {
        name: "screenshot",
        args: &[],
        usage: "",
        about: "the screen as a PNG, in base64 lines framed for the harness (serial only)",
        run: crate::screenshot::command,
    },
    Command {
        name: "font",
        args: &[],
        usage: "",
        about: "render the desktop font's sample twice: timings, cache, golden check",
        run: crate::font::command,
    },
    Command {
        name: "wasm",
        args: &[],
        usage: "",
        about: "wasmi's checks: a long loop in fuel slices, the call depth limit, float results",
        run: crate::app::command,
    },
    Command {
        name: "usertest",
        args: &[&[
            "ok",
            "iret",
            "pf",
            "ud",
            "gp",
            "bp",
            "db",
            "cve_db",
            "lstar_db",
            "movss_bp",
            "stub_db",
            "noncanon",
            "noncanon-iret",
            "bad_elf",
            "mmap_brk",
            "sse_tls",
            "bad_ptrs",
        ]],
        usage: "<ok|iret|pf|ud|gp|bp|db|cve_db|lstar_db|movss_bp|stub_db|noncanon|noncanon-iret|bad_elf|mmap_brk|sse_tls|bad_ptrs>",
        about: "run a ring-3 test program (entry/exit, faults, VM/ELF, SSE/TLS preemption, bad pointers)",
        run: crate::user::command,
    },
    Command {
        name: "sandbox",
        args: &[],
        usage: "[--uid N] [--gid N] [--caps cap,...] [--root DIR] [--bind SRC:DST[:ro]] [--net none|allow=PEERS] [--mem SIZE] [--store SIZE] -- cmd args...",
        about: "run a Linux program with bounded capabilities, network peers, memory and store writes",
        run: crate::linux::sandbox::command,
    },
    Command {
        name: "linux",
        args: &[&["hello", "busybox"]],
        usage: "[name|/path] [args...]",
        about: "list boot modules, or run a Linux x86-64 binary (a boot module, or a static or dynamic ELF by path from the VFS)",
        run: crate::linux::command,
    },
    Command {
        name: "apps",
        args: &[],
        usage: "",
        about: "the WASM apps running: id, name, state, thread, fuel, slices, memory (KiB), windows",
        run: crate::app::apps,
    },
    Command {
        name: "run",
        args: &[&["--without"]],
        usage: "[--without <grant>] <app> [args...]",
        about: "start a WASM app (alone: the bundled apps' names)",
        run: crate::app::run,
    },
    Command { name: "kill", args: &[], usage: "<id>", about: "end a WASM app", run: crate::app::kill },
    Command {
        name: "desktop",
        args: &[&["status", "check", "spin", "counter", "tick", "hold", "release"]],
        usage: "[status|check|spin|counter|tick|hold <window>|release <window>]",
        about: "start or resume the desktop (status: one record; counter: the toolkit's demo; check, spin, tick, hold, release: for the tests)",
        run: crate::desktop::command,
    },
    Command {
        name: "wayland",
        args: &[&["start", "stop", "status"]],
        usage: "start|stop|status",
        about: "the in-kernel Wayland server",
        run: crate::wayland::command,
    },
    Command {
        name: "theme",
        args: &[&["light", "dark"]],
        usage: "[light|dark]",
        about: "the desktop's theme, or switch it (light, dark)",
        run: crate::desktop::theme_command,
    },
    Command {
        name: "windows",
        args: &[],
        usage: "",
        about: "the desktop's windows, front to back: id, title, frame, z, focus, owner, events lost, keys",
        run: crate::desktop::windows_command,
    },
    Command {
        name: "ui",
        args: &[&["tree", "invoke"]],
        usage: "tree [window] | invoke <node> <action> [args]",
        about: "the desktop's automation tree: its nodes as records, or an action on one (press, set_value, select, focus, close)",
        run: crate::ui::command,
    },
    Command {
        name: "mandelbrot",
        args: &[],
        usage: "",
        about: "the Mandelbrot set, drawn by one CPU then by all of them; a key ends it",
        run: crate::demo::mandelbrot,
    },
    Command {
        name: "life",
        args: &[&lumen_demo::life::NAMES],
        usage: "[pattern] [generations]",
        about: "Conway's Game of Life (default gun; generations: stop after that many, a key ends it early):",
        run: crate::demo::life,
    },
    Command {
        name: "beep",
        args: &[],
        usage: "[hz] [ms]",
        about: "a square-wave beep (default 440 Hz for 200 ms), played while the shell goes on",
        run: crate::sound::beep_command,
    },
    Command {
        name: "play",
        args: &[],
        usage: "<melody>",
        about: "play notes, e.g. t=140 C4/8 E4/8 G4/4 r/8 (w=sine changes the waveform; q or Ctrl-C stops it)",
        run: crate::sound::play_command,
    },
    Command {
        name: "volume",
        args: &[],
        usage: "[percent]",
        about: "the volume of new sounds",
        run: crate::sound::volume_command,
    },
    Command {
        name: "sound",
        args: &[],
        usage: "",
        about: "the sound device, its format and what it played",
        run: crate::sound::sound_command,
    },
    Command { name: "seq", args: &[], usage: "<n>", about: "print 1 to n, a line each", run: seq },
    Command { name: "sleep", args: &[], usage: "<ms>", about: "wait that long (guest time)", run: sleep },
    Command {
        name: "random",
        args: &[],
        usage: "[bytes | --stats]",
        about: "random bytes in hex (default 16, up to 4096) from the pool RDRAND and/or virtio-rng feed; \
                --stats: its sources and counters",
        run: random,
    },
    Command { name: "uptime", args: &[], usage: "", about: "nanoseconds since the TSC started", run: uptime },
    Command {
        name: "clocks",
        args: &[],
        usage: "",
        about: "the TSC's frequency, measured again against each clock",
        run: clocks,
    },
    Command {
        name: "cpus",
        args: &[],
        usage: "",
        about: "each CPU: its scheduler, ticks, how busy, threads",
        run: sysinfo::cpus,
    },
    Command {
        name: "mem",
        args: &[],
        usage: "",
        about: "physical frames, the heap and kernel stacks (piped: in bytes)",
        run: sysinfo::mem,
    },
    Command {
        name: "irqs",
        args: &[],
        usage: "",
        about: "the I/O APIC's inputs decoded, and interrupts per vector (piped: the per-vector counts only)",
        run: sysinfo::irqs,
    },
    Command {
        name: "serial",
        args: &[&["poll"]],
        usage: "[poll]",
        about: "how COM1's input comes (by IRQ 4 or polled), and how the serial shell's waits ended (poll: poll/select safety-step hits, wakes, subscribers)",
        run: crate::serial_in::serial_command,
    },
    Command {
        name: "lspci",
        args: &[],
        usage: "",
        about: "the PCI functions found at boot: address, vendor and device ids, class, name, driver",
        run: sysinfo::lspci,
    },
    Command {
        name: "passthrough",
        args: &[],
        usage: "",
        about: "PCI passthrough groups, interrupt counts, resets and DMA block",
        run: |ctx, args| {
            if !args.is_empty() {
                return ctx.fail("usage: passthrough");
            }
            let _ = crate::pci::passthrough::shell_report(ctx.out);
        },
    },
    Command {
        name: "blk",
        args: &[&["read", "write", "flush"]],
        usage: "[read <id> <lba> [sectors] | write <id> <lba> <hex> [sectors] | flush <id>]",
        about: "block devices (read, write, flush: raw 512-byte sector I/O)",
        run: crate::blk::command,
    },
    Command {
        name: "snap",
        args: &[&["status", "list", "commit"]],
        usage: snap::SNAP_USAGE.split_at("usage: snap ".len()).1,
        about: "volume snapshots: take one, show status/list, or commit layers into base",
        run: snap::snap_command,
    },
    Command {
        name: "undo",
        args: &[&["all"]],
        usage: snap::UNDO_USAGE.split_at("usage: undo ".len()).1,
        about: "roll the root volume back live to a snapshot (latest, `all` = first, or N)",
        run: snap::undo_command,
    },
    Command {
        name: "mount",
        args: &[],
        usage: "",
        about: "active VFS mounts (target, filesystem, dev, mode; a tmpfs quota's used and limit bytes)",
        run: crate::vfs::mount_command,
    },
    Command {
        name: "sync",
        args: &[],
        usage: "",
        about: "flush all dirty page caches, filesystems, and block caches",
        run: crate::vfs::sync_command,
    },
    Command {
        name: "vfstest",
        args: &[&[
            "stat",
            "cat",
            "read",
            "write",
            "write-pattern",
            "verify-pattern",
            "mkdir",
            "symlink",
            "readlink",
            "chmod",
            "truncate",
            "unlink",
            "rmdir",
            "rename",
            "ls",
            "fsync",
            "dev-tmp-proc",
        ]],
        usage: "<op> [args...]",
        about: "exercise VFS filesystems (/tmp, /dev, /proc, ext4)",
        run: crate::vfs::vfstest_command,
    },
    Command {
        name: "mouse",
        args: &[&["hold", "release", "events"]],
        usage: "[hold|release|events [n]]",
        about: "the tablet: where the pointer is, the buttons held, the wheels (hold: stop reading it until release; \
                events: the newest frames)",
        run: sysinfo::mouse,
    },
    Command {
        name: "dmesg",
        args: &[],
        usage: "",
        about: "the newest log lines, as serial printed them",
        run: sysinfo::dmesg,
    },
    Command {
        name: "date",
        args: &[],
        usage: "",
        about: "the date and time from the RTC (taken as UTC)",
        run: sysinfo::date,
    },
    Command {
        name: "top",
        args: &[],
        usage: "[frames]",
        about: "CPUs, interrupts, heap and threads each second (q quits)",
        run: sysinfo::top,
    },
    Command {
        name: "perf",
        args: &[&["top", "burn"]],
        usage: "top [n] [--samples N] [--threads] | burn [cpu|stop]",
        about: "sample the CPUs on the timer tick: the top functions (or threads), idle apart; burn: a busy loop to profile",
        run: crate::perf::command,
    },
    Command { name: "history", args: &[], usage: "", about: "the lines entered on this console", run: history },
    Command {
        name: "threads",
        args: &[],
        usage: "",
        about: "each thread: its CPU, state and the ticks it ran",
        run: sysinfo::threads,
    },
    Command {
        name: "ps",
        args: &[],
        usage: "",
        about: "each Linux process: its pid, parent, threads' tids and states, and name",
        run: sysinfo::ps,
    },
    Command {
        name: "grep",
        args: &[],
        usage: "<text>",
        about: "after a |: the lines (or rows) containing text",
        run: |ctx, _| pipe::needs_input(ctx, "grep"),
    },
    Command {
        name: "where",
        args: &[&[], &lumen_shell::pipe::OPS],
        usage: "<column> <op> <value>",
        about: "after a |: the rows whose column compares with value by op (~: contains)",
        run: |ctx, _| pipe::needs_input(ctx, "where"),
    },
    Command {
        name: "sort",
        args: &[&[], &["desc"]],
        usage: "<column> [desc]",
        about: "after a |: the rows in that column's order",
        run: |ctx, _| pipe::needs_input(ctx, "sort"),
    },
    Command {
        name: "first",
        args: &[],
        usage: "<n>",
        about: "after a |: the first n lines (or rows)",
        run: |ctx, _| pipe::needs_input(ctx, "first"),
    },
    Command {
        name: "count",
        args: &[],
        usage: "",
        about: "after a |: how many lines (or rows)",
        run: |ctx, _| pipe::needs_input(ctx, "count"),
    },
    Command {
        name: "select",
        args: &[],
        usage: "<column>...",
        about: "after a |: only those columns, in that order",
        run: |ctx, _| pipe::needs_input(ctx, "select"),
    },
    Command { name: "reboot", args: &[], usage: "", about: "restart the machine", run: reboot },
    Command { name: "shutdown", args: &[], usage: "", about: "power off (ACPI S5)", run: shutdown },
    Command { name: "exit", args: &[], usage: "", about: "end QEMU (only with lumen.qemu_exit)", run: exit },
    Command {
        name: "net",
        args: &[&["selftest"]],
        usage: "[selftest]",
        about: "network device, addresses, lease, counts and sockets; selftest: ARP to 10.0.2.2",
        run: crate::net::virtio_net::command,
    },
    Command {
        name: "audit",
        args: &[&["head", "verify"]],
        usage: "[head | verify [HASH]]",
        about: "last audit records, trusted head, or on-disk chain verification",
        run: audit::command,
    },
    Command {
        name: "agent",
        args: &[],
        usage: "--api A:P [--mem SIZE] [--store SIZE] -- task | stop N | allow N.R A:P | deny N.R | undo [K|all]",
        about: "sandboxed background agent (defaults: 512 MiB memory, 64 MiB store) and whole-volume undo",
        run: crate::linux::process::agent::command,
    },
]);

/// Split `line` into words and run the command the first names (one line
/// of error if it can't be split or no command has that name), or the
/// pipeline it is (`cpus | count`: `pipe.rs`).
pub fn run(line: &str, ctx: &mut Ctx<'_>) {
    run_in(&COMMANDS, line, ctx);
}

/// [`run`] with the commands in `table`.
pub(super) fn run_in(table: &Table<Run>, line: &str, ctx: &mut Ctx<'_>) {
    let stages = match words::split_pipeline(line) {
        Ok(stages) => stages,
        Err(e) => {
            return ctx.fail(format_args!("syntax error: {e}"));
        }
    };
    match stages.as_slice() {
        [] => {}
        [words] => {
            let (name, args) = words.split_first().expect("split_pipeline gives no empty command");
            match table.find(name) {
                Some(command) => run_command(command, ctx, args),
                None => unknown(ctx, name),
            }
        }
        _ => pipe::run(table, &stages, ctx),
    }
}

/// Say no command is called `name`.
pub(super) fn unknown(ctx: &mut Ctx<'_>, name: &str) {
    ctx.fail(format_args!("unknown command: {name} (try 'help')"));
}

/// Run `command` with `args`. It gets a canvas owner of its own (on the
/// console's virtual terminal, if it is one); when it returns, a canvas it
/// left behind (kept in a static, leaked) is taken back, so the screen
/// doesn't stay frozen. A canvas held by a command on another console isn't
/// this one's, and stays.
pub(super) fn run_command(command: &Command<Run>, ctx: &mut Ctx<'_>, args: &[String]) {
    // (A command run from inside another, e.g. by a script, gets its own
    // owner too, and the outer one's is back afterwards.)
    let outer = ctx.owner;
    ctx.owner = outer.renew();
    (command.run)(ctx, args);
    if crate::term::reclaim_canvas(ctx.owner) {
        log::warn!(target: "shell", "{} left the screen paused; took it back", command.name);
    }
    ctx.owner = outer;
}

/// The only argument as a number, if there is exactly one and it is one.
fn number<T: core::str::FromStr>(args: &[String]) -> Option<T> {
    match args {
        [arg] => arg.parse().ok(),
        _ => None,
    }
}

/// Where `help`'s descriptions start.
const HELP_COLUMN: usize = 20;

/// Every command with its usage and what it does, then the keys. An
/// `about` ending in `:` is followed by the words its first argument can
/// be. Built in a `String` first (nothing may allocate while writing to the
/// screen: see `Ctx::out`), then written in one write, so another CPU's log
/// line can't land inside it.
fn help(ctx: &mut Ctx<'_>, _: &[String]) {
    let mut text = String::from("commands:\n");
    for c in COMMANDS.0 {
        let start = text.len();
        let _ = write!(text, "  {} {}", c.name, c.usage);
        let mut width = text.len() - start;
        if width >= HELP_COLUMN {
            text.push('\n');
            width = 0;
        }
        text.extend(core::iter::repeat_n(' ', HELP_COLUMN - width));
        text.push_str(c.about);
        if c.about.ends_with(':') {
            for word in c.args.first().copied().unwrap_or_default() {
                let _ = write!(text, " {word}");
            }
        }
        text.push('\n');
    }
    text.push_str("pipes: a command's output through filters, e.g. irqs | where count > 0 | sort count desc\n");
    text.push_str(
        "keys: Tab completes; Up/Down history; Ctrl-U/W delete, Ctrl-C drops the line; \
         the cursor keys, Home/End, Delete, Ctrl-A/E/B/F/D/K and Ctrl-L on the screen (or serial with lumen.ansi)\n",
    );
    let _ = ctx.out.write_str(&text);
}

fn echo(ctx: &mut Ctx<'_>, args: &[String]) {
    let _ = writeln!(ctx.out, "{}", args.join(" "));
}

fn int3(ctx: &mut Ctx<'_>, _: &[String]) {
    // SAFETY: #BP is handled and returns (see idt::lumen_exception_dispatch).
    unsafe { asm!("int3") };
    let n = arch::idt::BREAKPOINTS.load(core::sync::atomic::Ordering::Relaxed);
    let _ = writeln!(ctx.out, "breakpoints taken: {n}");
}

fn trace(ctx: &mut Ctx<'_>, args: &[String]) {
    match args.first().map(String::as_str) {
        Some("runq") => return xray::runq(ctx, &args[1..]),
        Some("xray") => return xray::events(ctx, &args[1..]),
        Some("linux") => return xray::linux(ctx, &args[1..]),
        _ => {}
    }
    let n = if args.is_empty() { Some(16) } else { number(args) };
    let Some(n) = n else {
        return ctx.fail(TRACE_USAGE);
    };
    let Some(ring) = crate::trace::ring_for(arch::cpu_index()) else {
        return ctx.fail("trace: this CPU has no ring");
    };
    let _ = crate::trace::write_report(ctx.out, ring, n, "");
}

fn heap(ctx: &mut Ctx<'_>, _: &[String]) {
    let _ = crate::mm::heap::write_stats(ctx.out);
}

fn ticks(ctx: &mut Ctx<'_>, _: &[String]) {
    let s = arch::idt::strays();
    let _ = writeln!(
        ctx.out,
        "ticks: {} (spurious {}, unexpected {}, local APIC errors {})",
        crate::time::ticks(),
        s.spurious,
        s.unexpected,
        s.lapic_errors
    );
}

/// `kbd`: the keyboard's layout, route and counts (and its ring's newest
/// key event), or why there is none; `kbd events [n]`: the key ring's
/// newest events. Its line is parsed by `KBD_STATS`
/// (tests/scenarios/test_input.py) and `KBD_COUNTS`
/// (tools/harness/lumen_harness/gui.py): change them together.
fn kbd(ctx: &mut Ctx<'_>, args: &[String]) {
    match args {
        [] => {}
        [a, rest @ ..] if a == "events" => {
            let table = sysinfo::kbd_events(rest);
            // (The note only above a table: a usage line or a missing
            // keyboard says it all.)
            if let (Ok(_), Some(note)) = (&table, sysinfo::records_note("kbd")) {
                let _ = writeln!(ctx.out, "{note}");
            }
            return sysinfo::print_table(ctx, table);
        }
        _ => return ctx.fail("usage: kbd [events [n]]"),
    }
    let k = crate::keyboard::stats();
    let route = match sysinfo::kbd_route(&k) {
        Ok(route) => route,
        Err(why) => {
            let _ = writeln!(ctx.out, "{why}");
            return;
        }
    };
    let _ = writeln!(
        ctx.out,
        "kbd: layout {}, IRQ {} (vector {:#x}), {} interrupts, {} bytes, {} presses, {} held, {} dropped, {} \
         undecoded, {} line errors, {} skipped at setup, newest key event {}",
        k.layout,
        route.irq(),
        route.vector(),
        k.irqs,
        k.bytes,
        k.presses,
        k.held,
        k.dropped,
        k.undecoded,
        k.line_errors,
        k.skipped,
        crate::input::KEYS.newest().get()
    );
}

/// `term`: the shown virtual terminal; `term text`: its rows, each after a
/// `|`, then a summary line.
fn term(ctx: &mut Ctx<'_>, args: &[String]) {
    const NONE: &str = "term: no terminal (no usable framebuffer, or one too small)";
    let out = &mut *ctx.out;
    match args {
        [] => {
            let _ = match crate::term::status() {
                Some(t) => writeln!(
                    out,
                    "term: {}x{}, cursor ({}, {}){}, scrollback {}/{} lines, view {} lines up, \
                     top row \"{}\", {} cells drawn{}",
                    t.cols,
                    t.rows,
                    t.cursor.col,
                    t.cursor.row,
                    if t.cursor.visible { "" } else { " hidden" },
                    t.scrollback,
                    t.capacity,
                    t.view,
                    t.top_row,
                    t.cells_drawn,
                    if t.paused { ", paused (a command is drawing)" } else { "" }
                ),
                None => return ctx.fail(NONE),
            };
        }
        [arg] if arg == "text" => match crate::term::view_text() {
            Some(view) => write_view(out, &view),
            None => ctx.fail(NONE),
        },
        [arg, id] if arg == "text" => match id.parse() {
            Ok(id) => match crate::termwin::view_text(id) {
                Ok(view) => write_view(out, &view),
                Err(e) => ctx.fail(format_args!("term text: {e}")),
            },
            Err(_) => ctx.fail(TERM_USAGE),
        },
        [arg, id, cols, rows] if arg == "size" => {
            let (Ok(id), Ok(cols), Ok(rows)) = (id.parse::<u32>(), cols.parse::<usize>(), rows.parse::<usize>()) else {
                return ctx.fail(TERM_USAGE);
            };
            match crate::termwin::resize(id, cols, rows) {
                Ok(()) => {
                    let _ = writeln!(out, "term size: window {id} {cols}x{rows}");
                }
                Err(e) => ctx.fail(format_args!("term size: {e}")),
            }
        }
        _ => ctx.fail(TERM_USAGE),
    }
}

const TERM_USAGE: &str = "usage: term [text [window] | size <window> <cols> <rows>]";

/// `term text`'s rows, each after a `|`, then its summary line (parsed by
/// tools/harness/lumen_harness/screen.py: change them together).
fn write_view(out: &mut dyn super::Console, view: &crate::term::ViewText) {
    for row in &view.rows {
        let _ = writeln!(out, "|{row}");
    }
    let _ = match view.cursor {
        Some(c) => writeln!(out, "term text: {} rows, cursor ({}, {})", view.rows.len(), c.col, c.row),
        None => writeln!(out, "term text: {} rows, cursor below the view", view.rows.len()),
    };
}

/// `terminal`: open a terminal window (#155), or `terminal linux [cmd args...]`
/// for a PTY terminal window (#652).
fn terminal(ctx: &mut Ctx<'_>, args: &[String]) {
    let opened = match args {
        [] => crate::termwin::open(),
        [kind, rest @ ..] if kind == "linux" => crate::termwin::open_pty(rest),
        _ => return ctx.fail("usage: terminal [linux [cmd args...]]"),
    };
    match opened {
        Ok(id) => {
            let _ = writeln!(ctx.out, "terminal: window {id}");
        }
        Err(e) => ctx.fail(format_args!("terminal: {e}")),
    }
}

/// `vt`'s usage line.
const VT_USAGE: &str = "usage: vt [n] (n from 1 to 4)";

/// `vt`: which virtual terminal is shown, keys each dropped (its shell
/// behind) and discarded (no shell), and switches refused; `vt <n>`: show
/// terminal `n` (1 to `term::VTS`), unless a command has the screen.
fn vt(ctx: &mut Ctx<'_>, args: &[String]) {
    use crate::term::VTS;
    let wanted = match args {
        [] => None,
        [n] => match n.parse::<usize>() {
            Ok(n @ 1..=VTS) => Some(n),
            _ => return ctx.fail(VT_USAGE),
        },
        _ => return ctx.fail(VT_USAGE),
    };
    let Some(t) = crate::term::status() else {
        return ctx.fail("vt: no terminal");
    };
    match wanted {
        None => {
            let s = crate::vt::stats();
            let out = &mut *ctx.out;
            let _ = write!(out, "vt: terminal {} of {VTS} shown (Alt+F1 to F{VTS} switch); keys dropped", t.shown + 1);
            for d in s.dropped {
                let _ = write!(out, " {d}");
            }
            let _ = write!(out, ", discarded");
            for d in s.discarded {
                let _ = write!(out, " {d}");
            }
            let _ = writeln!(out, "; {} switches refused, {} keys to the desktop", s.refused, s.to_desktop);
        }
        Some(n) => match crate::vt::show(n - 1) {
            Ok(()) => {
                let _ = writeln!(ctx.out, "vt: terminal {n} shown");
            }
            Err(e) => ctx.fail(format_args!("vt: not showing terminal {n}: {e}")),
        },
    }
}

/// Whether the console takes escape codes; if not, `name` says why (in a
/// pipeline, or a plain console) and fails.
fn takes_escapes(ctx: &mut Ctx<'_>, name: &str) -> bool {
    if ctx.piped() {
        ctx.fail(format_args!("{name}: escape codes don't go into a pipeline"));
    } else if !ctx.ansi {
        ctx.fail(format_args!("{name}: this console is plain text (boot with lumen.ansi for escape codes)"));
    }
    ctx.ansi && !ctx.piped()
}

fn clear(ctx: &mut Ctx<'_>, _: &[String]) {
    // Home, erase the screen, erase the scrollback.
    if takes_escapes(ctx, "clear") {
        let _ = ctx.out.write_str("\x1b[H\x1b[2J\x1b[3J");
    }
}

/// A colour test pattern: the 16 named colours as backgrounds (`48;5;n`)
/// and as text (SGR 30-37 and 90-97), the 6x6x6 cube and the grey ramp
/// (256-colour SGR), bold, inverse and a truecolor gradient; then
/// `colors: done`.
fn colors(ctx: &mut Ctx<'_>, _: &[String]) {
    if !takes_escapes(ctx, "colors") {
        return;
    }
    let s = &mut *ctx.out;
    let _ = write!(s, "16 colours  ");
    for i in 0..16 {
        let _ = write!(s, "\x1b[48;5;{i}m   ");
        if i == 7 {
            let _ = write!(s, "\x1b[0m ");
        }
    }
    let _ = write!(s, "\x1b[0m\r\ntext        ");
    for i in 0..8 {
        let _ = write!(s, "\x1b[3{i}mAa\x1b[9{i}mAa ");
    }
    let _ = write!(s, "\x1b[0m\r\n");
    for g in 0..6 {
        let _ = write!(s, "{}", if g == 0 { "256 colours " } else { "            " });
        for r in 0..6 {
            for b in 0..6 {
                let _ = write!(s, "\x1b[48;5;{}m  ", 16 + 36 * r + 6 * g + b);
            }
            let _ = write!(s, "\x1b[0m ");
        }
        let _ = write!(s, "\r\n");
    }
    let _ = write!(s, "grey ramp   ");
    for i in 232..=255 {
        let _ = write!(s, "\x1b[48;5;{i}m  ");
    }
    let _ = write!(
        s,
        "\x1b[0m\r\nattributes  \x1b[1mbold\x1b[0m \x1b[7minverse\x1b[0m \x1b[1;7;94mboth\x1b[0m \x1b[1;91mbright\x1b[0m\r\ntruecolor   "
    );
    for i in 0..48 {
        let v = i * 255 / 47;
        let _ = write!(s, "\x1b[48;2;{v};{};{}m ", 255 - v, (v / 2) + 64);
    }
    let _ = write!(s, "\x1b[0m\r\n");
    let _ = writeln!(s, "colors: done");
}

fn seq(ctx: &mut Ctx<'_>, args: &[String]) {
    match number::<u32>(args) {
        Some(n) if n <= 10_000 => {
            for i in 1..=n {
                let _ = writeln!(ctx.out, "{i}");
            }
        }
        _ => ctx.fail("usage: seq <n> (up to 10000)"),
    }
}

/// `random`'s default and largest byte counts.
const RANDOM_BYTES: usize = 16;
const RANDOM_MAX: usize = 4096;

fn random(ctx: &mut Ctx<'_>, args: &[String]) {
    if matches!(args, [a] if a == "--stats") {
        let _ = writeln!(ctx.out, "rng: sources: {}; {}", crate::rng::sources(), crate::rng::stats());
        return;
    }
    let n = if args.is_empty() { Some(RANDOM_BYTES) } else { number::<usize>(args) };
    let Some(n) = n.filter(|n| (1..=RANDOM_MAX).contains(n)) else {
        return ctx.fail(format_args!("usage: random [bytes | --stats] (bytes: 1 to {RANDOM_MAX})"));
    };
    match random_hex(n) {
        Ok(hex) => {
            let _ = writeln!(ctx.out, "{hex}");
        }
        Err(e) => ctx.fail(format_args!("random: {e}")),
    }
}

/// `n` random bytes as lowercase hex.
fn random_hex(n: usize) -> Result<String, crate::rng::NoSource> {
    let mut bytes = alloc::vec![0u8; n];
    crate::rng::fill(&mut bytes)?;
    let mut s = String::with_capacity(2 * n);
    for b in &bytes {
        let _ = write!(s, "{b:02x}");
    }
    Ok(s)
}

fn sleep(ctx: &mut Ctx<'_>, args: &[String]) {
    match number::<u64>(args) {
        Some(ms) if ms <= 60_000 => {
            crate::time::sleep(ms * 1_000_000);
            let _ = writeln!(ctx.out, "slept {ms} ms");
        }
        _ => ctx.fail("usage: sleep <ms> (up to 60000)"),
    }
}

fn uptime(ctx: &mut Ctx<'_>, _: &[String]) {
    let _ = writeln!(ctx.out, "uptime: {} ns", crate::time::now_ns());
}

/// The TSC's boot calibration, and its frequency measured again now against
/// the PIT and the HPET (the tests compare them), each with how far off its
/// median can be (`time::Calibration::median_bound_ppm`).
fn clocks(ctx: &mut Ctx<'_>, _: &[String]) {
    use crate::time::{self, Reference};
    let (Some(tsc), Some(reference), Some(boot)) = (time::tsc(), time::reference(), time::boot_calibration()) else {
        return ctx.fail("clocks: the TSC isn't calibrated");
    };
    let out = &mut *ctx.out;
    let boot_ppm = boot.median_bound_ppm();
    let _ = write!(out, "clocks: tsc {} Hz (against the {reference} at boot, within {boot_ppm} ppm)", tsc.hz());
    let measured = [Reference::Pit, Reference::Hpet].map(|r| (r, time::measure(r)));
    for (r, m) in &measured {
        let _ = match m {
            Some(Ok(cal)) => write!(out, "; {r} {} Hz within {} ppm", cal.hz, cal.median_bound_ppm()),
            Some(Err(e)) => write!(out, "; {r} failed ({e})"),
            None => write!(out, "; {r} none"),
        };
    }
    let _ = writeln!(out);
    // The windows behind those, for diagnosing: `clocks: windows: boot <cal>;
    // pit <cal>; hpet <cal>` (a failed or missing one left out), each `<cal>`
    // a time::Calibration (`<hz> Hz [<w> ...] retook <n>`).
    let _ = write!(out, "clocks: windows: boot {boot}");
    for (r, m) in &measured {
        if let Some(Ok(cal)) = m {
            let _ = write!(out, "; {r} {cal}");
        }
    }
    let _ = writeln!(out);
}

fn history(ctx: &mut Ctx<'_>, _: &[String]) {
    for (n, line) in ctx.history.numbered() {
        let _ = writeln!(ctx.out, "{n:5}  {line}");
    }
}

/// Refuse in a pipeline (`name`: the command), where the announcement it
/// makes before going would be lost; whether it did.
fn refuse_in_pipeline(ctx: &mut Ctx<'_>, name: &str) -> bool {
    if ctx.piped() {
        ctx.fail(format_args!("{name}: not in a pipeline"));
    }
    ctx.piped()
}

/// How `reboot` or `shutdown` takes the machine down: its command name and
/// what it says it is doing (`reboot: restarting`, `shutdown: powering
/// off`), kept together so the two can't be paired wrongly.
#[derive(Clone, Copy)]
enum Going {
    Restart,
    PowerOff,
}

impl Going {
    fn command(self) -> &'static str {
        match self {
            Going::Restart => "reboot",
            Going::PowerOff => "shutdown",
        }
    }

    fn doing(self) -> &'static str {
        match self {
            Going::Restart => "restarting",
            Going::PowerOff => "powering off",
        }
    }
}

/// Before `going` takes the machine down: every filesystem flushed by the
/// `sync` closure (`vfs::sync_all` outside the ktest, #352), while this
/// thread can still sleep (`power::reboot` turns interrupts off for good),
/// then the announcement.
///
/// A failed sync is a warning on serial (whichever console ran the command:
/// a window's or a virtual terminal's output may never show before the
/// machine goes) and a line on the console, and the command goes on anyway.
/// The block cache writes its dirty blocks back in block order and stops at
/// the first that fails, before the device flush: the blocks ahead of it
/// reached the device but were never flushed, and it and the ones after it
/// are lost. On `ext4` that failure makes the volume read-only
/// (`errors=remount-ro`, #349): it writes nothing more, so this sync
/// returns `EIO`, and so does every later one, and staying up saves
/// nothing; the log's ERROR line says so. Refusing to go down would only make a disk
/// that failed keep the machine up.
fn sync_then_announce(ctx: &mut Ctx<'_>, going: Going, sync: impl FnOnce() -> Result<(), lumen_vfs::VfsError>) {
    let (command, doing) = (going.command(), going.doing());
    if let Err(e) = sync() {
        log::warn!(target: "power", "{command}: sync failed: {e:?}; {doing} anyway");
        ctx.fail(format_args!("{command}: sync failed: {e:?} (the log says what failed); {doing} anyway"));
    }
    let _ = writeln!(ctx.out, "{command}: {doing}");
}

fn reboot(ctx: &mut Ctx<'_>, _: &[String]) {
    if refuse_in_pipeline(ctx, "reboot") {
        return;
    }
    sync_then_announce(ctx, Going::Restart, crate::vfs::sync_all);
    crate::power::reboot()
}

/// Power off, or say why it can't be done or didn't happen. The
/// filesystems are synced only when there is a way to power off (a refused
/// `shutdown` leaves the machine up, as it was).
fn shutdown(ctx: &mut Ctx<'_>, _: &[String]) {
    if refuse_in_pipeline(ctx, "shutdown") {
        return;
    }
    let why = match crate::power::power_off_plan() {
        Ok(plan) => {
            sync_then_announce(ctx, Going::PowerOff, crate::vfs::sync_all);
            crate::power::power_off(plan)
        }
        Err(why) => why,
    };
    ctx.fail(format_args!("shutdown: can't power off: {why}"));
}

fn exit(ctx: &mut Ctx<'_>, _: &[String]) {
    if crate::cmdline::qemu_exit_enabled() {
        arch::qemu::exit(arch::qemu::ExitCode::Success);
    }
    ctx.fail("exit: lumen.qemu_exit not set");
}

crate::ktest!(
    fn power_commands_sync_once_then_announce() {
        // `reboot` and `shutdown` sync once, then announce themselves; a
        // failed sync adds one line before the announcement (and a warning
        // on serial, which test_ktest counts) and they go on (#352).
        use crate::kassert_eq;
        let history = lumen_shell::History::new(0);
        let expected = [
            (Going::Restart, false, "reboot: restarting\n"),
            (Going::PowerOff, false, "shutdown: powering off\n"),
            (
                Going::Restart,
                true,
                "reboot: sync failed: Io (the log says what failed); restarting anyway\nreboot: restarting\n",
            ),
            (
                Going::PowerOff,
                true,
                "shutdown: sync failed: Io (the log says what failed); powering off anyway\nshutdown: powering off\n",
            ),
        ];
        for (going, fails, text) in expected {
            let mut console = super::Captured::default();
            let mut syncs = 0;
            let sync = || {
                syncs += 1;
                if fails { Err(lumen_vfs::VfsError::Io) } else { Ok(()) }
            };
            sync_then_announce(&mut Ctx::new(&mut console, false, &history), going, sync);
            kassert_eq!(syncs, 1);
            kassert_eq!(console.text.as_str(), text);
        }
        Ok(())
    }
);

crate::ktest!(
    fn help_lists_every_command_once() {
        // Every command in the table has a line in `help` and a
        // description, and no name is in the table twice (`find` would take
        // the first).
        use crate::{kassert, kassert_eq};
        let mut console = super::Captured::default();
        let history = lumen_shell::History::new(0);
        help(&mut Ctx::new(&mut console, false, &history), &[]);
        let text = console.text;
        for (i, c) in COMMANDS.0.iter().enumerate() {
            let helped = text.lines().any(|l| l.starts_with(&alloc::format!("  {} ", c.name)));
            let once = COMMANDS.0[..i].iter().all(|d| d.name != c.name);
            if !(helped && once) {
                crate::ktest::diag(format_args!("{}: in help {helped}, once {once}", c.name));
            }
            kassert!(helped && once && !c.about.is_empty());
        }
        // The layout: descriptions from `HELP_COLUMN` (20), a usage too long
        // for that wraps to it, and an `about` ending in `:` lists its first
        // argument's words.
        let lines: alloc::vec::Vec<&str> = text.lines().collect();
        kassert!(lines.contains(&"  echo <text>       print text"));
        let crash = lines.iter().position(|l| *l == "  crash <kind> [cpu|thread]").ok_or("no crash line")?;
        let kinds = alloc::format!(
            "{:HELP_COLUMN$}deliberate fault (on that CPU, or in a new thread): {}",
            "",
            crash::KINDS.join(" ")
        );
        kassert_eq!(lines.get(crash + 1).copied(), Some(kinds.as_str()));
        for c in COMMANDS.0.iter().filter(|c| c.name.len() + c.usage.len() + 3 < HELP_COLUMN) {
            let line = alloc::format!("{:HELP_COLUMN$}{}", alloc::format!("  {} {}", c.name, c.usage), c.about);
            kassert!(lines.iter().any(|l| l.starts_with(line.as_str())));
        }
        Ok(())
    }
);

crate::ktest!(
    fn a_command_s_canvas_is_taken_back_and_no_other() {
        // A canvas a command leaves behind is taken back when it returns;
        // one held by a command on another console (another owner) stays
        // while commands run and return here.
        use crate::kassert;
        use crate::term::{self, Owner};
        fn leak(ctx: &mut Ctx<'_>, _: &[String]) {
            if let Ok(canvas) = ctx.canvas() {
                core::mem::forget(canvas);
            }
        }
        fn nothing(_: &mut Ctx<'_>, _: &[String]) {}
        static TABLE: Table<Run> = Table(&[
            Command { name: "leak", args: &[], usage: "", about: "leak a canvas", run: leak },
            Command { name: "nothing", args: &[], usage: "", about: "do nothing", run: nothing },
        ]);
        let paused = || term::status().map(|s| s.paused).ok_or("no terminal");
        let mut console = super::Captured::default();
        let history = lumen_shell::History::new(0);
        let mut ctx = Ctx::new(&mut console, false, &history);
        run_in(&TABLE, "leak", &mut ctx);
        kassert!(!paused()?);
        let other = term::canvas(Owner::new()).map_err(|_| "no canvas")?;
        run_in(&TABLE, "nothing", &mut ctx);
        run_in(&TABLE, "leak", &mut ctx);
        kassert!(paused()? && other.is_live());
        drop(other);
        kassert!(!paused()?);
        Ok(())
    }
);

crate::ktest!(
    fn a_command_s_canvas_brings_its_terminal_to_the_front() {
        // A command run by the shell on the third virtual terminal's console
        // while the first is shown: its canvas shows the third, keys routed meanwhile go there
        // (not to the first), and once it is done the third stays shown.
        use crate::vt::{self, Routed};
        use crate::{kassert, kassert_eq, term};
        use core::sync::atomic::{AtomicUsize, Ordering};
        static SHOWN: AtomicUsize = AtomicUsize::new(usize::MAX);
        static ROUTED: crate::sync::SpinLock<Option<Routed>> = crate::sync::SpinLock::new(None);
        fn draw(ctx: &mut Ctx<'_>, _: &[String]) {
            let Ok(canvas) = ctx.canvas() else { return };
            SHOWN.store(term::shown(), Ordering::Relaxed);
            let mut rings = lumen_term::vt::Router::new();
            let routed = vt::route_key(&mut rings, crate::keyboard::Key::Char('q'), (1 << term::VTS) - 1);
            *ROUTED.lock() = Some(routed);
            drop(canvas);
        }
        static TABLE: Table<Run> =
            Table(&[Command { name: "draw", args: &[], usage: "", about: "draw on the screen", run: draw }]);
        kassert_eq!(term::shown(), 0);
        let _first = term::ShowFirstAfter;
        // The shell's own console for the third terminal (writing there).
        let mut console = super::Screen { vt: 2 };
        let history = lumen_shell::History::new(0);
        run_in(&TABLE, "draw", &mut Ctx::new(&mut console, true, &history));
        kassert_eq!(SHOWN.load(Ordering::Relaxed), 2);
        kassert_eq!(*ROUTED.lock(), Some(Routed::To(2)));
        kassert_eq!(term::shown(), 2);
        kassert!(!term::status().ok_or("no terminal")?.paused);
        Ok(())
    }
);

crate::ktest!(
    fn sandbox_store_command_reports_option_errors() {
        use crate::kassert;
        for (line, expected) in [
            ("sandbox --store 4K --uid 0 -- ignored", "sandbox: invalid ids or grant"),
            ("sandbox --store 1K -- ignored", "sandbox: invalid store size (bytes or K, M, G)"),
            ("sandbox --store 4K --store 8K -- ignored", "sandbox: repeated --store"),
            ("sandbox --store", "sandbox: missing option value"),
        ] {
            let text = super::pipe::run_line(line, &[]).0;
            kassert!(text.contains(expected));
        }
        Ok(())
    }
);
