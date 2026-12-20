# Using Lumen

A guide to booting Lumen in QEMU and using it: the shell, the virtual
terminals, the desktop and its apps, and Linux programs. It describes what
you can type. To see which features have automated tests, read
[STATUS.md](STATUS.md) (hard rule 1: a feature not listed there is not
known to work).

- [Booting](#booting)
- [The shell](#the-shell)
- [Virtual terminals](#virtual-terminals)
- [The desktop](#the-desktop)
- [WASM apps](#wasm-apps)
- [Linux programs](#linux-programs)
- [Looking inside the kernel](#looking-inside-the-kernel)
- [Sound, demos and scripts](#sound-demos-and-scripts)
- [Boot options](#boot-options)
- [Troubleshooting](#troubleshooting)

## Booting

```bash
make deps          # once: pinned Limine, OVMF, busybox, Alpine
make run           # build if needed, then boot in a QEMU window
```

`make run` takes these switches. Any value turns a switch on, `0`
included, so leave a switch out to keep it off:

| Switch | What it does |
|---|---|
| `DESKTOP=1` | boot straight into the desktop (`build/lumen-desktop.iso`) |
| `ROOTFS=1` | attach the Alpine root filesystem (`make rootfs` builds it first; see [Linux programs](#linux-programs)) |
| `GUI=1` | boot a fresh copy of the M12 GUI root filesystem (`build/alpine-gui.ext4` copied to `build/run/` on every run, so the guest's changes don't persist; built by `make rootfs-gui`; cannot be combined with `ROOTFS=1`) |
| `SNAP=1` | attach a 256 MiB snapshot store (`build/lumen-snapstore.img`, created by `tools/mksnapstore.py`) for `snap` and `undo` |
| `SOUND=1` | add virtio-sound on the host's audio, for `beep` and `play` (QEMU 8.2 or later; `LUMEN_AUDIO=<driver>` picks the audio driver) |
| `HEADLESS=1` | no window; use the serial shell only (over SSH, for example) |

For example, `make run DESKTOP=1 ROOTFS=1 SOUND=1`.

`make run` gives you two consoles:

- **The QEMU window** shows the screen: four virtual terminals and the
  desktop. It takes the keyboard and mouse.
- **Your host terminal** carries the serial line: the boot log, then a
  `lumen>` shell of its own.

To leave:

- `shutdown` powers the machine off (ACPI S5), and `reboot` restarts it.
- In the host terminal, **Ctrl-A x** quits QEMU at once, and **Ctrl-A c**
  switches to the QEMU monitor and back.
- `exit` works only on the test images (`lumen.qemu_exit`), not under
  `make run`.

QEMU's own log goes to `build/run/qemu.log`.

## The shell

Every console runs the same built-in shell. `help` lists every command
with its usage, and Tab completes command names and many arguments
(`crash <Tab>`, `run <Tab>`).

### Line editing

| Keys | Action |
|---|---|
| Up/Down, Ctrl-P/Ctrl-N | older and newer lines from the history (`history` lists them) |
| Left/Right, Ctrl-B/Ctrl-F | move the cursor\* |
| Home/End, Ctrl-A/Ctrl-E | jump to the start or end of the line\* |
| Backspace; Delete, Ctrl-D | delete before the cursor; at the cursor\* |
| Ctrl-U; Ctrl-K; Ctrl-W | delete to the start; to the end\*; the word before the cursor |
| Ctrl-C | drop the line, or stop a running command that waits for keys |
| Ctrl-L | clear the screen\* |
| Tab | complete |

\* Only on the screen and in terminal windows. The serial shell runs in
plain mode: the cursor stays at the end of the line. Boot with `lumen.ansi`
to give the serial shell full line editing (see
[Boot options](#boot-options)).

Words are quoted the way a POSIX shell quotes them (`'...'`, `"..."`,
backslashes), and `#` starts a comment.

### Pipelines

Many system commands output **records** (rows with named columns), not
plain text. Filters after a `|` work on either:

```text
cpus | where busy > 50          # rows whose column compares (=, !=, <, >, <=, >=; ~ means "contains")
threads | sort ticks desc | first 5
cpus | where cpu >= 1 | select cpu busy
lspci | grep virtio
dmesg | count
```

The filters are `grep <text>`, `where <column> <op> <value>`,
`sort <column> [desc]`, `first <n>`, `count` and `select <column>...`.

### Commands by topic

| Topic | Commands |
|---|---|
| Basics | `help`, `echo`, `clear`, `history`, `seq <n>`, `sleep <ms>`, `date`, `uptime` |
| Consoles | `vt [n]`, `term`, `terminal`, `colors` |
| Desktop | `desktop`, `theme [light\|dark]`, `windows`, `ui tree`, `ui invoke` |
| Apps | `run`, `apps`, `kill <id>` |
| Linux | `linux`, `sandbox`, `ps`, `mount`, `sync`, `snap`, `undo`, `audit`, `agent` |
| System | `cpus`, `mem`, `heap`, `threads`, `irqs`, `ticks`, `clocks`, `lspci`, `passthrough`, `blk`, `net`, `kbd`, `mouse`, `serial`, `random`, `dmesg` |
| Live views | `top`, `perf top`, `trace` |
| Fun | `life`, `mandelbrot`, `beep`, `play`, `volume`, `sound`, `rhai` |
| Power | `shutdown`, `reboot` |
| Testing the kernel | `crash`, `int3`, `usertest`, `wasm`, `font`, `vfstest`, `screenshot` |

## Virtual terminals

The screen has four virtual terminals, each with its own shell and
scrollback.

- **Alt+F1 to Alt+F4** show terminal 1 to 4. `vt <n>` does the same from
  the shell, and `vt` alone says which one is shown.
- **Shift+PageUp / Shift+PageDown** scroll the shown terminal back and
  forward.
- `clear` empties the screen and the scrollback.

A command that draws on the screen, such as `life`, `mandelbrot` or a
`rhai` drawing demo, takes over its terminal until a key ends it.

## The desktop

Type `desktop` in any shell, or boot with `make run DESKTOP=1`. The
desktop runs alongside the terminals:

- Alt+F1 to Alt+F4 switch back to a terminal. Your windows keep running,
  and `desktop` brings you back to them.
- `theme dark` and `theme light` switch the theme for every window.

### Mouse and windows

- Click a window to focus it and bring it to the front. Keys go to the
  focused window.
- Drag a window by its title bar.
- The title bar has a minimize button `_` and a close button `x`.
- The **taskbar** runs along the bottom. On the left is the **Launcher**
  menu, then a button for each window (a click restores the window, raises
  it and gives it focus), and on the right a clock.

The Launcher opens a **Terminal** window, which runs its own shell, as the
`terminal` command does. When an ext4 rootfs is mounted, it also lists
**Linux terminal**, which opens a PTY terminal window running `/bin/sh -l`
over `/dev/pts/N` (or run `terminal linux [cmd args...]` from the shell, and
`term size <window> <cols> <rows>` to resize a PTY window — note that
`term size` takes a window id while `ui invoke` takes a node id). PTY
processes start with `TERM=vt100`, `HOME=/`, and
`PATH=/usr/local/bin:/bin:/usr/bin` (`TERM` stays `vt100` in M11, so
terminfo-driven programs like `vim` run without colour; readline programs
like `bash` map Delete, Home and F5+ through `/etc/inputrc`, while `vim`
under `TERM=vt100` may not recognise them). Closing a PTY window hangs up the
master and kills every remaining process in its session within 2 s, `nohup`
background jobs included. The Launcher also
opens **Mandelbrot**, **Life** and **Counter**, the toolkit demo, and starts
each bundled app that may open windows.

### Scripting the desktop

Every window publishes an automation tree: buttons, labels, lists, text fields
and terminal grids (`role = terminal`), as records. Scripts and the tests use
it the way a person uses the mouse:

```text
windows                               # windows from front to back: id, title, focus, ...
ui tree                               # every node of every window
ui tree <window>                      # one window's nodes
ui invoke <node> press                # press a button, as a click does
ui invoke <node> set_value 42         # also: select, focus, close
ui invoke <node> type "stty size"     # type bytes into a terminal node
ui invoke <node> key Enter            # send a named key (Enter, Escape, Ctrl+c, Up, F5, ...)
ui invoke <node> resize 100x30        # resize a PTY terminal window (cols x rows)
```

## WASM apps

Apps are WebAssembly modules that run sandboxed inside the kernel. Each
one runs on its own thread with a fuel budget, a fixed amount of memory,
and only the capabilities ("grants") its manifest asks for. A buggy app
can end itself, never the kernel.

Most apps open a window, so start the desktop first.

```text
run                         # list the bundled apps
run calculator              # start one; it prints the app's id
apps                        # running apps: id, state, fuel, memory, windows
kill <id>                   # end an app
run --without time clock    # withhold a grant (time, desktop or trace)
```

| App | What it is | Keys |
|---|---|---|
| `calculator` | a calculator with exact decimals | digits, `. + - * / =`, Enter (`=`), Backspace, Escape (clear) |
| `clock` | an analog clock face and the time, from the RTC (UTC) | none |
| `comet` | an original snake-style game | the arrow keys steer |
| `editor` | a text editor (the text lives in memory) | arrows, Home/End, PageUp/PageDown, Ctrl+Z undo, Ctrl+Y redo; `run editor --no-blink` keeps the cursor solid |
| `life` | Conway's Game of Life with a list of patterns | the Start, Stop and Step buttons |
| `viewer` | an image viewer for its bundled PNGs | the arrow keys pan a large image |
| `xray` | a live view from the kernel's trace rings: the CPU page shows at most eight lanes (CPUs 0–7), with `CPUs 0-7 of 0-<last> shown` beyond that; Linux streams cover every CPU (Linux tracing is global and off by default, so the Linux page stays empty until `Trace all` is pressed or `trace linux on [pid]` is run) | the Pause, Resume, CPU/Linux tab, and Trace all / Trace off buttons |
| `template` | the starting point for `make app NAME=<name>` | shows the keys you type |

To write your own app, run `make app NAME=foo`. It copies
`apps/template` to `apps/foo`, and `make build` bundles it into the
kernel.

## Linux programs

Lumen runs unmodified x86-64 Linux binaries.

The stack registry has 512 slots, with five permanent stacks per started CPU
and one per spawned thread. At 32 CPUs, 160 slots are permanent, leaving 352
for kernel and user thread stacks. User-thread creation stops at 480 occupied
slots (32 reserved for kernel use): at most 320 user-thread stacks at 32 CPUs,
or 360 at 24 CPUs, minus slots used by other kernel threads. A stack allocation
failure makes `fork`/`clone` return `EAGAIN`; fewer started CPUs leave more slots.

Every Linux exec receives `[vvar]` and `[vdso]` mappings and `AT_SYSINFO_EHDR`.
The boot line `INFO  vdso: clock <tsc|off>, getcpu <rdpid|rdtscp|syscall>`
reports the enabled fast paths; unsupported operations use syscalls.

**Without a disk**, two programs come built into the boot image:

```text
linux                              # list the boot modules
linux hello
linux busybox cat /proc/version
```

**With the Alpine root filesystem**, you get a full userland:

```bash
make rootfs           # builds build/alpine-rootfs.ext4 (the Alpine minirootfs)
make run ROOTFS=1
```

The kernel mounts the disk's ext4 volume at `/`, then adds `/tmp`, `/dev`,
`/proc` and `/dev/pts`. Run programs by path:

```text
linux /bin/busybox ash -i          # an interactive shell (Ctrl-D or `exit` leaves it)
linux /bin/busybox ls -l /etc
ps                                 # Linux processes: pid, parent, threads, name
mount                              # what is mounted where
sync                               # write everything to the disk
```

Use `sandbox` to launch a program with a separate non-root identity and
private mount and network namespaces (#653, #656, #657):

```text
sandbox -- /bin/busybox id
sandbox --uid 1001 --gid 1001 -- /bin/busybox ash -i
sandbox --caps net_bind_service -- m11_cred --exec-self
sandbox --root /srv/box --bind /srv/data:/data:ro -- m11_escape
sandbox --net allow=10.0.2.100:7/tcp --mem 32M -- m11_net
```

Networking defaults to `--net none`: only private IPv4/IPv6 loopback is
available; external destinations return `ENETUNREACH`. `--net allow=IP[/PREFIX]:PORT[-PORT][/tcp|udp|any],…` grants
external peers through the boot uplink; bracket IPv6 addresses. A denied
peer returns `EACCES`. The machine's own address (for example 10.0.2.15)
requires an exact host rule, not a containing subnet. Wildcard or non-loopback TCP listeners and ICMP
are refused with an uplink. Bind/send/connect fixes a socket to private
loopback or the uplink; a later destination requiring the other stack
returns `ENETUNREACH`. An unconnected UDP wildcard bind with port zero
can re-home on its first allowed external send or connect, acquiring a new
ephemeral port. A successful loopback send or connect fixes it to its own
stack; a denied destination or failed migration preserves eligibility.
This supports DNS with `--net allow=10.0.2.3/32:53/udp`; explicit ports,
connected sockets and TCP cannot re-home. Private explicit non-loopback
binds return `EADDRNOTAVAIL`. The uplink supports IPv4 and IPv4-mapped peers
from dual-stack IPv6 sockets; native IPv6 peers return `ENETUNREACH` because
eth0 has no IPv6 address. Abstract UNIX socket names are private too.

`--mem SIZE` limits resident pages plus user page tables for the process
and its descendants, across fork and exec. Sizes are page-aligned bytes or
uppercase `K`, `M`, `G` binary units; repeated `--mem` is refused. Page tables may overshoot slightly;
the next page reservation sees that charge. On exhaustion the largest
member is killed; processes outside the budget are not candidates unless
the whole machine runs out of frames. This does not bound kernel heap,
pipe/socket buffers, unmapped page cache or tmpfs contents. Without
`--mem` there is no per-sandbox memory limit.

`sandbox --store SIZE` sets a snapshot write quota for the process and its
descendants, across fork and exec. A plain sandbox has no default; `agent`
defaults to 64 MiB, overridden by `--store SIZE`. The SIZE grammar is the
same as `--mem`; repeats are refused. The limit is clamped to the snapshot
store's pool size, with a shell message when reduced; the agent identifies
when its default was clamped. Without a store, `sandbox --store` is accepted
and inert, also reported by one shell line. `agent` needs a store to start.

A distinct 4 KiB inode page costs one block while a snapshot exists.
Rewrites in the same Open layer are free even after fsync; after `snap`,
rewriting a page costs a block again. A sandbox at its limit stays refused
after `snap`. Deleting or truncating returns no quota. `undo <id>` puts the
count back to what the sandbox had been charged when snapshot `<id>` was
taken; `undo all` and `snap commit` put it at 0. A sandbox that reached its
limit before the newest snapshot is still refused after undoing only that
snapshot. With no layer, nothing is charged. ENOSPC (or a short write)
means the request exceeds the quota, without making the volume read-only. `df`/`statfs` does not show this quota.

Growing truncate counts every page of the new range, sparse ones too:
`truncate -s 1G` under the agent's 64 MiB default returns ENOSPC. Shrinking
truncate charges a kept partial tail when it writes that page; aligned
shrinks, truncate(0), O_TRUNC and unlink are not refused by the quota.
Fallocate extensions and shared writable file faults also count. Refused
userspace mapped stores deliver SIGBUS; kernel stores into a refused
mapping (such as `read()` into it) return EFAULT, as on Linux. The page set
uses kernel heap outside the memory budget, at most 16 bytes per block of
the clamped limit plus fixed layer accounting. Failure to grow it returns
ENOMEM for write/truncate; a shared write fault instead enters the fault
path's out-of-memory handling. Both log a warning.

Metadata and data written outside this write path (long symlink targets
and directory blocks) are not charged. Page keys survive shrink: rewriting
after truncate/O_TRUNC is free even if ext4 allocates blocks not yet in the
Open layer, bounded by the pre-snapshot data the sandbox may modify.
Sandboxes without `--store`, unsandboxed processes and these uncharged
writes can still fill the store. A quota binds to one snapshot volume;
writes to another snapshot volume get ENOSPC only while it has layers.
Tmpfs keeps its separate quota.

The default uid is 100000 plus the sandbox number; the gid defaults to that
uid and supplementary groups are empty. Sandbox numbers restart each boot;
with a persistent disk, sandbox N can access files left by sandbox N from
an earlier boot. UID 0, gids below 1000, gid 99000 (reserved for agent
sessions, including when implied by `--uid 99000` without `--gid`), and a
uid held by another live process are refused. Capabilities default to empty;
only `net_bind_service` and `ipc_lock` may be granted. The grant survives
exec, while `no_new_privs` prevents set-user-ID programs from raising
privilege. Without `--root`, a fresh tmpfs root contains read-only binds of
`/bin`, `/lib`, `/usr` and `/etc`; `/srv`, `/home`, `/run` and `/var` are absent.
`--root DIR` uses a persistent directory, and repeatable `--bind SRC:DST[:ro]`
adds a subtree or file at an absolute destination inside it. Binds are
`nosuid,nodev`, preserving all source restrictions and adding `ro` when
requested. Mountpoint symlinks are refused.
Every launch gets fresh `/tmp`, `/proc` and a limited `/dev`; the old root
is detached before exec without creating a `/.old-root` directory. A read-only
`--root` works when the mountpoint directories already exist. The command
waits for the sandbox to exit, then removes its default `/tmp/.sandbox-N`
mountpoint; a supplied `--root DIR` remains. The log's `root DIR` names the
host-side directory used for the root. Network isolation remains S3.
Programs start with just their three console file descriptors.

Executable paths resolve inside the sandbox root. For example,
`--root /srv/box -- /usr/local/bin/m11_escape` loads
`/srv/box/usr/local/bin/m11_escape` on the host. A probe name such as
`m11_escape` uses `/usr/local/bin` inside that root. Boot-module names such
as `busybox` load the bundled module; its later path lookups still use the
sandbox root.

Root Linux programs can use busybox `unshare -m`, `mount --bind`,
`mount -o remount,bind,ro`, `pivot_root`, `chroot` and `nsenter -t PID -m`.
`/proc/PID/mountinfo` and `mounts` describe that process's namespace.
Mount propagation is private only; shared/slave/unbindable and `MS_MOVE`
are rejected. New tmpfs, proc, devfs and the shared devpts are supported;
mounting another ext4 block device is not. `chroot` deliberately leaves
cwd unchanged, so it is not a confinement mechanism on its own.

The disk is attached read-write, so changes persist in
`build/alpine-rootfs.ext4`. To start over with a fresh image, delete it and
run `make rootfs` again.

**Block-level volume snapshots** (`make run ROOTFS=1 SNAP=1`, #655, #658): attaching
a snapshot store lets you snapshot, commit, and live-undo the entire root ext4
volume while keeping the base disk frozen:

```text
snap [label]                       # take a snapshot and print its id (max 64 layers, refused past 90% store use)
snap status                        # store size and use, layer count, open layer blocks, clean mark
snap list                          # snapshot id, state, parent, blocks, time, label
snap commit                        # fold every layer into the base volume and empty the store
undo [all | <id>]                  # roll the volume back live to latest, first (`all`), or snapshot <id> (restores immediately without reboot)
```

`undo` keeps snapshot `<id>` intact, drops every snapshot above it, and empties
the Open layer after `<id>`, so you can undo back to `<id>` again (and later
snapshots are deleted). Clean `has_journal` volumes undo normally; a volume
whose journal needs recovery mounts read-only and refuses `undo`. Running
programs keep working: files that existed before the snapshot refresh to their
pre-snapshot bytes, while open handles to files created after the snapshot
answer `ESTALE` (and their mappings deliver `SIGBUS`).

**Audit log** (#660, also requires the snapshot store):

```text
audit                              # last 16 records, with escaped payloads and queue-drop counts
audit head                         # trusted current sequence and SHA-256 head
audit verify                       # re-read the chain and report the first corrupt sequence
audit verify HASH                  # also compare the current head against a 64-digit anchor
```

Refused `sandbox --net allow=...` connects generate `denied_connect` records,
rate-limited with the sandbox WARN. Record times are nanoseconds since boot;
sequence numbers continue across boots. Records live outside the volume
snapshots and survive live undo and reboot. Each sector append is flushed;
the 16 MiB region holds 32,768 records and never wraps. A full region or device
failure refuses appends of all kinds, with one ERROR explaining the cause.
A write/flush failure latches until reboot and makes the paired volume read-only;
a boot read failure latches appends only. A store without flush support refuses
appends without making the volume read-only. A lone invalid final slot followed only
by zeros is ignored with a boot WARN. Verification accepts the preceding head, and
the next append reuses that uncommitted slot. Interior damage refuses appends until
the store is reformatted, which also discards the log;
`audit head` labels the refusal rather than presenting that prefix as healthy.
Without a saved head, verification detects corruption but cannot detect a
validly rewritten or removed tail. `audit verify HASH` compares the current head:
a saved anchor is from the moment it was saved and will mismatch after more appends.
Save the value from `audit head`; userspace
can imitate serial log lines. The payload's first eight bytes are an
authenticated little-endian queue-drop count (shown separately); kernel
producers have 392 bytes for their event data. A full queue drops denied
connects and includes their count in the first record successfully enqueued after
the losses. A failed append restores its carried drop count; a failed
`denied_connect` adds one more drop. Oversized formatted denials are truncated to fit.
The agent field is
the sandbox id (0 outside a sandbox), saturated to u32::MAX on overflow.

Create or inspect a store image on the host with `tools/mksnapstore.py <path>`
and `tools/mksnapstore.py --dump <path>`. Raw `blk write` refuses both the
snapshot store and the snapshotted base volume. Clean `shutdown` and `reboot`
persist the Open layer and set the `clean` mark so writes survive across the
restart; an abrupt crash or the shell `exit` command (`lumen.qemu_exit`) never
sets the clean mark, so the next boot empties the Open layer back to the last
snapshot (reporting the Open layer's block count as of the last clean shutdown).

**The developer image** adds gcc, g++, make, git, sqlite3, vim, curl,
python3 and ruby. `make run` doesn't attach it, so boot it through the
harness:

```bash
make deps-dev rootfs-dev
PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness run \
    --iso build/lumen.iso --rootfs build/alpine-dev.ext4
```

```text
linux /usr/bin/python3 -c "print(2 ** 100)"
linux /bin/busybox ash -i          # then: cc, make, git, vim, sqlite3, ...
```

`make run` keeps QEMU's default NIC. Lumen has no native driver for
that card, so the boot stack waits for a device. Only the harness setting
`net_model="none"` suppresses the default NIC with `-nic none`. A trusted process can supply Ethernet frames through
`/dev/net/tun` (#745). Open it read/write and use `TUNSETIFF` with
`IFF_TAP | IFF_NO_PI` and an empty name or `eth0`. Each read or write
transfers one Ethernet frame of up to 1514 bytes. A short read discards
the rest of the frame. Writes of 1515 through 65536 bytes consume the
entire input and report its length on success, but discard the frame
and count one RX drop. Larger writes fail with `EINVAL`. The two queues
hold 16 frames each.
An attached pump must provide the connection to a network.

Only unsandboxed root with `CAP_NET_ADMIN` in the initial user and
network namespaces can use the device. A native NIC owns `eth0` even
when its link is down. Closing the last descriptor lowers carrier and
flushes the queues. Reattaching restarts DHCP by default or reinstalls
the boot setting, for example
`lumen.net=10.0.2.20/24,gw=10.0.2.2,dns=10.0.2.3`.
`lumen.net=off` disables attachment. Use `net` or read
`/proc/lumen/net` for link and lease state, generations, queue depths
and cumulative drops. `net selftest` requires virtio-net.

After `make build iso rootfs`, run
`uv run pytest tests/scenarios/test_net.py -k test_tun`.
The harness uses `net_model="none"` (`-nic none`) and RNG for the
no-NIC boots. `test_tun_ktests` selects
`lumen.ktest=lumen_kernel::vfs::tun::,lumen_kernel::net::stack::tun_`
with `lumen.net=dhcp`. `test_tun_access_control` checks permissions,
inheritance and exclusive ownership, including separate native and
disabled boots. `test_tun_static_restart` exchanges ARP frames with
`/usr/local/bin/tun-probe` before and after closing the last descriptor.

**The GUI image** (M12, #695) adds `weston-simple-shm` (filtered from
`weston-clients`) and the static `wl_probe` client. The in-kernel Wayland
server (#696) displays shared-memory toplevels on the desktop:

```bash
make deps-gui rootfs-gui
make run DESKTOP=1 GUI=1
```

At the Lumen shell:

```text
wayland start
terminal linux /usr/bin/weston-simple-shm
wayland status
wayland stop
```

The separate heavy apps image (#698) contains `foot`, DejaVu fonts and
`gtk3-demo`, with pinned GTK startup caches:

```bash
make iso deps-gui-apps rootfs-gui-apps
cp build/alpine-gui-apps.ext4 build/alpine-gui-apps-run.ext4
PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness run \
    --iso build/lumen.iso --rootfs build/alpine-gui-apps-run.ext4
```

The apps image filters `ncurses-terminfo` to foot's three entries, avoiding
case collisions when staging on macOS. Boot a copy as above so a writable
guest session leaves the reproducible master image intact.

Start `desktop`, then `wayland start`, then
`terminal linux /usr/bin/foot --title=foot /bin/sh` or
`terminal linux /usr/bin/gtk3-demo`. The heavy scenarios measure their
in-guest startup; the GTK scenario fails on any protocol error.
The bridge composites synchronized/desynchronized subsurfaces, negotiates
server-side decorations, and accepts data-device objects without offering
clipboard or drag-and-drop data. Replaced selections are cancelled; refused
drags are cancelled for v3 sources. `wl_probe sub` is the deterministic blended
pixel probe in both GUI images.

Wayland logs also distinguish accept failures (`WARN wayland: accept: errno N`),
refused credentials or thread creation (`refusing client pid P: <why>`, with pid 0
when `SO_PEERCRED` fails), and socket failures (`disconnected: errno N`).
`hangup` covers EPIPE, ECONNRESET, EOF and a zero-byte send.
An encoder invariant failure is `ERROR wayland: client pid P: encoder bug: …`
with disconnect reason `encoder bug`; an error event that cannot be encoded is a
rate-limited `WARN wayland: client pid P: error event: …`. A socket failure while
flushing that event uses its socket reason without this warning. No-event codec
reasons are `oversized message`, `too many descriptors`,
`truncated message or unconsumed descriptors` and `invalid object-map operation`.
Refusal, backlog, accept and error-event warnings each have their own one-second
rate limit.

`start` or `stop` during startup replies `wayland: starting`.

`wayland start` needs the desktop (run `desktop` first if it was not started
at boot). It listens on `/tmp/wayland-0`; Linux processes and PTY terminals
receive `XDG_RUNTIME_DIR=/tmp` and `WAYLAND_DISPLAY=wayland-0`. `status`
shows each client's pid, uid, object/window counts, commits and frame
callbacks. `stop` joins the server threads, closes every client window and
removes the socket, so another `start` works. An existing socket path is
refused with its owner's uid. Sandboxed apps have a separate `/tmp` and
cannot connect.

The bridge supports `wl_shm` toplevels, copied damage, frame callbacks, window
titles, minimize, close, and `wl_seat` keyboard/pointer input (#697) using the
boot keyboard layout's compiled XKB keymap (`lumen.keymap=`), ungrabbed pointer
hover, and `wl_pointer.set_cursor`. Subsurfaces and clipboard support belong to
later M12 lanes. `ui tree` exposes a `surface` child with its pid, size, commits
and frames; its actions are `focus`, `type <text>`, and `key <name>` (using the
same key names as `terminal`, e.g. `Enter`, `Escape`, `Ctrl+c`). `type` and
`key` refuse unfocused windows (`ui invoke: not focused`), clients without a
`wl_keyboard` (`ui invoke: no keyboard`), held character keys (`ui invoke: key held`),
texts longer than 256 characters, and characters the boot layout cannot type (including dead keys: `^` and `` ` `` on
`de`; `^`, `` ` `` and `~` on `no` and `se`). Note that on `jp`, `jp106`'s `<CAPS>` maps to
`[Eisu_toggle, Caps_Lock]` while Lumen reports `Lock` on a plain press.
Each stroke is queued whole; a full client buffer during `type` reports
`ui invoke: client buffer full after <n> characters`.
`terminal linux /usr/local/bin/wl_probe paint` displays
the test pattern, `terminal linux /usr/local/bin/wl_probe seat` logs seat input
events, and `linux /usr/local/bin/wl_probe frames 3` checks three presents.

## Looking inside the kernel

Lumen is a teaching OS, so most of its state can be read from the shell:

| Command | Shows |
|---|---|
| `cpus` | each CPU's scheduler, ticks, load and threads; CPUs halted past the cap or for lack of memory |
| `threads`, `ps` | kernel threads; Linux processes |
| `mem`, `heap` | physical frames, the heap and its free list, kernel stacks |
| `irqs`, `ticks` | I/O APIC inputs and interrupt counts; MSI rows `msi <pci>` and MSI-X rows `msix <pci> #<entry>`; timer ticks |
| `passthrough` | First shows a `layout` line saved at boot for each mixed-model opt-in (provisional AX211), including refused and quarantined claims. Then shows `/proc/lumen/passthrough`, one live line per claimed function with group, Bus Master, MSI-X, vectors, counts, BARs and DMA block state |
| `lspci`, `blk`, `net` | PCI devices and drivers; block devices with kind (`virtio`, `nvme`, `part`) and address (`n<ns>`, `p<n>`), plus a `serial` column (`-` if unavailable); the network device |
| `top` | CPUs, interrupts, heap and threads once a second (`q` quits) |
| `perf top` | the functions the CPUs spend their time in, sampled on the timer tick |
| `trace [n]` | this CPU's last trace events; `trace xray <cpu>` one CPU's; `trace linux on [pid] \| off` toggles Linux workload tracing; `trace linux counts <pid>` prints nonzero syscall counters as `<number> <name> <count>` after tracing is enabled (vDSO fast paths do not increment them) |
| `dmesg` | the newest log lines |

`crash <kind>` faults on purpose and prints a symbolized crash report:
try `crash pf` (a page fault), `crash ud`, `crash gp`, `crash df` or
`crash panic`. Tab after `crash ` lists every kind. Add `thread` to fault
in a new kernel thread instead of the shell's.

## Sound, demos and scripts

```text
life                     # Conway's Game of Life in the terminal (life <pattern> [generations])
mandelbrot               # drawn by one CPU, then by all of them
beep 880 300             # a square wave: Hz and milliseconds (needs SOUND=1)
play t=140 C4/8 E4/8 G4/4 r/8    # a melody; w=sine changes the waveform; q stops it
volume 50
rhai                     # a rhai scripting REPL
rhai -e "40 + 2"
rhai demo fib            # built-in demos (Tab after `rhai demo ` lists them)
```

Rhai scripts can read the machine (`cpus()`, `mem()`, `uptime()`,
`trace(n)`, `random()`), and can `beep` and draw on the terminal
(`draw_pixel`, `draw_rect`, `draw_text`, `clear`). Ctrl-C stops a script.

## Boot options

Kernel command-line flags are baked into the ISO by `CMDLINE`. The ISO is
rebuilt only when its inputs change, so delete it first:

```bash
rm -f build/lumen.iso && make run CMDLINE="lumen.ansi lumen.keymap=uk"
```

The flags stay in `build/lumen.iso` until it is rebuilt. Run
`rm -f build/lumen.iso && make run` to go back to the defaults.

| Flag | Effect |
|---|---|
| `lumen.passthrough=ssss:bb:dd.f@vvvv:dddd[,...]` | Reserve up to four validated PCI functions by hex address and vendor/device IDs. Defaults to none. |
| `lumen.passthrough_mem=<MiB>` | One shared contiguous DMA block below 4 GiB. Decimal 16–512, default 128, at most a quarter of usable RAM. |
| `lumen.writable=<serial>[,<serial>...]` | allow writes to all namespaces on the named NVMe controllers (default read-only), first occurrence wins |
| `lumen.root=PARTUUID=<guid>` | select exactly one GPT partition (case-insensitive GUID); bad value, no match, duplicate, not-ext4 or unmountable selections log an error and use tmpfs. Snapshot stores must share its parent disk. GPT parents and disks unreadable at registration refuse raw writes, with distinct protection messages. |
| `lumen.ansi` | full line editing on the serial shell |
| `lumen.keymap=<name>` | keyboard layout: `us` (default), `uk`, `de`, `fr`, `no`, `se`, `jp`, `dvorak`, `colemak` |
| `lumen.theme=<light\|dark>` | the desktop's theme at boot |
| `lumen.desktop` | start the desktop at boot (what `DESKTOP=1` does) |
| `lumen.max_cpus=<n>` | CPU limit including the boot CPU (default 32, digits only, 1–32); first occurrence wins. Invalid values warn and are ignored. Keeps APs in Limine's MADT order; excess CPUs halt. |
| `lumen.log=<level>` | log level: `error`, `warn`, `info`, `debug`, `trace` |

**PCI passthrough (#733).** Use only with trusted devices and drivers. There
is no IOMMU to confine DMA. Check the address and IDs in `lspci` before
booting with, for example, `lumen.passthrough=0000:00:10.0@1b36:0010`.
The validated models are QEMU NVMe and QEMU igb (Intel 82576).
The provisional Intel AX211 entry also requires an exact match for the
subsystem, revision, BAR and MSI-X layout.
The slot and IDs identify a model at a location.
**Another controller of the same model in that slot also matches.** Naming
the wrong slot can pass through the root disk and bypass `lumen.writable=`.
Keep the root disk on virtio-blk, as the harness does.

Matching the address and IDs establishes identity only. An invalid entry,
an identity mismatch or a policy refusal (for example, no FLR support)
logs a warning and leaves the controller available to native drivers.
A readable BAR mismatch during AX211 preflight also refuses the claim.
For a mixed-model refusal, one warning repeats the saved `layout` line.
On failure, `boot_bar0` identifies the BAR size and attributes recorded
at enumeration. A successful claim resets the controller. An unreadable
register, a change during DMA stop, a BAR mismatch on a dedicated model
or a failed reset quarantines it. Both successful and quarantined claims
exclude native probing. A quarantine logs an error without an additional
warning that the entry was ignored.

Check `lspci` for `passthrough (noiommu-0)` (the number is the zero-based
entry position) or `passthrough (quarantined: <why>)`. Run `passthrough`
to check the reset and reservation. Unreadable registers show `unknown`.
A failed reservation logs an error and shows `block=unavailable` while
the controller stays claimed. Without a reserved DMA block, devfs
omits VFIO. With a matching claim and reservation, devfs publishes
`/dev/vfio/vfio` and `/dev/vfio/noiommu-<n>` (the entry position), owned
by root with mode `0600`. A quarantined group returns `EIO` on open.

Opening and using these descriptors requires effective uid 0 and
`CAP_SYS_RAWIO` in the initial user namespace, outside a sandbox. Every
task sharing a device mapping must retain that authority. Exec closes
the descriptors, and `SCM_RIGHTS` cannot transfer them.

**NVMe write authorization (#725).** Use the `serial` column in `blk`.
Partitions inherit the controller serial. Only the first `lumen.writable=`
counts. Matches are exact and case-sensitive after trimming trailing spaces
and NUL bytes from the device field. Empty values and empty serials never
authorize writes. Serials containing commas or spaces cannot be named.
Unnamed controllers reject raw `blk write` and their filesystems mount
read-only. A volume also mounts read-only if its store is read-only.
The kernel skips unrelated read-only stores.

Use `shutdown` or `reboot` to notify every healthy NVMe controller, including
read-only ones. Ctrl-A x and crashes send no notice. If ACPI S5 returns,
PCI still shows notified controllers as bound, but subsequent I/O fails
until reboot.

With `LUMEN_HW_PROFILE=native` or `blk_model="nvme"`, the test harness
adds one `lumen.writable=` for attached disks, excluding a read-only root.
Set `Devices.nvme_writable` to a tuple of serials to override the list, `()` for an empty value, or `"omit"` to
boot without the option. Naming `lumen-nvme0` explicitly with
`blk_readonly=True` raises `ValueError`.

CPU limits (#724): `lumen.max_cpus=<n>` in the kernel command line caps the
number of CPUs started, including the boot CPU; valid values are 1 through 32
(default 32). Values must contain only ASCII digits; invalid values warn
and are ignored. The first occurrence wins, even when invalid. A cap keeps
the boot CPU and then APs in Limine's MADT order. An AP halted for lack of
memory still counts toward the cap; its index stays empty. CPUs past the
cap halt on their bootloader stacks; `cpus` lists each started CPU's scheduler, ticks,
load and threads and reports CPUs halted past the cap or for lack of memory
(as does `top`). Lumen uses xAPIC;
the boot log reports the APIC mode Limine handed over.

## Troubleshooting

- **The screen doesn't react to keys.** Click into the QEMU window so it
  has the keyboard. The serial shell on your host terminal works
  regardless.
- **The mouse pointer doesn't show.** It is drawn after the first time
  the mouse moves over the window.
- **`rootfs image not found`.** Run `make rootfs` (or `make rootfs-dev`)
  first.
- **QEMU exits with 1 when `SOUND=1` is set.** The host's audio driver
  may be missing. `qemu-system-x86_64 -audiodev help` lists the drivers,
  and `LUMEN_AUDIO=<driver>` picks one.
- **The kernel crashed.** The report on serial names the faulting
  function. To debug it, run `make debug`, which starts QEMU paused with
  gdb attached at `kmain`. [CLAUDE.md](../CLAUDE.md) explains how to read
  the test artifacts.

**Userspace Claude agent** (M11 C2, #661): build the optional image with
`make deps-agent rootfs-agent`. It contains the official Anthropic SDK and
Node from the pinned runtimes image. Today the agent runs end to end only in
the mock scenario (which attaches virtio-net, a snapshot store, the per-run CA
and 2 GiB of RAM; the agent refuses to start unless at least 61 of the 64
layers are free):

```bash
make deps-agent rootfs-agent
uv run pytest tests/scenarios/test_agent.py -k userspace_agent
```

Before launching, install `/etc/lumen-agent.env` on the rootfs image as
root-owned with no group or other access (`mode & 0o077 == 0`, e.g. `0600` or
`0400`). The kernel shell cannot create mode-0600 files, so install it from the
host with `debugfs` (as `test_agent.py` does):

```bash
debugfs -w -R 'write /path/to/agent.env /etc/lumen-agent.env' build/alpine-agent.ext4
debugfs -w -R 'set_inode_field /etc/lumen-agent.env mode 0100600' build/alpine-agent.ext4
```

`/etc/lumen-agent.env` is a literal `NAME=value` file (at most 4 KiB, valid
UTF-8, no shell quotes or expansion); `#` comment lines and blank lines are
ignored. Only `ANTHROPIC_API_KEY` (required) and `ANTHROPIC_MODEL` (optional;
defaults to `claude-sonnet-5-5`) are accepted—any unknown key, duplicate key,
empty value or ASCII control byte refuses launch. The kernel reads it before
entering the sandbox and places its entries in Node's environment;
`/etc/lumen-agent.env` is outside the sandbox's mounts, `agent.mjs` strips
`ANTHROPIC_*` before spawning `run` children, and Lumen has no
`/proc/<pid>/environ`, `mem` or ptrace, so the key is reachable only inside
Node (`dumpable` stays 0 so Node's other `/proc/<pid>` entries remain
root-owned). The key is still in Node's memory: this is the interim
configuration until the keychain exists. The mock scenario installs
`ANTHROPIC_API_KEY=lumen-dummy` and `ANTHROPIC_MODEL=mock`.

```text
agent --api 10.0.2.100:8443 -- write hello.txt and test network authority
agent allow 1.1 10.0.2.100:80
agent deny 1.1
agent stop 1
agent undo all
agent undo 2
```

`--api` sets `ANTHROPIC_BASE_URL=https://A:P` and initially permits only that
exact routable TCP peer (unspecified, broadcast, multicast and loopback IPv4
addresses are refused for both `--api` and grants). `--api` takes an IP whose
server certificate must name that IP in its SAN, so reaching a real API
endpoint requires a proxy with an IP certificate; the mock fixture installs its
per-run CA, and Node uses `/etc/ssl/certs/ca-certificates.crt` as
`NODE_EXTRA_CA_CERTS`. A grant prompt names the peer and request; `allow` must
repeat both exactly. Denial is a tool result, while a failed snapshot or audit
append stops the agent loop. Each tool first requests a snapshot (at most 60).
A hung store may block an audit append indefinitely, as with `audit` itself;
`agent stop` waits until the agent leaves a hung audit append, and launching an
agent holds the launch lock across `session_start` so a hung store blocks
`sandbox` and `agent` as well.

The agent runs in the background with a new uid and the shared primary group
`99000`, no capabilities, no new privileges, private mount/network
namespaces, a default 512 MiB memory budget and a default 64 MiB store quota.
`--mem SIZE` and `--store SIZE` override those defaults. `/srv/agent` is its
writable `/`; `/bin`, `/lib`, `/usr`, and `/etc/ssl` are read-only binds. Its stdin is `/dev/null`,
and stdout/stderr are prefixed `[agent N]` with control bytes escaped. It has
no controlling terminal. Its private fd 3 is closed on exec and cannot be
reopened through procfs.

Only one agent may be active against this shared workspace. At launch
`/srv/agent` is set to `uid:99000` mode `02775` and `agent.mjs` sets umask
`002`, so files created with default modes are `0664` and directories `02775`
inheriting group `99000`. Later sessions can edit, rename and delete them,
while isolation outside `/srv/agent` is unchanged.

An entry a tool creates or chmods without group write (`mktemp -p .`,
`mkdir -m 700`, an unpacked archive) cannot be modified in place by later
sessions, and a later session, not being the owner, cannot chmod it. Launch
does not walk or re-chown existing entries either: files and directories
created by a Lumen build without the shared agent group (`uidN:uidN`,
`0644`/`0755`) keep their owner and mode. A later session can rename, remove
or replace such a file where it sits in a group-writable directory (the
workspace root has no sticky bit); such a directory can be removed only when
empty. The user can hand these entries to group `99000` from the kernel shell
with busybox `chgrp`/`chmod`, and must leave the root-owned directories at
the workspace root (`bin`, `lib`, `usr`, `etc`, `tmp`, `proc`, `dev`) as they
are.

`agent stop` and agent exit kill every live process carrying that session's
sandbox uid (including `setsid` descendants) before releasing the slot.
`agent undo` uses the most recent session's step snapshots and always restores
the **whole volume**, including unrelated processes' changes: `undo K` restores
the volume as it was *before* step K ran, `all` restores before step 1, and no
argument restores before the latest step (undoing only the last tool). Session
numbers, sandbox ids and step mappings restart on each boot, so the persistent
audit log's `agent` field is unique only within a boot.

## Linux Kernel Library (X1, #732)

LKL runs Linux 6.18 as an ordinary x86-64 program on Lumen. The optional
Alpine image keeps its six static programs under `/opt/lkl/`. The boot,
disk and PCI DMA tests need no passthrough device.

Install the regular build prerequisites and dependencies, including `uv`.
The lock tool needs Python 3.11 or newer for `tomllib`. The make targets
use `uv run --frozen python` to select the project's Python (currently 3.12+).
For a published release, fetch and verify the archive before staging it.

```bash
make deps
make deps-zig
make deps-lkl
make build iso rootfs-lkl
uv run --frozen pytest tests/scenarios/test_lkl.py -x
```

The disk-backed scenarios skip if the asset or image is missing or the release tag
and archive digest in `/opt/lkl/RELEASE` are stale. Run `make rootfs-lkl`
after changing releases.

Each disk-backed scenario boots a private copy of `build/alpine-lkl.ext4` with 1 GiB
of RAM. The disk test creates a fresh 10 MiB ext4 image with a directory
that must appear in LKL's listing. To try the programs in the serial shell,
boot a writable copy of the master image.

```bash
cp build/alpine-lkl.ext4 build/alpine-lkl-run.ext4
PYTHONPATH=tools/harness uv run --frozen python -m lumen_harness run \
    --iso build/lumen.iso --rootfs build/alpine-lkl-run.ext4
```

```text
linux /opt/lkl/lkl-boot
linux /opt/lkl/lkl-kunit
```

`lkl-disk-vfio-pci` reads the passthrough NVMe disk for the digest test.
No-IOMMU passthrough
requires a trusted driver because a device can DMA anywhere in RAM.
The opt-in matches a PCI address and vendor/device IDs. Another card of
the same model in the same slot can match too. **Two QEMU NVMe controllers
can have identical IDs.** Selecting the root controller's BDF then passes
the ID check and hands the root disk to the driver. Passthrough gives
the driver direct control of the device, bypassing Lumen's
`lumen.writable=<serial>` guard. Keep the root on virtio-blk and use a
disposable NVMe disk.

### Networking through igb (#746)

The serial-shell example above boots without an igb device. To boot the
igb guest, use the `lkl_disk` and `boot` fixtures as shown in
[`test_igb_passthrough_network`](../tests/scenarios/test_lkl.py).
The `boot` fixture builds a custom ISO with the passthrough key.

Use a private LKL image on virtio-blk with 1 GiB RAM and virtio-rng.
The harness setting `net_model="igb"` puts the only NIC at slot 3 on
restricted user networking. Its key is `lumen.passthrough=0000:00:03.0@8086:10c9`.
Keep the native profile and passthrough NVMe off. The NVMe scenario
uses a separate guest with its controller at slot 0x10.

In that igb guest, run the fifth program from a Linux shell.

```sh
/opt/lkl/lkl-net --selftest
/opt/lkl/lkl-net -n noiommu0@0000:00:03.0 &
pid=$!
cat /proc/lumen/net
```

Wait for the matching NIC and TAP MACs and an active DHCP lease on
Lumen's `eth0`. LKL handles the driver and leaves its own interface
unaddressed. Run `kill -TERM "$pid"` and `wait "$pid"` for an orderly
stop. After closing TAP and before halting LKL, `lkl-net: post-close`
shows only the pump's group and BDF record from `/proc/lumen/passthrough`,
even with multiple claims. Expect `state=open`, `block=held`,
`bus_master=1`, `msix=1` and `bound=3` at that point. Check for
`lkl-net: joined=2 halted=1` and a zero exit status.

Run both offline HTTP scenarios with
`uv run --frozen pytest tests/scenarios/test_lkl.py -k test_igb_passthrough_network`.
`test_igb_passthrough_network` checks the download's SHA-256, RX and TX
MSI-X interrupts and orderly release. In
`test_igb_passthrough_network_kill_and_reuse`, SIGKILL interrupts traffic.
Before restarting, check for link down and no lease in `/proc/lumen/net`,
`state=free` and `block=free` in `passthrough`, and no `vfio-irq/0` in
`threads`. The second launch must acquire a lease, deliver fresh interrupts
on both queues and fetch a different file with its own SHA-256.

For WF0 (#754), run `/opt/lkl/lkl-net --positional -n noiommu0@0000:00:03.0`
in the same igb guest to exercise BAR reads and writes through file offsets.
DMA stays enabled. Expect `user_maps=0` in the live passthrough record.
After halt, look for positive read and write counts and `maps=0` on the
`lkl-net: positional` line. Ordinary igb runs map BARs. The separate
`--fail-pread` and `--fail-pwrite` checks report `latched=1` and exit 1.

### Wi-Fi on simulated radios (#754, #757)

Boot a private `lkl_disk` image as `_wifi_guest` in
`tests/scenarios/test_lkl.py` does. It calls `boot_with_virtio_rng` with
1 GiB RAM, `cmdline="lumen.net=dhcp"` and
`Devices(net_model="none", rng=True, blk_image=disk)`.
Leave passthrough and host network services off.
The sixth program creates a disposable key in memory. Its selftest
expects no radios. The next two commands create an hwsim AP and station
and exchange frames without opening TAP.

```text
linux /opt/lkl/lkl-wifi --selftest
linux /opt/lkl/lkl-wifi hwsim
linux /opt/lkl/lkl-wifi hwsim transition
```

The transition fixture advertises PSK and SAE and uses PSK with protected
management frames. Run `linux /opt/lkl/lkl-wifi hwsim dhcp 42` on a VT
to start the shared TAP pump with payload seed 42. On serial, check
`net` and `linux /bin/cat /proc/lumen/net` for a masked MAC and a
192.0.2.2/24 lease. Fetch a payload with
`linux /bin/busybox wget -O /tmp/body http://192.0.2.1:8080/payload?pass=1`.
Type `q` and Enter on the VT running `lkl-wifi` to detach. Any other
line in DHCP mode ends the run with an error. The first failure prints
`lkl-wifi: FAIL <step> (<reason>)`. Ctrl-C or SIGTERM during a run prints
`lkl-wifi: interrupted` and exits 1.
Use `hwsim reconnect 42` for `gtk`, `ptk`, `loss` and `resume`.
In reconnect mode, `lkl-wifi: busy` means the prior request is still pending.
Use `hwsim kill 42` to hold a wget response halfway through.

Run
`uv run --frozen pytest tests/scenarios/test_lkl.py -k 'wifi or positional'`
for digest, rekey, link loss, SIGTERM, SIGKILL and BAR fallback checks. Repeated
host stalls can exhaust the fixture's 32 EAPOL attempts.

On VT1 these commands exercise the console without a physical card.

```text
linux /opt/lkl/lkl-wifi hwsim scan
linux /opt/lkl/lkl-wifi hwsim scan --verbose
linux /opt/lkl/lkl-wifi hwsim join 192.0.2.1
```

Press Enter at each verbose page. The simulated join supplies disposable
credentials. At `wifi> ` use `traffic` to start repeated transfers or
`a3` for the single-VT kill test below. The fixture holds a transfer
halfway through. Use `q` to stop even before association or at
`a3> `. Empty commands do nothing. An unknown command
prints `invalid command` and the join continues. On a fresh join, `corrupt`
checks rejection of a bad digest. The automated tests also use
`hwsim prompt <mode>` (psk, twin, open, sae-only, 8021x-only or tkip-only),
`--scan-secret <id>` for the disk check and `igb-order <manifest-name>`
in the igb guest. Never enter real credentials in a fixture.

### Diskless Wi-Fi image (#756)

For a diskless check with the published release, run the following after
`make deps deps-zig build iso`. This check needs neither an Alpine image
nor Intel firmware. It boots with 1 GiB of RAM, virtio-rng, no NIC and no
virtio-blk, runs `linux /dev/boot/lkl-wifi hwsim`, then boots again without
tagged modules. It skips if the release asset is missing. Run
`make deps-lkl` first. With `LUMEN_LKL_REQUIRED=1` a missing asset fails
the test.

```bash
make deps-lkl
uv run --frozen pytest tests/scenarios/test_lkl.py::test_wifi_boot_modules -x
```

For machine A, set `STICK_BYTES` to the target device's measured capacity
in bytes. The build requires a positive decimal value and rejects an
oversized image. It prints the size and SHA-256 of `build/lumen-wifi.iso`.
A rebuild removes the previous Wi-Fi ISO first. Only flash the new file
after the build succeeds. The build does not write a device.

```bash
make deps-wifi-fw
make iso-wifi STICK_BYTES="$STICK_BYTES" KEYMAP=uk
```

`make iso-wifi` runs `make deps-lkl` and `make deps-wifi-fw`. Each downloads
its release if the cache is missing or invalid. To supply the firmware
locally, set `WIFI_FW_ARCHIVE=/path/to/linux-firmware-20260916.tar.xz`.
The fetcher checks the archive before extraction and stages the two
Intel files, their licence and `wifi-fw.manifest` in `build/deps/wifi-fw/`.
It rechecks file hashes and the API 89 build `89.d2579d43.0` on cache hits.
The manifest starts with `version 89.d2579d43.0` followed by one
space-separated `name bytes sha256` line each for ucode and PNVM.
The firmware stays separate from the kernel and LKL release. These checks
cover the build. Booting still requires a trusted stick.

The menu always defaults to **Lumen** after ten seconds. Only **Lumen Wi-Fi**
requests 1920×1080, DHCP and `lumen.passthrough=0000:00:14.3@8086:7a70`.
Neither entry requests a writable drive or a root disk. Omit `KEYMAP` for
the default US layout or choose `us`, `uk`, `de`, `fr`, `no`, `se`, `jp`,
`dvorak` or `colemak` for the Wi-Fi entry.

Only the second entry supplies `/dev/boot`. Its root-owned files are
read-only, with mode 0500 for `lkl-wifi` and 0400 for the data files.
Use absolute paths. The `linux` list and bare-name lookup still show
only the normal modules.

Enter credentials on a virtual terminal (VT) console. While a Linux
console session owns the displayed VT, key history records neither text
nor physical key codes, even when echo is on. `kbd events` shows
`redacted` in the code column and retains modifiers and the press or
release action. When the session ends, the VT returns to its defaults,
including echo. The kernel shell records full key events again.
On a VT, Ctrl+backslash sends the control byte 0x1c for tty VQUIT.
The kernel shell ignores this key combination.
The desktop and its terminal windows are unredacted, even at a password
prompt. The VT input queues retain the real keys for delivery. The tty
clears discarded input slots and released DMA blocks are wiped. Copies
can remain in device queues or freed memory.

### Machine A checklist (A0–A4, #757)

Use `linux /dev/boot/lkl-wifi scan` or `scan --verbose` to check the
radio. Only verbose scans show selected driver messages. Press Enter
at every page, including after a failure. A dropped-line count means
the driver produced more than 32 matching lines. Ctrl+C cancels paging.
The final screen shows `diagnostics skipped=N` for unshown lines, the
unbind result and the first failure. Use `join <ipv4>` on a foreground VT.
Type credentials only at the two prompts. Key history is redacted during
both prompts.

Use A's PS/2 keyboard and 1920×1080 screen. Keep the charger connected
and the session short.
Photograph each result before the next command or clear, including
verbose pages. Post cropped photos, build and release IDs, ISO digest
and last good step on #729. Exclude the network name, passphrase, full
MACs, disk serials and recovery screens. Never call the card "verified".
On unresolved failure stop and send cropped evidence to the lead. Follow
**Leave** on every path.

**Prepare.**

1. Back up Windows. Even a scan takes hostile input and the disk write
   gate cannot protect Windows after kernel compromise. Use your own
   2.4 GHz AP or hotspot with WPA2-Personal. Try WPA2/WPA3 transition
   when available. Use printable ASCII for the name and passphrase.
   Turn off airplane mode in Windows. Join A and the Mac to that network.
2. On the Mac use an empty directory. Replace `en0` if Wi-Fi uses
   another interface. Run these commands.

   ```
   mkdir -p ~/lumen-payload && cd ~/lumen-payload
   ipconfig getifaddr en0
   python3 -c "import hashlib as h;open('payload','wb').write(b''.join(h.sha256(i.to_bytes(4,'big')).digest() for i in range(2048)))"
   shasum -a 256 payload
   ```

   Require this SHA-256.

   ```
   b9309a4e3616e7589d3df18ee90be35d470309aadb0e396adadf6515e9772ca2
   ```

   Substitute the Mac's IPv4 address for `192.168.1.2` throughout.
   Start `python3 -m http.server 8080 --bind 192.168.1.2` here. Allow
   incoming Python connections. In Windows open
   `http://192.168.1.2:8080/payload`.
   Require a 65,536-byte download. If it fails, turn off hotspot client
   isolation or temporarily disable the Mac firewall on your own network.
   Resolve this before booting. Leave the Mac joined and the server running.
3. On another device open `account.microsoft.com/devices/recoverykey`.
   Keep this laptop's 48-digit BitLocker key and Key ID privately off
   the laptop. Stop if missing. Hold Shift while choosing Shut down.
4. Writing the image **erases the Fedora stick**. Open another Mac
   terminal in the repo at the build commit. Run `diskutil list` before
   and after inserting the stick. Stop unless exactly one new whole disk
   appears as `/dev/diskN (external, physical)`, about 4 GB, with `N`
   greater than 3. Substitute that number throughout. If macOS reports
   an unreadable disk, click **Ignore**, never **Initialize**.
   From `diskutil info /dev/diskN` take the number before `Bytes` in
   parentheses on the `Disk Size:` line. Run
   `make iso-wifi STICK_BYTES=<bytes>` with that number. Record the ISO
   digest. Stop if the image does not fit or the device is uncertain.

   Recheck `N` before writing. Run one command at a time. Stop on error.

   ```
   diskutil unmountDisk /dev/diskN
   sudo dd if=build/lumen-wifi.iso of=/dev/rdiskN bs=4m status=progress
   sync
   iso=build/lumen-wifi.iso
   bytes=$(stat -f %z "$iso")
   sudo cmp -n "$bytes" "$iso" /dev/rdiskN && echo STICK-OK
   ```

   For `Resource busy` unmount again. For `Permission denied` check
   `sudo`. Recheck the disk before retrying. Continue only on `STICK-OK`,
   then run `diskutil eject /dev/diskN`.
5. **HP sequence (reported, unverified on A).** Insert the stick first.
   From power-on tap Esc once a second for the Startup Menu, then F10.
   Turn off only Secure Boot. Leave keys and boot mode alone. Save and
   exit. On restart, if HP shows a four-digit code, type it and press
   Enter. Immediately tap Esc, press F9 and choose the USB stick.
   Try Fn+F10 or Fn+F9 if needed. If USB is missing check USB boot in
   F10 Boot Options. If Windows shows BitLocker recovery with Secure
   Boot off, **do not enter the key**. Hold power until off and retry
   Esc then F9. Restore Secure Boot before any return to Windows.
6. In Limine press Down once within 10 seconds and Enter on **Lumen Wi-Fi**.
   If plain Lumen starts, run `shutdown` and retry Esc then F9.
   For a missing menu or module check the write and entry. A `bootfs`
   warning means the module set was rejected. Photograph the reason.
   If boot hangs before `boot complete`,
   photograph the last lines including NVMe init and power off.

**A0. Claim.** Run `blk | select id kind addr size mode`. Expect one
`nvme` row and its `part` rows. The selection hides the serial.
Require `ro` on every row. If the disk is absent or any mode differs,
run `shutdown` immediately. In `lspci` match the disk address to vendor
`1c5c` and device `1959`.
If `00:14.3` is absent check BIOS wireless settings. Run `passthrough`.
Require this whole line.

```
layout 0000:00:14.3 8086:7a70 class=0280:00 rev=11 sub=8086:0094 bar0=0x4000 64 np msix_entries=16 msix_table=0:0x2000 msix_pba=0:0x3000 claim=ok
```

Expect `noiommu-0 0000:00:14.3 state=free` and the fields
`claims=1 releases=0 flrs=1 mapped=1 restored=1 bus_master=0 block=free`.
Never force a match.
**Before every rerun** wait for `state=free` and `block=free`.
Each completed release, including a retry, adds one to `releases`
and one to `flrs`. Require `flrs = releases + 1`.
On mismatch, quarantine, missing block or stalled release photograph
`passthrough` and stop.

Type this test line at the shell. Compare it with the keys and discard
it with Ctrl+C. Never type the passphrase here.

```
qwertyuiop asdfghjkl zxcvbnm 1234567890 -=[];',./ !@#$%^&*()_+{}:"<>?
```

If wrong, shut down and repeat Prepare's build and write with
`KEYMAP=<name>` added to `make iso-wifi` (for example `KEYMAP=uk`).
Try Alt+F2 then Alt+F1. Try adding Fn.
If switching fails, use the one-VT steps.

**A1. Radio.** Run `linux /dev/boot/lkl-wifi scan`. Require `rng ready`,
`firmware api=89 version=89.d2579d43.0 alive=1`, SKU words, `source=file`,
`pnvm=loaded` and `complete=1`. Expect STEP unavailable
(no platform equalizer settings) and `defaults` for reduced power,
SAR, PPAG and SGOM (firmware defaults without OEM tables).
Check `irq=msix`, bound count and delivery, masked MAC,
`rfkill hard=0 soft=0` and positive `scan count=N`. Require
`unbind=ok state=open bound=0` and
`linux: /dev/boot/lkl-wifi exit=0 leaked_frames=<n>`. Check
`passthrough` for `releases=1 flrs=2` after the first run.

For `FAIL VFIO (not reserved or busy)`, check the reservation in
`passthrough` and wait for `state=free` and `block=free` as in A0.
`FAIL VFIO (group zero)` means opening or setting up the group failed.
For a radio block check BIOS and airplane mode. For `scan count=0`
or `scan (no results)`, set the AP to channel 1, 6 or 11. An unset
LAR domain can block scans. After clean release retry with
`scan --verbose` and record `alpha2` and the enabled channels.
`Master Disable Timed Out` means the driver timed out waiting for
bus master disable. Fedora logged it too. Note it and continue if
it stands alone.

At any step record `FAIL` or `first failure` and its reason. On
`device-error` (including `firmware-restart` or `device-reset`),
`unbind=failed`, `Timeout waiting for PNVM load!` or
`Loaded ucode is not valid!`, photograph each page, power off fully
and stop. Send the lead the verbose pages and `passthrough` output
if available.

**A2. Join and fetch.** Recheck `ipconfig getifaddr en0` on the Mac.
If the address changed, restart the server and use the new IP. On A type
`linux /dev/boot/lkl-wifi join 192.168.1.2`. Enter the network name.
Its echo becomes masked. Nothing appears while typing the passphrase.
Press Enter. Expect `COMPLETED WPA2-PSK CCMP pmf=1` on transition
(PMF can be zero on plain WPA2), `tap eth0 up`, `dhcp` with Lumen's
lease and `fetch 65536 sha256 ok`. Stay at `wifi> `. To cancel after
entering the passphrase, type `q` and Enter, even during association.
Ctrl+C, Ctrl+backslash and Ctrl+Z interrupt the run and exit 1.

For unsupported security change hotspot mode. On auth failure retry
once after clean release. For a stalled fetch check `net` on VT2
**(skip with one VT)** for link and lease. With DHCP but no fetch,
use the reason on the `fetch` line.

- For `ECONNREFUSED`, check that the Mac server is listening on port 8080.
- For `EHOSTUNREACH` or `ENETUNREACH`, check the IP and client isolation.
- For `ETIMEDOUT`, check the firewall and whether the Mac is still reachable.
- For `digest`, check the file length and hash.

**A3. Death, FLR and reuse.** Run `passthrough` on VT2
**(skip with one VT)**. Expect `state=open releases=1 flrs=2` without retries.
On VT1 type `traffic`. During fetches type the printed kill command
on VT2 **(skip with one VT)**, for example `linux busybox kill -9 42`
with the actual PID. With one VT use `a3` instead of `traffic` and
type that line at `a3> `. Expect on VT1
`linux: /dev/boot/lkl-wifi exit=137 signal=9 leaked_frames=<n>`.
After exit run `net` on VT1 for link down and no lease. Run
`passthrough` there until idle as in A0. Expect
`releases=2 flrs=3` without retries. Repeat A2. Require a fresh lease
and the same checked hash. Type `q` unless continuing.

**A4 (optional).** Run `traffic` for a few minutes then `q`. Expect
completed hashes, zero failures and clean unbind. Report stalls with
pump and IRQ counts. There is no rate target.

**Leave.** Stop the Mac server with Ctrl+C and restore any firewall or
isolation settings you changed. In Lumen use `q` if joined, then
`shutdown`. If hung or if `shutdown: can't power off` appears,
hold power until off. Remove the stick and re-enable Secure Boot in
F10 before starting Windows. Only then, if BitLocker requests recovery,
enter the key matching the displayed ID. If Windows lacks Wi-Fi, shut
down fully and start again.

### Rebuilding LKL

Use Docker with Linux amd64 support. The case-sensitive source tree stays
inside Linux, including on macOS. After editing the patch or build inputs,
refresh the file hashes and build twice to confirm identical SHA-256 values.

```bash
tag=$(uv run --frozen python tools/lkl/lock.py refresh) &&
  make lkl-build &&
  shasum -a 256 "build/lkl/$tag/lkl.tar.gz" &&
  make lkl-build &&
  shasum -a 256 "build/lkl/$tag/lkl.tar.gz"
```

Record the matching digest as `[asset].sha256` in `tools/lkl.lock` **before**
running `make rootfs-lkl`. Include the pin in the same PR as the input
changes. The tag is `lkl-<sha256>`, where the hash covers only `[inputs]`.
Recording the asset digest leaves the tag unchanged. The release at
`build/lkl/<tag>/lkl.tar.gz` includes the Linux archive, patch, configuration,
build scripts, supplicant and libnl archives, Debian glibc and libmd
sources, licence texts and notices. To relink on Debian amd64, install
`gcc`, `libc6-dev` and `libmd-dev`. Put the desired static libc on the
toolchain's search path or replace `libnl-3.a` and `libnl-genl-3.a`
in `relink/`. Run `bash relink.sh` there to repeat the partial link,
build all six programs and run the Wi-Fi selftest.
