# Lumen

A hobby and teaching operating system for x86-64 UEFI, written in Rust.
The goal is an OS that is observable and safe by default, where each
subsystem can show you how it works while it runs. It boots with Limine
and targets QEMU's q35 machine first.

**Status:** milestones M0 to M10 are done. Each feature in
[docs/STATUS.md](docs/STATUS.md) is listed together with the automated
tests that check it; that file is generated, and anything not in it is
untested. The milestones and what comes next are in
[docs/ROADMAP.md](docs/ROADMAP.md).

What's in it today:

- **Kernel:** SMP, preemptive scheduling, a frame allocator and heap, guard-paged
  stacks, and symbolized crash reports for every CPU exception.
- **Consoles:** four virtual terminals (Alt+F1 to Alt+F4) running a built-in
  shell, with history, Tab completion and record pipelines
  (`cpus | where busy > 50`), plus a serial shell on your host terminal.
- **Devices:** PS/2 keyboard (nine layouts), virtio tablet (the mouse),
  virtio-blk, virtio-net, virtio-rng and virtio-sound.
- **Desktop:** a compositing window manager with light and dark themes,
  a taskbar and launcher, terminal windows, and an automation tree that
  scripts and tests drive through `ui tree` and `ui invoke`.
- **Apps:** sandboxed WASM apps (calculator, clock, editor, image viewer,
  Life, the Comet game, and X-ray, a live view of the kernel). Each app has
  its own fuel budget and set of capabilities.
- **Linux ABI:** static and dynamic x86-64 Linux ELF binaries from an
  Alpine ext4 root filesystem. Supported: processes, threads, signals,
  futexes, PTYs, `epoll` and TCP/UDP networking. The developer image runs
  busybox, gcc, make, git, python3, ruby, vim and sqlite3 inside Lumen.

## Quick start

```bash
make deps   # pinned Limine, OVMF, busybox and Alpine (sha256-checked)
make run    # build and boot in QEMU; serial on this terminal (Ctrl-A x quits)
```

At the `lumen>` prompt, type `help`. Then try `desktop`, or read
**[docs/USING.md](docs/USING.md)**, the user guide. It covers the shell,
the virtual terminals, the desktop and its apps, Linux programs and boot
options.

Prerequisites: rustup (the pinned toolchain installs itself),
`qemu-system-x86_64`, `xorriso`, `e2fsprogs`, `uv`, `make` and `curl`.
OpenSSL 3 or later is needed only for `make rootfs-dev`, and `gdb` only for
`make debug`. [CLAUDE.md](CLAUDE.md) has the details, including macOS
notes.

## Developing

```bash
make test       # everything CI runs: host tests, flag audit, QEMU scenarios
make test-host  # fast: cargo tests and harness self-tests, no QEMU
make debug      # QEMU paused, gdb attached at kmain
make app NAME=foo   # a new WASM app from apps/template
```

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the design and the shared
  interfaces (syscalls, VFS, drivers, the app API).
- [docs/MAP.md](docs/MAP.md): where each piece of code lives.
- [CLAUDE.md](CLAUDE.md): how to contribute (humans and agents alike), the
  hard rules, and every `make` target.

License: MIT.
