# Lumen code map

Where things live and what each piece holds: one entry per crate or tool
group; the kernel's is one long entry, organised by file.
Read the entry for an area before changing it; keep the entry current in
the same PR (names, issue numbers, what each piece owns). Interfaces shared
across issues are in `ARCHITECTURE.md`; what is tested is in `STATUS.md`.

- Networking dependencies (#459): root `Cargo.toml` pins `smoltcp =0.14.0`
  (0BSD, `no_std` + `alloc`, Ethernet/IP media, IPv4/IPv6,
  TCP/UDP/ICMP/DHCPv4 and automatic ICMP echo). Address and route limits
  are explicit features (2 each); `Makefile` rejects `SMOLTCP_*` overrides.
  `kernel/Cargo.toml` consumes it for the dependency check:
  binary checks on both ELFs; IR checks cover both the normal and `ktest`
  kernels and every Cargo target dependency (`smoltcp` required, `#470`,
  `tests/features/net.toml`).
- `crates/lumen-net` (#459 PR 2, M9): Linux TCP/UDP semantics over the
  pinned smoltcp, with separate loopback and Ethernet interfaces/socket sets.
  #745 T1 adds `tun.rs` for the x86-64 TAP ABI, validated `Mac`, frame
  limits, fixed FIFOs and counters. `lease.rs` validates static and DHCP addresses.
  `stack/link.rs` owns Ethernet suspension, address generations, DHCP
  isolation, validation before egress and installed lease expiry.
  `stack/outgoing.rs` owns the Ethernet UDP queues, including empty datagrams,
  policy and broadcast rechecks, staging and retirement. `stack.rs` records
  the arrival address for queued UDP. `stack/link.rs` expires retired
  UDP and ICMP before Ethernet dispatch, leaving TCP resets for egress.
  `memory.rs` reserves the queue storage
  and `port.rs` checks address changes against existing bindings.
  M11 S3 (#657): `namespace.rs` owns `NetPolicy`, `IpPrefix`, `Peer`,
  protocol/port matching, mapped IPv4 normalization and fixed `StackChoice`;
  `tests/namespaces.rs` checks isolated stacks and unbound-state migration.
  TCP_CONGESTION (#542): `lumen-net::TcpCongestion` defines the unrestricted
  `none`/`reno`/`cubic` reported selections; `congestion_tests` pins the default
  to smoltcp's actual `NoControl`. `lumen-sockabi::abi::TCP_CA_NAME_MAX` and
  `opt::{OptKind, OptVal, SockOpt}::TcpCongestion` own the 15-byte/NUL set
  decoding, ENOENT validation and padded 16-byte truncated get encoding;
  `opt::tcp_congestion_tests` mirrors the four named gVisor cases.
  `kernel/src/linux/syscall/socket.rs` bounds the user copy and stops at NUL,
  rejecting non-TCP sockets before copying. `net/tcp.rs::TcpOpts` stores the
  selection, copied with the other `TcpState` fields at accept. `none` is a
  Lumen-only name Linux does not have; `reno`/`cubic` are accepted without effect.
  It does not switch smoltcp controllers. Ktest
  `tcp_congestion_syscall_names_lengths_and_inheritance` covers both IP
  families, defaults, errors without mutation, user-page edges, output tails,
  and independent listener/child selections through the syscall paths.
  #544 datagram options (and #542 multicast defaults): `lumen-sockabi::opt`
  owns named per-family `DatagramOptions`, receive-only flags, `OptKind::copy_len`,
  typed `Membership` decoding, int/byte length rules,
  and `DatagramControl` Linux ancillary layouts. `net/inet.rs` stores shared
  options for TCP/UDP and attaches per-packet control metadata; `net/udp.rs`
  tests defaults, bounds, empty memberships, loopback controls and EMSGSIZE.
  `RecvDone::datagram` in `net/sock.rs` carries metadata to
  `linux/syscall/socket.rs::finish_recvmsg`; TCP/unix results initialize it
  to None. `lumen-net` enables smoltcp's existing `packetmeta-id` feature
  (no new dependency) to preserve incoming traffic class through UDP queues;
  `device.rs` captures it and applies queued IPv4 UDP TOS, `packet.rs` reads
  and updates IP traffic class/checksums, `stack.rs` returns `DatagramMeta`
  destination/spec_dst/interface/class even from retired queues. Broadcast/multicast
  spec_dst uses the interface IPv4 address; mapped IPv6 pktinfo precedes IP controls.
  IPv6 original destinations carry scope for link-local unicast and interface/link-local
  multicast. AF_INET rejects every IPv6-level GET before optlen with EOPNOTSUPP;
  protocol errors precede option-length validation. ICMP consistently rejects new receive options
  until its queue carries ancillary metadata. Wire tests check Ethernet TOS,
  IPv4 checksum and ifindex 2; `tos_meta`/`meta_tos` define PacketMeta.id use. Host tests live in
  `tests/datagram_options.rs`, stack's `datagram_metadata_tests`, and sockabi's
  `datagram_tests`. IPv6 send traffic class remains zero; no transmit
  `IPV6_TCLASS` option or multicast routing/error queue was added.
  `device.rs`: `NetDevice`, `NetInfo`, `TxError`, the Ethernet `Adapter` and
  the preallocated `Loopback` ring and bound ICMP source adapter.
  `memory.rs`: atomic `Budget`/`Charge`,
  fallible `prepare_tcp`/`prepare_udp`/`prepare_icmp` buffers. `port.rs`:
  `PortTable`, runtime TCP/UDP port range (default 32768..=60999),
  protocol/family bind conflicts, next-fit ephemeral ports and
  TIME-WAIT port and four-tuple reservations. `packet.rs`: checksum-checked TCP/UDP tuples for
  family-aware ingress selection, the SYN backlog filter and reset
  classification. `stack.rs`: `Stack`,
  generational `SockId` entries, bounded LISTEN pools, accept queues,
  #474/#501 listener-owned `BufSizes` checked against explicit preparations
  and `lib.rs::worker_deadline` for device-state deadline selection,
  event-based `changed` (including packet metadata capacity), per-state
  timers, orphan cleanup, shutdown readiness, datagram tickets, wildcard
  receive fairness, TCP tuple uniqueness and listener precedence,
  UDP recipient specificity and broadcast fan-out, connected-interface send
  readiness, ICMP local/peer filtering, first-send raw identifiers, hop limits,
  ping owner selection and listener option inheritance. #543 preserves TCP
  receive queues across SHUT_RD, applies TCP_LINGER2 to FIN-WAIT-2 orphans,
  and exposes `tcp_info` state/diagnostics (part of #542).
  #545 `tests/stress.rs` covers port-range exhaustion and socket budget recovery;
  `NetError::PortsExhausted` preserves EAGAIN without retrying blocking datagram sends.
  see ARCHITECTURE section 15 for the fixes and remaining gVisor expectations.
  `tests/shutdown.rs` models the six named #543 cases with supplied
  time, both close orders, linger2 inheritance/deadlines and TCP_INFO states.
  `tests/cork.rs` checks queued corked sends, normal polling after uncork,
  Nagle, and linger-zero delivery before RST.
  - #481 extends `Stack::disconnect(id, now)` to TCP per Linux v6.12
    `net/ipv4/tcp.c:3270-3404` (sends a RST via a preallocated `RstOrphan`
    bounded by total transport slots on `tcp_need_reset` or unsent data so RSTs
    are never dropped when `entries` is full; `SynSent` sets `ConnReset` without
    a RST; `TimeWait`/`Closed`/clean `Closing`/`LastAck` send no RST and
    preserve any pending error; listeners stop listening, unlisten in
    `PortTable`, abort queued children, and keep their bind; explicit binds are
    kept, auto-binds released, and peer/connected/shutdown flags reset) and adds
    `Stack::tcp_recv_queue` for draining multi-chunk receive queues before
    reporting pending errors.
  - #542 adds `Stack::tcp_is_closed` for Linux-visible `TCP_CLOSE` checks
    (including TIME-WAIT) in `TCP_WINDOW_CLAMP`; lumen-net test:
    `tcp_is_closed_tracks_tcp_close`. `Stack::shutdown` reports whether it
    disconnected LISTEN/SYN-SENT so TCP resets only `TCP_WINDOW_CLAMP`,
    preserving `TCP_LINGER2`.
  - #483 exports `ICMP_PAYLOAD_MAX`, adds `Stack::writable_to` (per-destination
    datagram TX readiness for blocking sends), accepts IPv6 hop limit `0`
    (clamped to `1` at smoltcp), and extends `disconnect` to ping/raw ICMP
    (releasing auto-bound ping identifiers unless `SOCK_BINDPORT_LOCK` was set
    by an explicit nonzero bind, while keeping an explicit local address under
    `SOCK_BINDADDR_LOCK`); #480 models `SOCK_BINDADDR_LOCK` after port release
    explicitly via `LocalBind::AddrOnly` (allowing a later explicit `bind` or
    implicit rebind on `connect`/`send` for both UDP and ping), extends
    `disconnect` port release to UDP while preserving queued RX datagrams across
    repeated disconnects in an oldest-first `retired_udp` FIFO and keeping
    retired UDP and ICMP transports polling in `SocketSet` across `disconnect`
    and `close` (without delivering to the closed/disconnected socket) until
    accepted TX packets drain or `ORPHAN_TIMEOUT` expires, and
    aligns UDP and ICMP `SHUT_RD` with Linux (keeping queued and later arrivals,
    returning EOF when empty). #482 adds `Stack::poll_loopback` returning
    `LoopbackPoll` (bounded zero-allocation `lo` egress-then-ingress poll
    sharing per-interface retention/egress/ingress/orphan steps with
    `poll_round`, `lo`-scoped deadlines, separate `lo_needs_poll`, and
    tightened-deadline detection), `Stack::routes_to_loopback` (sharing
    `resolve`/`route` with `send`),
    `Stack::lo_tx_pending`/`lo_capacity`/`lo_queued`/`is_icmp`, and
    `Stack::drain_changed -> (usize, bool)` for synchronous loopback datagram
    delivery. Caller-timed deadlines
  count transmitted keepalive probes and reap unreachable orphans (#559 counts
  FIN-acknowledging segments emitted in `Closing` alongside `TimeWait` in
  `note_sent` so simultaneous-close orphans release their socket buffers upon
  entering `TimeWait` while preserving TIME-WAIT port and four-tuple
  reservations); retired
  TCP transports preserve unread data without duplicate receive buffers.
  Seeded interfaces, typed preparations, explicit `Family`/`V6Only`, ICMP
  destination metadata and independent TIME-WAIT capacity bound stack work.
  `src/tests.rs` checks private invariants; `tests/linux_regressions.rs` and
  `tests/transport_regressions.rs` cover Linux v6.12 semantics and wake paths.
  `tests/delivery.rs` checks tuple collisions, TIME-WAIT and recipient precedence;
  `tests/allocation.rs` also covers broadcast fan-out without allocation.
  `lib.rs`: shared types, errno mapping, `MAX_SOCK_BUF`, `SOCK_MIN_RCVBUF`,
  `SOCK_MIN_SNDBUF`, `BufDir`, `BufSize`, `buffer_size`, `buffer_size_force`
  (#540: `SO_*BUFFORCE` reported above `rmem_max`/`wmem_max`, up to
  `i32::MAX - 1`, with per-socket allocation capped at `MAX_SOCK_BUF` and
  effective unix send limit at `2 * MAX_SOCK_BUF`), and backlog clamps.
  Host tests drive made-up time over loopback and a frame wire pair,
  including allocation counters, capacity limits, port exhaustion and
  randomized connection churn.
- `kernel/src/main.rs`: boot sequence. `boot.rs`: the Limine requests
  (and, by hand, the TSC-frequency and bootloader-performance ones;
  `before_kmain`); logs Limine's APIC mode (#724).
  `cmdline.rs`: kernel command line (flags and `key=value`, e.g.
  `lumen.log=debug`). `sync.rs`: `SpinLock` (interrupts off while held; a wait recorded as an X-ray `lock` event)
  and `SleepMutex` (interrupts left on, its waiters asleep: for code that may block, e.g. the VFS's).
  `smp.rs`: starting the other CPUs, `run_on`; #724's CPU cap (default 32),
  fallible allocation of all five stacks and trace/perf buffers before publication,
  publication assertions before entry, absence assertions for empty slots,
  pure `parse_cap` with grammar ktests, and separate cap/no-memory halt counts.
  `lumen.test_ap_nomem` is parsed once (digits, AP indices below the cap)
  and injects a rollback before publication. `may_run` exposes the fixed
  nonempty slot set, including APs still starting, for scheduler reservations.
  `sched.rs`: kernel threads
  (each named by a `lumen_trace::ThreadName`, 16 bytes inline, #276; per-CPU run queues, preemption on the timer, `sleep`, `WaitQueue`
  with or without a deadline, `wait_interruptible` and `wait_killable` returning `Wake` on pending signals (`Thread::sigpending`, `fatal_pending`, `kick`, #373),
  #557: `begin_user_exit`/`join_exits` fence a run's already-exiting clones through
  `finish_switch` (stack and scheduler cleanup), including fork children;
  Linux ktest fixtures use user-thread spawns too: `fork_inherits_affinity_and_nice`
  and `test_thread_inherits_exit_fence` check that children share the parent fence;
  `linux_exit_fences_a_detached_siblings_stack` holds a detached sibling on
  another CPU and checks its stack frames retire before the fence returns;
  `spawn`/`join`, `scope`: threads borrowing from the caller, joined before it returns;
  #724: fixed `HOMES` mask reserves queues only for nonempty SMP slots;
  `Reservation` rolls back successful CPU bits, and `finish_switch` releases
  the same homes. `thread_reservations_touch_only_homes` checks spawn/join
  accounting and absent-slot buffers; the rollback ktest covers sparse homes;
  SMP migration and work-stealing (`spawn_migratable`, `spawn_fork_child`, `affinity`/`set_affinity`, `online_mask`, `nice`/`set_nice`, `cpu_time`, `comm`/`set_current_comm`, #377, #380, #391);
  per-thread ring-3 state (`UserSpaceGuard`, `current_address_space`/`replace_user_space`/`detach_user_space`, `current_user_thread`, `snapshot_user_fpu`/`restore_signal_fpu`, `set_restart_block`/`take_restart_block`);
  each run-queue change an X-ray `runq` event, `run_queue`: a queue's length both ways;
  ktests: `TraceMark`/`for_each_switch_since` and `ManualBalance`/`InflightGuard` waiting out `balance` passes, #522); `arch/x86_64/context.rs` switches threads.
  `arch/x86_64/`: GDT/TSS (per CPU), IDT (`TLB_SHOOTDOWN` on vector `0x3e`, #376; M6's deferred `#DB` handling, `DEFERRED_LSTAR_DB`/`DEFERRED_STUB_DB`), entry
  stubs and the vector map, `percpu.rs` (`MAX_CPUS = 32`, #724; GS base, CPU index, `loaded_space`, #376, `DebugTrap` pending debug traps, #384), `irq.rs` (nested interrupt disable),
  `syscall.rs` (`SyscallFrame`, `SyscallReturn`, `unwind_to_kernel`), `fpu.rs` (M6's `FpuMode`, `UserFpuState`; `install_signal`, `signal_xfeature_layout`, #384; `CR0_AM` set at boot on every CPU so ring-3 `RFLAGS.AC` raises `#AC`, #599),
  local and I/O APIC, 8259 and PIT registers, serial, IST stacks. `user.rs`: ring-3 entry/exit (`run_elf_process`, `spawn_elf_process`/`SpawnedElf` with `SpawnHooks` and retained `PidRef` (#652), `UserExit`/`UserExit::status`, `UserFault`), fault-safe copies (`copy_from_user`, `copy_to_user`, `copy_to_user_partial`, `copy_cstr_from_user`, `.lumen_fixup`), non-faulting futex atomics (`read_u32_nofault`, `cmpxchg_u32`, `fault_in_writable`, `.lumen_fixup_nofault`, #373, #383), `handle_user_exception` and `dispatch_syscall`. `crash.rs`: crash
  reporter (#724: absent trace rings are reported without a panicking lookup).
  `shell/sysinfo.rs` counts both cap and no-memory halts in `cpus` and `top` (#724).
  `ktest.rs`: test runner (`lumen.ktest=` runs only the tests with
  given name prefixes); #702's `run_test` diagnoses and clears both heap
  refusals after each test, failing a test that left one armed, checked by
  `heap_refusals_are_cleared_after_each_test`.
  #459's `smoltcp_links_and_echoes_over_loopback`
  checks IPv4/IPv6 TCP handshakes and tagged replies, retained unconditionally
  for `make audit`. `audit.rs` (C1 dependency #659):
  `ktest:lumen_kernel::audit::sha256_matches_nist_vectors` checks abc and
  448-bit SHA-256 hashes and links sha2 into the ktest ELF for `make audit`;
  C1 #660 adds `Log` (boot scanning, durable sector appends, error latch),
  `Service`/`Ring` (256 preallocated request/completion slots, one `audit`
  worker, FIFO ordering, authenticated drop counts attached at enqueue),
  typed `append(SyncKind, …)`/`queue_denied_connect`,
  `head`/`records_last`/`verify`, sleeping completion/space waits with atomic
  predicates, set-once SERVICE publication, torn-tail recovery and eight
  durability/queue/failure ktests (#660 rounds 1–2), including no-flush refusal
  and StoreFull-to-Device escalation. `ext4_audit_trip_during_store_full_reset_refreezes_writeback`
  injects an audit trip during live undo's latch reset. The adjacent
  `ext4_audit_failure_before_undo_commit_refuses_without_writes` and
  `ext4_audit_failure_after_undo_commit_reports_frozen` pin the audit-failure
  admission check under 7a and fatal-latch completion check (#660).
  `SnapDevice::bind_volume` associates the weak mounted volume so audit
  write/flush failures trip its Device latch after releasing 7a; ext4 mount
  registers that reference.
  `main.rs` recovers it after boot timeline reporting and before the shells;
  `shell/audit.rs` owns the bounded, escaped `audit`, `audit head`, and `audit verify [HASH]` commands.
  `script.rs`: rhai scripts (the shell's
  `rhai`; built-in scripts in `script/`). `shell/`: the shells, one on serial
  (plain text unless `lumen.ansi`), one on each virtual terminal (keyboard) and one in each terminal
  window (`run_in_window`, #155): `mod.rs` the consoles (`Console::place`: anywhere, a virtual terminal
  or a window; `closed`) and `Ctx` (keys through `poll_key`/`wait_key`, the screen
  through `canvas`), their commands (`commands.rs`: each row carries its
  help line; the system ones in `sysinfo.rs`, `ps` among them: the Linux
  processes and their threads, #372, and `mem` showing the frame low-water mark `min_free`, #394), pipelines (`pipe.rs`: `cpus |
  where busy > 50`), deliberate faults (`crash.rs`) and `trace runq`/`trace xray`/`trace linux`
  (`xray.rs`: run queues by X-ray and the scheduler, `park` holding the shell's CPU still, `spin` keeping
  threads spinning on the last CPU until stopped, #208; `trace linux on [pid] | off`
  toggling the global Linux workload trace filter, #654, and `trace linux counts <pid>`
  printing nonzero syscall counters, #718). `fb.rs`:
  framebuffer pixels, the header (`draw_header`, again when the desktop is left) and the crash screen. `term.rs`: the
  terminals on the framebuffer (four virtual ones, one shown: log lines on the first, the screen shells, scrollback, `view_text`, and
  `Canvas`: the pixels below the header for one command, the terminals paused meanwhile;
  and the mouse pointer, a save-under arrow that drawing over it takes off and puts back;
  `take_screen`: the desktop's `ScreenCanvas`, the whole screen, a row per hold of the screen's lock;
  `leave_desktop`; `Cells` over `Pixels`: a cell's pixels, the console's and the terminal windows', drawn by
  `lumen_term::render::Renderer`; `view_text_from`). `vt.rs`: the keyboard's keys to the shown virtual terminal's shell, Alt+F1 to F4 switching;
  the decoding pass (`decode_pending`), `desktop_shown()` (keys the desktop's alone while it is), `cut()` (a
  copy of where each pause and resume falls in the input rings, with the `pause_owns_*`/`after_resume_*`
  predicates) and `enter_desktop`.
  `desktop.rs`: the desktop (#153): the `compositor` thread (the back buffer, damage-only presents, the
  pointer drawn on the screen only, both input rings through `lumen_wm::Wm`, the cut), windows
  (`open_window`, `open_window_at`, `WindowHandle`: an owner's surface and a committed one, `commit`,
  `resize` (#652: allocates fresh surfaces outside locks and swaps atomically with `Wm::resize`),
  #696: commit/present sequences with marks swapped in the pass snapshot under `COMPOSITOR`,
  `WaitSet` (socket readiness, window notifications and present wakes),
  `Desktop::open_window_in`/`open_window_in_since` (key generation checked at
  insertion; seat-window flag through the open path filters hover before M4 queues), explicit `Focus::{Take, Keep}`, atomic `Arc<str>` title swaps,
  routed modifiers captured under the desktop lock in `FocusGained`,
  `WindowEvent::is_hover` for owner defence, desktop key generation and `present_for_test` sharing the real present helpers;
  `next_event`/`wait_event`/`wait_event_until`, a `Waker` for another thread, `Desktop::without_screen` for the
  ktests; `publish`: a toolkit's tree), each window's root node, the two demo windows, panels
  (#157: `open_panel`, the taskbar: frameless, in front, never focused, left out of `windows`), minimized
  windows (not composed; `minimize_window`/`restore_window`), `desktop` (`status`,
  `check`, `spin`, `counter`, `tick`, `hold`/`release`) and `windows`, and the tree's accessors for `ui.rs`
  (`tree_rows`, `find_node`, `push_request`: a refused request handed back; #207: a window taking one
  request at a time from its opening, `Requests::OneAtATime`, refusing another busy, and
  `published_node`, a node of its published tree);
  `lumen.desktop_cut_delay_ms=` widens the race at a pause for the scenarios;
  the look (#154): titles and the demos' text in the UI font (`font::Text`), the embedded
  wallpaper (`assets/wallpaper/lumen.png`, made by `tools/wallpaper.py`; decoded once a boot at
  the first start, a flat colour and one warning if it doesn't), and the themes (`ThemeId`;
  `theme light|dark`, `lumen.theme=`: a switch damages the whole screen and tells each owner; a
  window's first event is `WindowEvent::Theme`; owners redraw on it with `WindowHandle::theme()`,
  and every wait goes through `Window::wait`, which wakes for `has_event()`). `ui.rs`: the toolkit in a window
  (#156: `Toolkit<A: lumen_ui::App>`, one step per event that publishes before it answers, its palette from the
  `Theme` it is handed (`with_palette`: `taskbar_palette`, #157), its text `font::Text`, `refresh` committing
  only the damaged widgets), `ui invoke`'s `Request` (its reply slot; `start` gives the
  `Started` that answers; either answers for itself if dropped; a `RequestSlot`, a window's one
  request slot, freed before its asker is woken, #207; `Answer::OwnerEnded`), Counter's owner, and `ui tree`/`ui invoke`. `termwin.rs`: terminal windows (#155, #652): `terminal` opens a kernel-shell window (`term-shell`, `shell::run_in_window` on a closable console), and `terminal linux [cmd args...]` (default `/bin/sh -l`) opens a PTY terminal window (`open_pty`, `pty_owner`) over `/dev/pts/N` (`ConsoleIo::Pty`, `PreparedPty`, non-blocking master I/O with an all-or-nothing 4 KiB `PendingInput` cap, DSR/DA replies drained outside locks, `term size <window> <cols> <rows>` resizing client area -> grid -> `TIOCSWINSZ`, `[process exited with status N]` kept open on child exit; on close, marks closed immediately, closes master, waits up to 2 s for the pinned session to empty, then repeats `SIGKILL` across the whole session); both share `Input`/`View` and publish a `terminal` automation child node (`type`, `key`, `resize`, `focus`); `term text <window>`.
  `taskbar.rs`: the desktop shell's taskbar (#157): a panel along the bottom, its `Launcher` menu
  (Terminal, Linux terminal when `vfs::has_ext4_root()` (#652), Mandelbrot, Life, Counter, then the bundled apps granting `desktop`, #206;
  Life starting the Life app, which is left out of those, `LIFE_APP`, #202; refused while
  paused, a failure answered `Then::Failed`), a
  button per window, the `Clock` (the RTC polled without animating, `rtc::now_quiet`, its last reading kept
  on errors; `desktop tick` moves it a minute ahead), its `taskbar` owner thread
  (`lumen.taskbar_wake_delay_ms=` holds back a poke's handling, for the scenarios). `klog.rs`: logger (and the ring `dmesg` reads; ktest kernels: `hold_repeats`, a sweep's repeated lines kept off serial, summarized, #347). `rtc.rs`: the CMOS RTC (`date`, `now_quiet` for pollers; `arch/x86_64/cmos.rs` its ports). `symbols.rs`: symbol lookup.
  `mm/dma.rs` (#719): `DmaRun`, `Attempt` probe accounting, completion/free/leak
  policy, independent 256-run CpuOnly/virtio and native Device budgets,
  bounded physical end addresses (`Below`), and local-table CPU budget tests.
  `frame::alloc_contiguous_below` uses lumen-mm's bounded first-fit allocation.
  `mm/frame.rs`: physical frame allocator, its reservations, `OwnedFrame`,
  (#557: `mm/stack.rs::live_frames` counts live kernel-stack frames for leak
  diagnostics alongside `paging::heap_pt_frames`);
  #600: `usable_frames` retains boot usable RAM; failed allocations and allocations below the low watermark set
  `LOW_MEM` after releasing the frame lock, without waking or reclaiming.
  `Counts::min_free` (free-frame low-water mark; `LowWaterGuard` in ktests, #394);
  `REFS`, one count per frame of the bitmap's span (reserved by name as
  `frame refcounts`; lumen-mm's `RefTable`), and `UserFrame` (#375: a
  counted user frame, move-only; `alloc_user`, `from_owned`, `share_leaf`,
  `from_leaf`, `into_raw`, `crate::mm` alone moving a reference; dropping
  the last frees it; `user_count`).
  `mm/window.rs`: all-or-nothing mapping of fresh frames into a window
  (heap and stacks), through `paging::map` with a `Window` token.
  `mm/heap.rs`: the `#[global_allocator]`, growing in the heap window.
  Its ktest seam `refuse_from(bytes)` refuses allocations at or above the threshold
  only on the calling thread (`usize::MAX` disarms), like the countdown
  `refuse_after`; #702's `heap_refuse_from_is_thread_scoped` checks another
  thread can allocate while the caller is refused, size bounds, and disarming.
  `mm/stack.rs`: kernel stacks with guard pages, a dropped one's slot
  reused (#300; a stack that couldn't wait for its range's TLB flush
  counted by `Fallback` reason, shown in `mem`); `arch/x86_64/stacks.rs`
  holds their registry (backtraces, overflow reports). `mm/tlb.rs`: retiring dropped stacks' pages from every
  CPU's TLB before reuse (`unsafe fn retire` giving a `Generation`,
  `flushed_through` the one maker of a `Flushed`, `catch_up` at the timer
  (`on_tick`; `TickFlushesOff` for the ktests) and `WAKEUP` interrupts,
  `join` at the top of `smp::ap_main`, `sync`: IPIs and a bounded wait,
  only outside critical sections, `still_stuck` after a timeout), and
  user address-space TLB shootdowns (#376: synchronous `shoot_down` over
  vector `0x3e`, `arch::idt::TLB_SHOOTDOWN`, handled by `on_shootdown_ipi`,
  `FULL_FLUSH_PAGES`, `STALL_WARN_NS`, shared `wait_for_ipis` done-predicate loop
  and stall-warning formatting).
  `mm/membarrier.rs` (#640): lock-free `MEMBARRIER_ACKS`, private expedited
  barriers on active CPUs through `idt::MEMBARRIER` (0x3d), retrying busy ICR
  sends and waiting with interrupts enabled. `membarrier_targets_active_remote_cpu`
  checks a real remote acknowledgement with up to three stable-target tries;
  `process::membarrier_syscall_acknowledges_remote_cpu` covers the syscall dispatch
  path; `user_vm::AddressSpace` retains registration
  across fork and starts unregistered on exec. The initial stall warning is
  host-timed in `klog.py`.
  `mm/paging.rs`: the kernel's page tables (HHDM, W^X image, map/unmap,
  MMIO window, crash-report walk; `protect_user_range_with`, one walk
  deciding each user leaf's rights, #375; `UserLeaf::was_device` and
  `PTE_DEVICE` uncounted/unfreed leaves preserved across `protect`/`unmap`/`destroy_user_root`, #734). `arch/x86_64/paging.rs`: CR3, TLB, NX/WP,
  PAT.
  M11 S3 (#657): `PageCharges` owns resident/table charges; `AddressSpace::budget()` exposes authority;
  `map_leaf` consumes Reservation tokens, fork reserves copied leaves,
  unmap/teardown refund charges, and exec retains the process budget.
  `mm/oom.rs::Scope` filters victims by budget and tracks independent pending
  kills while sharing teardown generations.
  `mm/oom.rs` (#643): `recover` selects under `process::oom_decide` / `ProcTable::oom_decide`,
  marks the per-space `Record` through consuming `Selection` → `Marked` tokens,
  sends allocation-free thread-directed SI_KERNEL kills through `oom_kill_group`
  to every sharer not already exiting, then waits killably for teardown.
  `dying` checks `UserThread::is_exiting` before retry or selection, so
  robust-futex exit cleanup cannot kill another process before group exit.
  Snap-gate retries preserve budget refusals through `RetriedFault::BudgetExceeded`
  (#655, #657); OOM retry rechecks victim/exit state before repeating.
  An initial retry avoids unnecessary kills; queue reservation failure yields
  until teardown without allocating. Exiting winners emit INFO with the number
  of sharer kills; polling emits one INFO.
  `OOM_PENDING` / `OOM_GEN` serialize victims and close teardown/wait races;
  `sched::WaitQueue::wait_killable_reserving` reserves and enqueues in one hold.
  `lumen_proc::oom::choose_victim` filters eligibility and orders RSS plus
  table pages, breaking ties by `usage_slot`. Ring-3 exceptions and
  `user::fault_in_writable` share recovery, passing a `StackGrowth`
  (`current_stack_growth()` from ring 3, `Deny` from writable fault-in, #611). The ten #643 ktests cover selection,
  RSS versus statm, sharer teardown/wakes, retries, lost mappings, fallback,
  thread-only exit cleanup with a larger candidate, writable faults, deterministic
  reservation polling (including a killed
  faulter), stopped victims and the real `ProcTable::oom_candidate` adapter;
  `test_linux_vm::test_oom_kills_largest_process` checks distinct victim/faulter
  identities and survival. `klog.py` owns the kill/fallback WARN and
  exiting/poll INFO patterns; `mm_scale.py` uses the kill and ring-3 fallback
  patterns for capacity-kill outcomes.
  `mm/user_vm.rs` owns device-backed mappings (#734, X3a). `mm/mod.rs`
  re-exports `DeviceObject`, `DevicePage` and `DeviceHandle`. The unsafe
  `DeviceObject` contract covers frame ownership, stable page identity and
  cache types. The private 10c `DEVICE_OBJECTS` registry (`DeviceRegistry`)
  indexes live registrations by ID and Arc data pointer, fixes the access
  ceiling and retains objects through shootdown. `AddressSpace::mmap_device`
  and `mmap_device_with_limits` use `device_pages` for one lookup per page,
  then `paging::prepare_user_tables` before fixed replacement.
  `has_device_mappings` reports live device VMAs. Each VMA takes one
  `DeviceUseRef` at mmap, fork or split (`munmap`, `mprotect`, `MAP_FIXED`,
  `mremap` fixed destination, `MADV_DONTFORK`) and releases it after
  shootdown. `mprotect` and `fork_copy` preserve UC/WB on `PTE_DEVICE` leaves.
  Device sources reject `mremap` and follow VM_IO | VM_PFNMAP advice
  restrictions. `mlock` and MCL_CURRENT include device VMAs in limit checks,
  then skip them for locking. MCL_FUTURE skips them too. Shared futexes use
  `FutexKey::Device`. Device pages contribute to `statm.size` only, outside
  `resident` and `shared`. The `*device*` ktests use `TestDeviceObject`,
  `paging::set_test_bar_uncached` for the fake BAR's owned HHDM run and
  `paging::fail_user_table_alloc` to verify fixed targets survive table OOM.
  Permanent special frames, vDSO layout/auxv integration,
  counted read-only mappings and split-offset refaults (#718); `Backing::Special`
  never coalesces and restricts protection/remapping. `linux::exec` registers
  the mapping/lifetime ktest. Per-process address spaces (`AddressSpace`: VMAs,
  ELF loading, streaming `from_images_with_stack` from `ImageSource` with
  `rlimit`-sized stack (#381), anonymous and file-backed `mmap` (`mmap_file`, `Sharing`,
  #255), per-open-mount `NOEXEC`/`VM_MAYEXEC` and mapping writer references
  (#656: `mmap_zero_with_limits` preserves the execute ceiling for `/dev/zero`;
  `OpenGuard::take_mount_refs` separates per-description mount/writer
  references from the single inode guard; `Mapped::kept` retains each through
  unmap, replacement, remap and fork; retired references drop after Lock 1),
  `munmap`/`mprotect`/`brk`, the page-fault paths (zero-fill, the
  page cache's pages, copy-on-write, dirty promotion, `FaultResult::BusError`,
  `FaultResult::Retry` and `handle_page_fault_retrying` for closed snap gates #655),
  `write_protect_file_mappings` / `write_protect_shared_file` (cross-space
  shared-leaf write-protection before snap sync, #655),
  `invalidate_file_cache_mappings` / `invalidate_file_cache_leaves` (leaf-selective
  page-cache unmap preserving CoW private pages for live `undo`, #658),
  `invalidate_file_from`, `Mappers` and `invalidate_file_mappings`
  (cross-space truncation invalidation + shootdown, #378), `futex_key`
  (`linux::futex::KeyResolution`, #383), teardown (every counted frame released);
  #643: `rss_pages`, counted by `map_leaf` / `unmap_leaves` for non-device
  leaves (including both mremap sites). `map_device_leaf` charges only tables
  and `unmap_leaves` skips RSS refunds for device pages (#734); teardown publishes `Reaped`
  only after releasing every user leaf, lower-half table and Lock 1; Drop only asserts no victim remains.
  Also `mremap`, VMA inheritance/lock flags,
  lock accounting, advice handling, `vm_status` for procfs's VmLck/VmPTE
  (`paging::map_user_page_counted` charges table allocations), sized shared
  anonymous objects with VMA-owned identity and offsets for fork/remap aliases and hole
  invalidation; `tmpfs::TmpfsInode::punch_pages` and `PageCache::punch_pages`
  invalidate mapper leaves before and after removing file storage (#596;
  `MADV_REMOVE` returns `-EPERM` under `F_SEAL_WRITE`/`F_SEAL_FUTURE_WRITE`, #597),
  and `Mappers::writable_vmas` + `WritableReservation` for shared may-write VMA accounting;
  `m10_remap_moves_frames_and_fork_omits_flagged_pages` and
  `m10_remap_rekeys_cache_pins_and_writable_guards` exercise remapping;
  `m10_future_lock_growth_and_populate_permissions` checks lock limits and
  explicit population permissions. `m10_shared_anon_dontneed_remove_and_unpopulated_alias`,
  `m10_tmpfs_remove_punches_all_sharers_and_preserves_neighbors`,
  `m10_vmpte_counts_allocated_tables_and_teardown`, and
  `m10_writable_vmas_balance_and_retire_before_decrement` cover backing
  lifetime, hole punching, table accounting and VMA-count retirement.
  Additional #596 regression ktests (also listed in `tests/features/mm.toml`):
  `m10_shared_identity_size_and_offset`,
  `m10_limits_protnone_and_locked_advice`,
  `m10_remap_errors_and_maymove`,
  `m10_reserve_failure_preserves_both_ranges`,
  `m10_shared_partial_resize_remerges`,
  `m10_current_limit_for_file_and_brk`,
  `m10_mapping_growth_does_not_clone_vmas`,
  `m10_zero_size_remap_overlap_refaults`,
  `m10_remove_requires_current_write_permission`,
  `m10_remap_shrinks_across_split_vmas`,
  `m10_map_locked_zero_limit_is_eperm`,
  `m10_tmpfs_remove_invalidates_before_and_after_punch`,
  and `linux::syscall::mem::tests::mem_locked_syscalls_and_invalidate`.
  Remap validates without cloning the VMA tree, reserves leaf/image buffers
  before mutation, and duplicates zero-size shared mappings through refaults.
  Not tested: allocator failure in the remaining infallible BTreeMap node
  inserts under Lock 1 (`SharedAnon::page`, `pinned_pages`, `writable_maps`,
  VMA splits/insertion). Stable BTreeMap has no fallible allocation/reserve
  API; `try_insert` is not an allocation-failure API. Lock-future mmap/brk
  still clone for transactional limit checks. Physical page allocation and
  remap buffer reservation have failure coverage; heap node OOM does not.
  #375's `fork_copy` (private leaves read-only in both spaces with their
  counts raised, shared anonymous pages populated and shared, page-cache
  leaves refaulted), the copy-on-write split (`split_private_leaf`: reuse at
  count 1, else copy, shoot down, then release), `users` with
  `add_user`/`drop_user` (teardown at 0), and `active_mask`/`switch_loaded`
  driving `mm::tlb::shoot_down` across active CPUs (#376);
  #600: `handle_page_fault_with` retains Lock 1 across one reclaim-and-retry after
  `OutOfMemory`; `resolve_page_fault` performs each attempt; `pinned_pages`, `writable_maps` and
  `mapped_files` (`KeptFile`: a mapping's open reference and path; the
  `MappedFile` that `mmap_file` takes also carries its description's
  shared-write right, `O_RDWR` or not, which only `mmap_file` reads, into
  the VMA's `may_write`);
  `map_place` and `map_anon_at`; `msync_files`, what `msync` writes back,
  found under the lock; the images' maps names, `ImageFile`s recorded by
  `commit_loaded_elf` and trimmed by unmaps; `format_maps`; `Statm` (`Display`)
  and `statm` (resident/shared/text/data+stack pages, counting `PROT_NONE`
  leaves as resident, `text_pages` from `PF_X` ELF segments, stack reservation
  charged by its `stack_committed` low-water mark with 128 KiB initial expansion
  and `StackGrowth`-checked demand stack growth via `handle_page_fault_with`,
  using `Process::rlimit_as_soft` / `current_stack_growth` for `#PF` and
  `StackGrowth::Deny` for `fault_in_writable` and `MADV_POPULATE_*` (#611);
  `StackRole::Moved` stack pages charged in full and never grown (#613);
  demand stack growth charging only `StackRole::Reservation` pieces in `[page_va, stack_committed)` via `VmaMap::stack_growth_bytes` (#648);
  `mremap` performing `MREMAP_FIXED` destination and shrinking-tail unmaps
  before `vma_to_resize` checks (#631); ktests
  `linux::process::rlimit_as_stack_growth_is_per_clone_vm_process`,
  `mm::oom::oom_retry_keeps_stack_growth_policy`,
  `madvise_preserves_elf_image_bytes_and_execution` (FIXED destination image trim),
  `stack_growth_denied_for_gup_paths`,
  `mremap_moved_stack_preserves_accounting_and_stops_growth`,
  `stack_growth_past_a_moved_page_charges_only_the_reservation`,
  `mremap_fixed_unmap_order_and_dontunmap_rejection`),
  `mmap_anon_with_limits`/`map_anon_at_with_limits`/`mmap_file_with_limits`/
  `mprotect_with_limits`/`brk_with_limits`, and `mremap` growth checks (#598);
  `release_order`, the ktests' unmap-order recorder).
  `trace.rs`: trace rings (three per CPU), event kinds, `ktrace!`;
  #724 keeps boot rings static, publishes zeroed heap AP rings with
  Release/Acquire ordering, skips absent CPUs, and offers non-panicking
  crash lookup; `ktrace!` skips absent rings. `ap_rings` ktests cover zeroing
  with dirty-block overlap asserted, independent streams,
  absent CPUs and marker reads advancing to their deadline.
  `write_report` (#709: `shell/commands.rs` and `crash.rs`'s event lists and
  claimed/dropped summaries share counts captured before output, with the
  crash events indented; `write_recent_until` bounds the list,
  `write_recent` keeps the script interface, covered by
  `xray_events_leave_the_main_ring_alone`'s marker and newest-event checks;
  `trace_claimed_count_matches_printed_events` records from the output sink), the boot timeline
  (`Timeline`), X-ray's rings (#198: one per CPU; typed recorders for run-queue
  changes, handled device interrupts and `SpinLock`s that waited; `read`: any ring
  of an online CPU, events since a sequence number with the gap counted; `cpus`),
  and M11 X's Linux workload rings (#654: `Stream::Linux = 2`, per-CPU 4096-event
  rings, private off-by-default atomic filter `Off`/`All`/`Pid(tgid)` + generation
  + `LINUX_CONTROL` `SleepMutex<u64>` with app-end reset via `release_linux_filter`,
  `syscall_entry`/`syscall_exit`/`finish_pending_trace_syscall_eintr` fed from
  `user::dispatch_syscall` and `linux::signal::resolve_restart`, `user_fault`
  from `idt.rs` ring-3 `#PF`, and `record_linux_futex_wait` from `linux::futex::wait`;
  per-process atomic `TraceCounters` on `Process` with a lazily heap-allocated
  512-entry syscall array; `FaultResult::Resolved(Resolution)` in `mm/user_vm.rs`;
  `trace linux on [pid] | off | counts <pid>` in `shell/xray.rs`). `acpi.rs`: ACPI
  discovery (CPUs, LAPIC, I/O APICs, HPET, the MCFG's ECAM regions, the S5
  power-off registers) and the firmware-table reader. `pci/mod.rs`: PCI
  functions found over ECAM at boot (`pci::devices`, which `lspci` lists,
  and `pci::status`), the registry (one slot per function: its BARs'
  mappings and who claimed it), `pci::claim`, `DeviceResources`,
  `FunctionConfig`, `pci::failed_after_bind` (a driver giving its
  device up after binding), and `pci::KtestSlotGuard` / `pci::ktest_check_restored`
  (ktests: restores a function's binding and command register on drop while
  leaving permanent BAR mappings recorded for the kernel's life, and asserts
  owned slots match before/after except newly added mappings, #517); `pci/msix.rs`: a claimed function's MSI-X
  vector (`DeviceResources::msix`, `MsixVector`); #719 adds MSI sequencing
  through `lumen-pci::msi::program`, `MsiVector`, `InterruptRecord`,
  `interrupt_vectors`, MSI-X preference, typed interrupt claims, and edu/megasas ktests.
  #719 serializes claim command writes with DMA stops and retires stopped Free slots. `drivers.rs`: the driver table (`DRIVERS`) and
  `probe_all` (declines, the MSI-X vector and readiness checks). `virtio.rs`: the adapter for
  `virtio-drivers` (the `Hal`: DMA runs from the frame allocator, bounce
  buffers holding `mm::dma::DmaRun`s (#719), probe status; #473 adds allocation-free sharing/unsharing of
  subranges in recorded DMA runs: a counted live share makes `dma_dealloc`
  refuse until it is unshared (after completion or reset); 234 worst-case
  runs, 22 spare;
  `transport`, `VirtioTransport` and its MSI-X
  vectors, `VirtioTransport::queue_indices` (optional live-DMA ring indices),
  `StatusHandle::wait_for_deadline` (#688: shared absolute start and
  `MissedRule` across deadlines),
  the `Doorbell` a driver's interrupt
  rings, or the driver itself to wake its thread: `mouse::hold`). `blk/` (M7, M11 #655): `virtio_blk.rs` the
  virtio-blk driver (`DRIVER`, `VirtioBlkDevice`: a `lumen_bcache::BlockDevice` over one queue and its
  MSI-X vector; #688 `await_used` shares read/write/flush waiting and retirement;
  `wait_request` warns once at 5 s with optional queue indices, status and the device's
  missed-interrupt count so far, logs slow completion, and retires at 120 s from the
  same start. Stage 2 polls every 5 s for completion, missed interrupts and fault bits;
  deterministic clock/bell ktests start at nonzero uptime and cover those polls,
  completion during the index read, missed interrupts across stages, missing indices,
  per-chunk sectors in read/write waiting, leak counts and retirement).
  #725: `nvme.rs` owns four controller slots, interrupt trampolines, missed
  interrupt accounting, Lock 8 serialization, bounce DMA, namespace registration,
  serial-based write checks, PCI failure retirement and shutdown notices.
  `mod.rs` forwards serials through partitions and sizes `blk` transfers by sector.
  #719: `virtio_blk.rs` retains four private slots and queues; `mod.rs` owns
  the bus-independent registry (`RegisteredBlock`, `BlkEntry`, monotonic ids,
  `devices`, `device`), `PartitionDevice`, GPT scanning before atomic publication,
  and each mountable entry's `BlockCache<Arc<dyn BlockDevice>>` (GPT parents
  and scan-I/O failures have no cache and refuse raw writes with distinct reasons;
  `replace_cache` swaps in the `SnapDevice`-backed cache at mount;
  a `BlkEntry`'s cache only through `stats` and `into_cache`, which `vfs::init` mounts behind ext4's
  `LatchedCache`, #349); `snap.rs` (`SnapDevice`, Lock 7a `SleepMutex<SnapEngine<...>>` between `BlockCache` and
  the registered backing device, `store_full` flag for `TripCause::StoreFull`; #663
  `quota_epoch` exposes atomic seal/reset/layer-presence and lineage mirrors for admission;
  `seal` is the newest layer identity issued (advancing on undo too), while
  `reset` re-arms warnings only; lineage restores the accounting;
  #658 `prepare_live_undo`/`execute_live_undo`/`clear_store_full`); `mod.rs` the `blk` command (the devices; `read`/`write` by sector and
  `flush`, straight to the device, past its cache; `set_write_protected` makes `blk write` refuse snapshot stores and their snapshotted base). `rng.rs`: randomness: `rng::fill`, `u64`, `below`,
  `sources`, `stats` (the shell's `random`, rhai's `random()`),
  `is_seeded`, `poll_seeded`, `SEED_WAIT` and `mix_seed` (seeding wait queue for devfs, #547), RDRAND and
  the virtio-rng driver (its own queue, one deadline per request, dropped
  on a failed request) feeding a ChaCha20 pool. `power.rs`: `reboot` and `shutdown` (ACPI S5;
  the shell's commands sync the filesystems first, `shell/commands.rs`'s `sync_then_announce`, #352;
  #655's `CleanShutdownGuard` holds `GateClosed` across reset/S5 after persisting the Open layer map and `clean` mark, clearing `clean` if S5 returns);
  `arch/x86_64/reset.rs` their registers.
  #725: `power.rs` notifies NVMe controllers with interrupts off before
  reset or S5 and wakes their waiters if S5 returns.
  `interrupts.rs`: 8259s masked, local APIC on, I/O APIC inputs masked,
  `route_isa_irq` (MADT overrides, handler registered before unmasking).
  `mouse.rs`: the virtio tablet (#98; bound by class, read by its own
  `mouse` thread, which moves the pointer; `mouse::status` for `mouse`;
  `mouse::hold`/`release` stop and resume its reads, for overruns on purpose;
  each frame also into `input::POINTER`).
  `make run` attaches a tablet.
  `input.rs`: the desktop's input rings (#151): `POINTER` (every tablet
  frame) and `KEYS` (every key event), `lumen_input::Ring`s behind leaf
  locks (`LockedRing`, an `InputDevice`); `mouse events`, `kbd events`.
  `serial_in.rs`: COM1's input by interrupt (IRQ 4) into the queue the
  serial shell blocks on (a 100 ms deadline as a safety net, counted and
  warned about; `serial` shows it); it polls, yielding, without that
  interrupt or before the boot CPU's scheduler runs, and blocks for good
  without a UART; the UART's one reader; readiness subscriptions
  (`subscribe_poll`, `note_poll_woken`, #374) and `wait_or`/`wake_reader`
  for the console tty input thread (#389).
  `keyboard.rs`: the PS/2 keyboard (8042 init, IRQ 1, `pc-keyboard`
  decoding through `lumen_input::KeyDecoder`, each key event into
  `input::KEYS`, `lumen.keymap=`, layouts backed by `lumen_input::LAYOUTS` and
  lock-free `layout_name()`/`layout_has_altgr()`, #697); `arch/x86_64/i8042.rs` its ports.
  `tty.rs` (M8, #388, #389; M11, #652): terminal line disciplines (`Tty` over
  `lumen_tty::LineDiscipline`, Lock 9a `SleepMutex`, readiness through
  `KernelPollHead`, `read`/`write`/`ioctl`/`poll`, job control, `leader_exit`
  and Linux `tty_old_pgrp` preservation across master hangup, plus kernel PTY
  master helpers `set_winsize`/`set_size`/`winsize`, `read_master_nonblock`,
  `write_master_nonblock`, `acquire_leader`, `unlock_slave`, `open_slave_kernel`,
  `subscribe_poll`), console tty instances (`tty::init`, `tty::console`) and
  `ConsoleSession` (exclusive `tty-serial`/`tty-vt1..4` input threads for
  running Linux root processes, #389).
  `time.rs`: boot RTC anchor and final per-CPU vDSO capabilities, ordered
  TSC handshakes (`lumen.tsc_warp` scenario seam), TSC_AUX setup (#718);
  TSC and LAPIC timer calibration (judged by each clock's
  tolerance; `lumen.stall_tsc_windows=`/`lumen.stall_timer_windows=` stall
  them for scenarios), the boot origin
  (`mark_boot`, `since_boot_ns`), `now_ns`, `sleep`, `ticks`.
  `demo.rs`: the `mandelbrot` (bands on every CPU) and `life` commands, and
  the launcher's Mandelbrot window (`draw_bands`: a window's surface lent
  as bands to a thread per CPU through `sched::scope`; #157's Life window
  is the Life app since #202).
  `perf.rs`: #724 keeps the boot sample buffer static, publishes zeroed
  AP buffers before startup, and skips absent CPUs (allocation with
  dirty-block overlap asserted, and absent-AP ktests). `perf top`, the
  sampling profiler (#205): the timer tick's
  samples (`on_tick`, a call and one load unless a profile runs) into a
  per-CPU `lumen_perf::Buffer`, `profile` (a count per CPU, not a duration;
  a `Profiling` guard disarms; silent CPUs a hint), ranked by function (an
  `FnIndex` over `symbols::functions`, built per ranking; `<unknown 0x…>`
  rows) or `--threads`; refused in a pipeline; `perf burn` spins
  `burn_loop` on a CPU (`StartError`, `StopError`; a stopping burn keeps
  its slot and handle until a stop sees it finished, every wait stopping
  on `q` or Ctrl-C).
  `app.rs`: WASM apps (M5): the embedded modules (`App`, `BUNDLED`, `TEST_APPS`, written by
  `kernel/build.rs` from `build/apps`); `app/runtime.rs` the runtime (#199: the table of apps,
  `precheck` then a slot under its lock, loading on the app's own thread behind a start gate
  (`live`), one `Engine` per app with section 8's wasmi configuration, the import/export/fixed-memory
  checks, `out_of_memory` (instantiation's and the translator's), fuel slices through one slice-end
  path (`end_slice`/`begin_slice` over the store or a `Caller`: the kill flag, the close grace, fuel
  debt), one reader of wasmi's answers (`step`: a host function's recorded `Stop`), each app's `Life`
  (one phase, moving only forward, and one `Outcome`, the first recorded; `finish`; a load failure
  printed by `run` or logged once, `start_line`, `stopped_by`), `kill` waiting at most `KILL_WAIT_NS`
  (`kill_outcome`, `Phase::place`), the `app-reaper` joining ended apps (full-table admission waits for an ended app
  to be joined before retrying, including on a single-slot machine); `apps` (records), `run`,
  `kill`; `desktop_apps` and `start`, the launcher's); `app/window.rs` the window and text calls (#206:
  `AppWindow`, an app's one window on the live desktop with the event in hand (`Held`) and `text_draw`'s
  scratch surface; the canvas copied in by rows; `window_wait`
  through `blocking`, a kill waking it through the window's `Waker`; fuel by the pixel and by the glyph
  rasterized) and its automation tree (#207: `window_publish`, the app's ids mapped to global ones;
  requests taken by `request::take` and handed on as the app's ids, one running (answered `OwnerEnded`
  by `AppWindow`'s `Drop`, after the window); `IdMap` for the ids; `window_answer`, answered from the published tree; the request
  ktests over a screenless desktop); `app/host.rs` the `lumen` host
  functions without a window (`entry`: the kill flag, a slice
  end with too little fuel left, `CALL_FUEL`, for every call; `ending` for `exit` and `panic`;
  `blocking` for `time_sleep` and #206's `window_wait`; `read_trace`; M11 X #654:
  `trace_linux` and `trace_linux_counts` gated by `Trace`); `app/tests.rs` the runtime's
  ktests, over hand-assembled modules (a `Spec` builder) and the test apps, with seams for a kill at
  a resume, a failed reaper spawn and the heap refusing. And
  #197's checks: `wasmi` (`portable-dispatch`: a constant native stack depth
  however long a module runs; functions compiled eagerly; see ARCHITECTURE sections 2 and 8) running a
  module in fuel slices (`run_in_slices`, `run_bounded` with a resume cap: out of fuel, yield, refuel at
  least what the instruction that ran out needs, resume; `Failed`: load, export, run (after how many
  resumes) or the resume cap; a host trap is an error, never a panic), `wasm` (the checks in the booted
  kernel, shared with the ktests: `LoopChecks`, its resume band from the loop's fuel per iteration) and
  its ktests, over hand-assembled modules (`app/modules.rs`: a long loop and call depth, one float
  operation per export, a bulk `memory.fill`, a generated large body). `app/wire.rs`: ktest only,
  postcard's encoding and decoding rules over serde-derived types (the wire types themselves are
  `lumen-app-api`'s `event`, `tree`, `answer` and `wire`, host-tested). `mm/heap.rs`'s `peak`/`reset_peak`: the heap's high-water mark (and, in the ktest
  kernel, `refuse_from`: the heap refusing big allocations on the calling
  thread only, for `not enough memory`; #702).
  `font.rs`: the desktop's anti-aliased text (`lumen-font`): `font::face`,
  the UI font parsed on first use and shared; `font::Text`, one drawing
  thread's glyph cache over it (`draw` glyph by glyph inside a clip,
  rasterizing only the glyphs reaching it and saying how many it did,
  `measure`, `line_height`; `TITLE_PX`, `TEXT_PX`, `HEADING_PX`); `font`
  renders the golden sample twice (timings, cache, golden check), as its
  ktest does.
  `screenshot.rs`: `screenshot`: the screen captured (`capture`: the
  desktop's back buffer while it is shown, `desktop::capture`; else the
  framebuffer read once under the screen's lock, `term::read_pixels`,
  which says if a canvas held the screen), encoded on a 256 KiB stack, sent as a base64 frame
  on serial (the format: ARCHITECTURE section 11).
  `sound.rs`: the virtio-sound driver (its `sound` thread owns the device,
  playing `lumen-synth` sources paced by the device), `beep`, `play`,
  `volume` and `sound`.
  `vfs/` (M7, #253; M11 N1, #655; M11 N2, #658; ARCHITECTURE section 9): `vfs/mod.rs` the kernel's VFS
  tables (`KernelVfsTables`: lumen-vfs's `VfsTables` on `SleepMutex`;
  `KernelLocks`/`KernelLeafLock` and `KernelPollHead`, #374), `init` (recognises snapshot stores by
  `lumen-snap` magic without formatting, pairs and runs boot recovery via `SnapDevice::open_and_recover`
  before mounting the first ext4 entry in `BlkAddr` order (whole disks and partitions) at `/`,
  mounts a marked base read-only if its store is missing or read-only and skips unrelated
  read-only stores (#725), clears `clean` on rw mount, exposes `root_ext4()`, else falls back to tmpfs root; `/tmp`, `/dev`,
  `/dev/pts` (#388), `/dev/shm` (a 1777 tmpfs on `DevId::DEV_SHM`, #433),
  `/proc` over it). #719: `vfs::init` selects roots by exact PARTUUID when supplied,
  pairs selected roots only with snapshot stores on the same parent disk, and
  uses ERROR plus tmpfs for invalid or unmountable selections. `vfs/snap_gate.rs` (per-volume `SnapGate`, `GateGuard`, non-`Clone` `GateClosed`,
  closer serialization, 10 s `EBUSY` drain timeout, per-thread depth slots on `sched::Thread`,
  entered by ext4 VFS ops and `linux::exec::Image::parse` and `try_enter`ed by `user_vm`'s fault path with `FaultResult::Retry` and
  `write_protect_file_mappings` plus `ext4::reclaim_dirty_pages`; `ext4::TripCause::{Device,StoreFull,Corrupt}` with escalation from `StoreFull` and reset on live `undo`),
  `ext4::Ext4FileSystem::live_undo` (pre-commit scratch/pin checks, `PageCache::discard_all`, `BlockCache::invalidate_all`, zero-alloc `Ext4::reload_in_place` and `Inode::read_into`, single atomic `Ext4Inode` Live/Detached/Stale lifecycle, `i_generation` + type checks on revalidation and disk re-reads, `FsInvalidationScratch`, and `StaleDetachPlan` across `MNT_NAMESPACES`), `sync_all` (each distinct filesystem across registered mount namespaces
  flushing its own inodes once),
  and the `mount`, `sync` and `vfstest` commands (`mount`'s `used`/`limit`:
  a tmpfs mount's quota, through `mounts_with_fs` and `tmpfs::quota_use`,
  #324; an errored ext4 volume's mode `ro,errors`, #349; `vfstest`: file
  operations from the kernel shell, for the scenarios to set up and inspect
  files around ring-3 programs; `run_dev_tmp_proc_checks` (`vfstest
  dev-tmp-proc` and `vfs_boot_mounts_tmp_dev_proc_work`): `/tmp` mode 1777,
  32 MiB quota limit, `O_EXCL` create, write charge, open-unlinked detach,
  and return on unlink and the last close without filling `/tmp`, reporting
  both primary and cleanup unlink errors, #507, #510);
  `vfs/namespace.rs` (#656) owns the initial `MntNamespace`, weak
  `MNT_NAMESPACES` registry (first weak entry inline, additional entries lazy)
  and `BootMounts` compatibility adapter. `filesystems` upgrades weak
  namespace entries outside the registry leaf and deduplicates their filesystem
  snapshots for sync; `current_root` supplies the caller or initial root.
  `vfs::lookup` supplies the common effective-credential cache adapter.
  Boot mount setup reuses resolved
  mountpoint inodes without adding redundant cached names. The boot
  VFS tables hold no legacy `MountTable`; mount objects are their sole
  topology and policy source. Mount listings reconstruct directory names
  through the tree, including devfs's parent links for `pts` and `shm`.
  Process `fs_context` publishes fs and mount namespace together and releases
  both at exit (#656 round 1); fork snapshots the same joint leaf.
  `FsState::root` and `Cwd` each keep one mounted `OpenGuard`; their
  `Path`s come from that guard. `FsState::install_root` swaps prepared
  root/cwd references and drops displaced guards outside its leaf. Kernel process launches
  open stdio and cwd with explicit boot Paths even after binds duplicate a
  filesystem (`test_boot_namespace_bind_keeps_process_launch_paths`). `linux/syscall/at.rs`
  starts Linux pathname operations at the caller root and the cwd/dirfd mount;
  `linux/syscall/mount.rs` owns mount, umount2, pivot_root and chroot.
  `linux/syscall/cred.rs` handles NEWNS unshare/setns and `process/clone.rs`
  handles NEWNS cloning. `vfs/procfs.rs` exposes per-target mountinfo/mounts,
  checked cwd/root magic Paths and namespace-bound nsfs descriptors. Mount
  listings use the target root and mount ID order, omitting unreachable rows.
  PTY descriptions retain their original mount across endpoint attachment;
  the last mount of a device evicts its global inode/dentry cache entries.
  `linux/sandbox.rs` builds private roots and restricted binds before dropping
  credentials (#663: `--store` uses the `memory_limit` grammar via
  `store_limit`; both sandbox and agent install immutable process quotas;
  `linux/process/agent.rs::DEFAULT_STORE_BLOCKS` supplies the agent's 64 MiB
  default; `AgentLimits` carries named memory/store budgets and default
  provenance into `launch_agent`; `store_install_limit` clamps to the boot store pool before
  the spawned thread installs it).
  Shared `uid_in_use` and `load_initial` helpers also serve C2's
  `launch_agent` and `agent_identity`, #661; `tools/linux-m11/m11_escape.c`
  and `test_sandbox.py` exercise
  the resulting filesystem boundary and the busybox namespace commands.
  `mount_namespace_fork_inherits_private_tree_and_paths` checks both private
  and shared `FsState` inheritance from a copied namespace.
  #656's mount helpers centralize `want_write`, `restricted`, `effective_start`
  and filesystem naming; `FsState::paths` snapshots root/cwd together.
  Regression ktests cover rename waits, pivot(".", ".") detachment, reader-root
  procfs names, ambiguous device policies and devpts identity after number reuse.
  `sync_all` omits filesystems reachable only through lazily detached mounts.
  `vfs/tests.rs` the ktests of `mod.rs`'s code (`lumen_kernel::vfs::tests::`,
  incl. `vfs_tmp_quota_check_passes_with_scarce_frames` chaining held frames
  intrusively until at most half `/tmp`'s 32 MiB quota in free physical frames
  remains, #507, #510, and `vfs_check_tmp_cleanup_and_error_reporting`, #510;
  `vfs/ext4.rs` and `vfs/page_cache.rs` keep their own; `MemBlkDev`, the
  in-memory block device those files' ktests use too (`fail_device_writes`:
  the block cache's writes back failing, #331), stays in `mod.rs`);
  `vfs/page_cache.rs` the frame-backed `PageCache` shared by ext4 and tmpfs
  (#600: `init_limits` scales ext4, tmpfs and detached budgets from usable RAM;
  `QuotaCounter::for_mount` charges the mount then `SHARED_TMPFS_QUOTA`,
  rolling back on refusal; `for_memfd` backs the internal memfd tmpfs, charging pages and inode metadata to only the shared ceiling.
  `kreclaimd` (not spawned in ktest builds) waits for pressure on a queue whose
  single waiter capacity is reserved before spawn and retained across waits (other
  queues still free empty buffers); a ktest checks buffer identity and retained capacity after each of eight timed waits without refusing other threads' allocations; CPU 0's timer checks `LOW_MEM` every 100 ms and only wakes it when set, so idle ticks record nothing. It accepts sleep-safe wakes and
  backs off to 5 s without progress and re-arms pressure below the high watermark so pinned windows do not strand a reclaimable suffix; `reclaim_for_memory` serves fault retries
  and the worker; `maybe_reclaim_ext4_pages` wakes kreclaimd and reclaims below the free-memory low threshold. Dirty and writable-map tracking, ext4 soft reclaim and hard cap
  with 32/64 MiB floors (ext4 leaves the high/low free-frame watermarks as headroom,
  rather than capping reclaimable data at RAM/8); clean eviction and dirty reclaim
  inspect at most 256 entries using separate persistent per-inode cursors, with
  age ordering within the clean window and full snapshots retained for fsync.
  Reclaim writeback skips pinned/writably mapped pages before charging its quota;
  an ext4 ktest covers reclaim beyond a writable-mapped dirty prefix.
  Deterministic ktests cover synthetic 4 GiB limits and scan counts/cursor progress. One check, `admit_unreclaimable`, for a dirty or mapped
  page, `QuotaCounter` (bytes; a leak logged and its shared charge released when dropped), the detached-inode
  quota; `read_into`/`resize`/`map_page` and the write variants
  `write_from_checked` (ext4) / `write_from_uncharged` (tmpfs), the shared page I/O, #264; a failure past the first page a short count (`page::short_count`), #321; `mmap_page`,
  re-exported as `vfs::mmap_page`: an ext4 or tmpfs file's own cached page
  for a mapping, through `VfsInode::as_any`, and `MappedPage::copy_to_frame` (under the cache lock)
  for copy-on-write, #255; `WritableMap`, the guard counting a writable
  shared PTE, made by `MappedPage::map_writable`; the last writable unmap
  leaving a page dirty, #266; `ktest_files`, scratch tmpfs and ext4 volumes
  for `mm::user_vm`'s file-backed ktests and `linux::syscall::io`'s
  positional I/O, `fsync` and `sync` ktests).
  #663: `vfs/ext4.rs::store_charge` resolves the process quota and page key;
  `with_store_charge` admits writes and truncate tails/ranges;
  `PageCache::write_from_checked` supplies per-page admission callbacks,
  using the quota/epoch resolved once per `Ext4Inode::write_locked` call.
  `MappedPage::with_store_fault` connects
  `mm/user_vm.rs`'s shared-write PTE installations to quota admission.
  `vfs/ext4.rs`
  the writable adapter over `ext4plus` and the `BlockCache` (writeback,
  Gate 6 open-unlinked detach (#600 regression test: quota refusal preserves the
  entry and reclaimable data, rolls back partial reservations, and closing
  lets unlink bypass the detached quota), `rmdir`/`rename`/inline-symlink workarounds,
  undoing a namespace operation's disk changes after a write error, then
  `errors=remount-ro`: the first failed device write, told by the block
  cache's `first_failure` (`LatchableCache`, the controls only the caches
  below the latch have) and latched at `LatchedCache`, the one seam the
  volume holds, makes the volume read-only (syncs stop there, older shared
  mappings get no new writable PTE, a miss with no clean slot read
  uncached, an operation running then `EIO`, `WriteOp::end`) and
  freezes its block cache when the last write-type operation (`WriteOp`,
  naming the one that met it) ends, or at once for a read's eviction with
  none running, #349; the
  link counts kept in memory when an undo fails (`NlinkBounds` through
  `write_links_or_pin`/`raise_links_or_floor`); `rename` split into
  `Exchange` (`RENAME_EXCHANGE`: `run`, `roll_back`, `finish`), `MoveEntry`
  (link, unlink, `roll_back`, `finish`) and a held target (`hold_target`,
  then `put_back_target` or `retire_target`); a removed child's end
  through `ChildFate`/`settle_child`; `snapshot_live`, reclaim's and
  `sync`'s inodes (#640: snapshot allocation errors warn with the device here,
  for both sync and syncfs); a device's number read
  raw from `i_block`, `read_rdev`, #292; the times through `times`'
  `InodeTimes`, clamped on load and by every setter and stored by `store`/
  `store_ctime`, and `new_inode`, the one way to make an inode, #294;
  after an unlink or rmdir failed with its directory unreadable,
  `child_lost_entry`: whether the child's entry went, from its inode
  (`child_after_failed_unlink`'s `ChildReadBack`: zeroed, its first freed
  block free by lumen-vfs's `first_block_freed`, allocated, or unreadable
  (`Undecided`, why): kept live and logged), #330; `Ext4DiskLayout` over lumen-vfs's `Geometry`
  (`block_byte`, `bit_is_clear`, `read_i_block`); `DirHash`, the htree hash
  by `s_flags` (neither flag with `dir_index` mounts read-only,
  `forced_read_only_reason`, a lookup in an htree directory missing a name
  with a byte of 0x80 or above walking the directory, `scan_dir_for`, #308; its ktests' image
  `testdata/unsigned-hash.ext4`, made by `tools/ext4-unsigned-hash-image.py`);
  `ktest_util`, the ext4 ktest helpers `vfs/tests.rs` and `page_cache.rs`
  share: `FaultCache` (writes failed by number, pair or from one on,
  reads by range or after a write fault), `Mnt`, `mount`, `remount_ro`,
  `set_clock`, the ktests' clock, `Ext4Shared::now`; `mknod` FIFOs (#386) and
  `S_IFSOCK` special inodes (`i_block` zeroed, `EXTENTS` cleared, #478),
  and `statfs`, #391; #355: a writable mount runs lumen-vfs's
  `check_allocation` through the block cache first, an inconsistency or a
  volume it can't check mounting read-only with one warning, leaks counted
  at `debug`; the fast-symlink/device/blocks rule from `i_block_kind_raw`;
  #350: a count/bitmap mismatch `ext4plus` reports makes the volume
  read-only);
  `vfs/tmpfs.rs` (its quota charging inodes, directory entries and symlink
  targets besides pages, #267: `charge`, the cost model, `InodeCharge`,
  `EntryCharge` and `Children`, the only code reserving or giving one back;
  `KTEST_METADATA_ROOM` stays below one page: five short-named files or a
  directory plus two files after #600/#601; the quota/rmdir ktest fills its
  data quota with the latter metadata already present;
  `quota_use`, a mount's `QuotaUse` for `mount`, #324; `mknod` FIFOs with
  a boxed `FifoSlot` (`Option<Box<FifoSlot>>`, #386) and `Node::Socket`
  (`S_IFSOCK`, #478), and `statfs`, #391; M10 B2 #597: kernel-internal `memfd`
  tmpfs on `DevId::MEMFD` `0:11` (`MemfdSealing`, `new_memfd`, lock-free
  `memfd_path` from `TmpfsInode::memfd_name`, `memfd_statfs` reporting
  `TMPFS_MAGIC` with zero counts for the internal shm mount; the shared memory cap is not a mount size, `memfd_used_bytes`,
  `st_nlink == 0`), `Seals` (`F_SEAL_SEAL`/`SHRINK`/`GROW`/`WRITE`/
  `FUTURE_WRITE`/`EXEC`, `ANY_WRITE`) in `Node::File` preset to `F_SEAL_SEAL`
  on ordinary regular tmpfs files and memfds without either `MFD_ALLOW_SEALING`
  or `MFD_NOEXEC_SEAL` (or `F_SEAL_EXEC` with `MFD_NOEXEC_SEAL`),
  `get_seals`/`add_seals` (only `add_seals` reads `Mappers::writable_vmas`
  under Lock 4; `try_add_writable_mapping` checks seals and returns
  `MmapSeal::Writable(WritableReservation)` under Lock 4), 2 MiB large-folio
  `F_SEAL_GROW` span checks (`SHMEM_MAX_FOLIO_SIZE`,
  `write_at_with_remaining`, `append_with_remaining`), `truncate`, `set_mode`
  (`F_SEAL_EXEC`), and `punch_pages` seal checks, `as_tmpfs` helper, and ktest
  `tmpfs_memfd_and_regular_file_seals`),
  `vfs/devfs.rs` (`null`, `zero`, `random`, `urandom`, `tty`, `console`,
  `ptmx` with `TerminalOpen::{Ptmx, Alias, Console}` and `terminal_open`, #388, #389;
  `ptmx` is classified as a tty so mount-preserving descriptions route reads,
  readv and positional-I/O checks through their terminal endpoint (#656),
  `DevKind::MountDir`, the fixed `pts` and `shm` directories other
  filesystems mount over, #433; `random_poll_mask` and RNG seeding wait queue
  subscription, #547; random-device poll/select and epoll ktests),
  `vfs/devpts.rs` (M8, #388, #389; M11, #652: `/dev/pts` filesystem `Devpts` on
  dev 0:5, `PTY_MAX` = 256, `TtyEnd` open-description lifetime, `open`
  allocating PTY pairs on `/dev/ptmx`, resolving `/dev/tty`, rejecting
  `/dev/console` with `ENXIO` for `ConsoleIo::Pty`, `console_file`,
  `pty_slave_file` kernel opener for locked slaves, and `allocate_pty`;
  #656 syscall regression tests cover mounted master read/readv before and
  after slave open/close, and reading a sendfile payload written to its slave),
  `vfs/anon.rs` (M9 B0, #471; M10 C1, #601: unmounted anonymous inodes on `ANON_DEV` `0:9`
  with shared `ANON_INO`, `InodeType::Anon` giving `st_mode == 0600` with no
  `S_IFMT` bits, and `AnonKind`/`AnonInode`/`new_inode` naming
  `anon_inode:[eventpoll]`, `anon_inode:[eventfd]`, `anon_inode:[timerfd]`, and
  `anon_inode:inotify` (#601, no brackets per Linux v6.12);
  `noop_llseek` and `/proc/<pid>/fd/N` reopen `-ENXIO` unless `O_PATH` live in
  `linux/syscall/fd.rs`, `pread64`/`pwrite64` `-ESPIPE` in `linux/syscall/io.rs`,
  and `mmap` `-ENODEV` in `vfs/page_cache.rs`'s `page_cache::mappable`),
  `vfs/inotify.rs` (M10 C1, #601: kernel inotify adapter over `lumen-inotify` with
  `TOTAL_WATCHES` / `DIR_WATCHES` and per-inode `VfsInode::watch_counter` on `ext4`
  and `tmpfs` giving a single-load unwatched fast path for data/attribute/close ops,
  Lock 0 `watch_lock` serializing two-phase watch attach/detach/close, Lock 9c
  `INOTIFY_WATCHES` keyed by `lock_id` pinning watched `Arc<dyn VfsInode>` and Lock 9c
  `OPEN_RENAMES` tracking epoch-keyed renamed open descriptions (never held together
  or with 9d; `Arc`s/`Weak`s dropped outside locks), Lock 9d per-instance queue with
  `KernelPollHead` (`POLLIN | POLLRDNORM`) and `WaitQueue` woken after 9d drops,
  single-event pop-and-copy `read` copying to user outside 9d, `FIONREAD`,
  `IN_ONLYDIR`/`IN_DONT_FOLLOW`/`IN_EXCL_UNLINK` (path events only, parent and self)/
  `IN_ONESHOT`/`IN_MASK_ADD`/`IN_MASK_CREATE`, VFS hooks via `lumen-vfs::FsNotifyHooks`,
  syscall-layer `notify_fd`/`notify_fd_change`/`notify_resolved`, deferred `mmap`
  close in `mm/user_vm.rs::finish_gone_files`, and `ExecGuard` held on `AddressSpace`
  until teardown (parent before child), deletion checkpoints on unlink/rmdir (incl.
  ext4 post-removal errors), rename overwrite, last close / uninstalled `KernelFile`
  or `ExecGuard` drop, post-unmap shootdown (`mm/user_vm.rs::GoneFiles`),
  post-`add_watch` insert (plus mount-liveness `umount` re-check), and `cwd` drop /
  process exit, `IN_UNMOUNT` (with `IN_ISDIR` on directories) on `umount`, and
  `/proc/sys/fs/inotify/*` sysctls (default 128 instances / 16384 queued events;
  `max_user_watches` RAM-scaled via `INOTIFY_WATCH_COST` ≈ 1.3 KiB);
  Transfer hooks cover splice/tee/vmsplice (including FIFO endpoints), sendfile,
  copy_file_range, positional vectors, and every successful fallocate.
  ktests `inotify_c2_transfers_vectors_and_fallocate`,
  `inotify_memfd_inode_access_and_modify`,
  `inotify_watch_counts_and_lifecycle_on_tmpfs_and_ext4`,
  `inotify_all_vfs_events_and_deletion_checkpoints`,
  `inotify_flags_excl_unlink_oneshot_fionread_and_poll`, and
  `inotify_proc_sys_limits_and_ram_scaling`),
  and `vfs/procfs.rs` (#635: `FileObj::ProcSeq` owns a `ReadSequence` per
  open file description, shared by dup/fork/SCM_RIGHTS. The first non-empty
  read generates content; offset zero always regenerates, nonzero reads at
  the last read's end reuse it; empty reads do nothing. EOF and last close
  free content. EOF retains its position. Lock 0a spans read/readv, and
  EFAULT rewinds read_pos along with f_pos. Fallible formatting returns ENOMEM; retained capacity is budgeted
  to min(RAM/64, 16 MiB), with warned/counted per-call fallback on overflow (`LumenProcSnapshotFallbacks`). Sysctls
  generate per read. Scalar/vector/positional reads and file transfers use
  `KernelFile::read_at`; regressions `procfs_meminfo_read_sequence_is_consistent`,
  `procfs_snapshot_budget_and_allocation_failure`, and
  `procfs_sysctl_reads_are_not_snapshots`; writable `sys/net/ipv4/ip_local_port_range` and
  `sys/fs/inotify/{max_user_instances,max_queued_events,max_user_watches}` (#601), `filesystems` (#629: fixed 0444 list matching `/proc/mounts`), `self`, `<pid>/{comm,exe,fd,gid_map,limits,maps,mounts,ns/net,statm,status,uid_map}` (#629, #632: `comm` 0644 with kept exited-leader name, `WriteShape::SingleShot { max: 15 }` for single-shot `write` / per-segment `writev` in `fd.rs` leaving `f_pos` unchanged and `O_APPEND` working, `pwrite64`/`pwritev` `-ESPIPE` in `io.rs`, and `sendfile`/`splice` `-EINVAL` for `comm`/`uid_map`/`gid_map` via `WriteShape`; `limits` 0444 from live `Process::all_rlimits`; `bound()` pins `Weak<Process>` on `comm`/`limits`/`maps`/`statm`/`status` returning `-ESRCH` once reaped while already-opened `/proc/<pid>/{mounts,uid_map,gid_map}` stay readable after reap; `FIXED_KINDS` strong singletons, shared `PID_DIR_ENTRIES`, per-`Procfs`-mount `SleepMutex` `Weak` inode cache keyed by `ProcKind` with live-entry preservation on stale-target collisions, `-ENOMEM` on insert failure, and ktest `procfs_pid_reuse_replaces_cached_inode_and_expires_old_weak`), `cpuinfo`,
  `meminfo` (#600/#529: owned-only `MemTotal`, clean/unpinned ext4
  `MemAvailable` (approximate, skips busy caches), Lumen pressure event counters (the 2 GiB gate checks fresh I/O-phase increments; failed-fault reclaim evicts clean pages only, with dirty writeback guarded by a 256-frame reserve), global `Dirty`/`Writeback`/`Shmem` page counters (including shared-anonymous
  object pages and tmpfs/memfd data in `Shmem`, unreclaimable without swap); ext4
  `write_back_page` holds the writeback counter guard), `mounts`, `version`; `uid_map`/`gid_map` mode `0644` where write
  opens, `truncate`/`ftruncate`, `chown`, and `utimensat` succeed (`chmod`
  `-EPERM`), and every write returns `-EPERM` regardless of offset, size, or
  task reap; `procfs_magic_names_use_reader_root_then_path_namespace` closes its
  executable references before unlink and asserts both test inodes are released,
  preventing deferred `/tmp` quota refunds in later ktests (#657); `ns/net` resolving through `net_ns_inode`'s weak registry to
  one immutable `DevId::NSFS` (`0:10`) inode per namespace (#657) with `-EINVAL` read/`pread64`,
  `-EBADF` `pwrite64` on `O_RDONLY` fd, `-EPERM` write open, `-ESPIPE` `lseek`,
  `NSFS_MAGIC` on `statfs`/`fstatfs`, `net:[ino]` fd links (boot
  `4026531840`, private IDs from the shared 32-bit nsfs allocator), zombie
  `lstat`/lookup/readdir succeeding while `readlink`/follow return `-ENOENT`,
  and held link after reap returning `-EACCES`, #537, #549; `mounts`: an errored
  ext4 volume
  `ro,errors=remount-ro`, `lumen_vfs::procfs::format_namespace_mounts`, #349; `/proc/<pid>/maps` from
  `AddressSpace::try_format_maps`, its lines `lumen_vm::maps`'s; `/proc/<pid>/statm`
  from `process::process_statm` (`AddressSpace::statm` + `Statm::Display`,
  zeroed for zombies, #598); `/proc/<pid>/exe`
  updated on `execve`, #381; the node
  kinds, inode numbers, liveness predicates, fds and numeric names
  `lumen_vfs::procfs`'s).
  #667: `vfs/cred.rs::{new_inode, owner}` computes identities before creation;
  ext4 `new_inode` and tmpfs `new_child` store final uid/gid/mode on their
  first write/construction, including `new_memfd`.
  `created_inodes_carry_their_final_owner_on_ext4_and_tmpfs` checks 32-bit
  owners, SGID/umask ordering, real ext4 creates' first writes and fresh lookups.
  `linux/` (M6–M10; ARCHITECTURE section 8): `linux/mod.rs` the
  `linux-raw-sys` re-exports (incl. `net` declared in `kernel/Cargo.toml`, #471),
  `M6_SYSCALLS`, `M7_SYSCALLS`, `M8_SYSCALLS` and `M9_SYSCALLS` (36 new M9
  numbers, #471, #537, #539), and `M10_SYSCALLS` (23 new numbers with
  B1–B3/C1–C2 owner tags, #595), and `POST_M10_SYSCALLS` (15 Wave A calls,
  #640) (the numbers, `syscall_name`; pinned by the
  `abi_constants_match_spec`, `m7_abi_constants_match_spec`,
  `m8_abi_constants_match_spec`, `m9_abi_constants_match_spec` and
  `netdev_ioctl_abi_constants_match_spec` ktests,
  the latter four with their flags and struct layouts, incl. `ifreq`/`ifconf`
  layout constants, #371, #471, #541), `uname`'s payload, `pub use process::timer`, and the `linux` command (`linux /path`
  from the VFS, `run_exec`: load, run, count frames after `join_exits`,
  log a nonzero leak with the live kernel-stack and heap page-table frame counts
  (`mm::stack::live_frames`, `paging::heap_pt_frames`) under `linux::frames`, rate-limited (#557), the path as `exe`, the thread named after the path's last component, #276);
  `syscall_name` also names the by-decision ENOSYS calls for logs.
  `linux/init.rs` `linux::init`, called at boot after the VFS to start pid 1
  (`process::start_init`: a kernel-owned process with no threads, every
  exit's reaper, #372), the console ttys (`tty::init`, #389), and the timer
  worker (`linux::timer::init`, #392);
  `linux/exec.rs` `Exec` (#255, #381: `ExecFile`, `open_path`/`open_inode`,
  streaming a binary and its `PT_INTERP` interpreter through `ImageSource`
  with its `ImageFile` (none for a boot module), naming its maps lines and
  giving its path, `load`/`load_with_stack` through
  `AddressSpace::from_images_with_stack`; `ExecError` and `to_errno`, each
  read naming its file);
  `linux/process.rs` processes and threads (#372, #379, #380, #381, #382,
  #384, #385, #387, #388, #389, #391, #652), with child modules enforcing owner
  privacy: `Process` (a thread group: pid, `mm`, `files`, `fs`, `signal`
  (including `ctty` and `tty_old_pgrp`),
  `exe_path`, `groups` (`Groups(Arc<[u32]>)` with `Deref<[u32]>`, immutable
  ascending-sorted supplementary gids refcount-bumped on read and shared on
  fork, kept on exec, #598), console state (`ConsoleIo::Pty`, `kbd_to_term_key`
  replacing `vt_key_to_bytes`), `exit`, each written only through
  its owner methods such as `record_exit`; `exited_leader_comm` (#629) and
  `exited_leader_pdeath` (`AtomicU32` with `Option<Signal>` accessors, #628)
  preserve an exited leader's comm and pdeathsig while siblings live; session
  cleanup helpers `retain_pid`, `session_has_live_members`, `signal_session`),
  `UserThread` (a tid, its process,
  `clear_child_tid`, robust list, `pdeath_signal` (`AtomicU32` with `Option<Signal>` accessors) and `exiting` flag (#628); held in the scheduler thread's
  `UserThreadState::linux`, so a syscall finds it lock-free through
  `current_thread`/`current_process`), `KernelFile` (`id()` exposing
  `OpenFile::id` from `lumen_vfs::next_open_file_id`, combined `end_refs`
  released via `release_end` (running `epoll::release_file` first, #476).
  TAP (#745, §10) detaches and removes watches in `dec_fd_ref` at the
  last descriptor even with an outstanding `IoFile`. A racing ADD to
  the detached description gets `EBADFD`. Other fields include the
  in-flight `IoFile` refcount guard (`file_ref()` metadata-only clone),
  `epitems: SpinLock<EpWatchers>` (10c leaf, #476),
  `obj: Option<FileObj>` holding `Pipe(PipePoll)`, `Tty(TtyPoll)`,
  `Anon(AnonObj)` with `AnonObj::{Epoll,EventFd,TimerFd,Inotify,kind,pollable,release}` (#476, #477, #601), or
  `Sock(Arc<dyn SockOps>)` via `new_sock`/`sock()`, and `pollable()`,
  #379, #386, #388, #471, #472, #476), `process/clone.rs` (`ProcessClone`, `clone_flags`: fork,
  vfork and thread clone validation, #380, #382; #653 keeps legacy clone's
  CSIGNAL byte out of namespace checks, covered by
  `clone_thread_accepts_every_exit_signal_byte`), `process/table.rs`
  (`ProcTable` behind `PROCS`: lumen-proc's tree, processes by pid, threads
  by tid, `WaitResult`, `link_init`/`link_root`/`link_thread`/
  `unlink_thread`/`exit_in_tree`/`reparent_thread_exit`/`wait`/`setsid`/`setpgid`/`getpgid`/
  `getsid`/`priority`/`process_time` (#628: per-hop `reparent_thread_exit`,
  `take_leader_tid` creator re-keying, zero-alloc `exit_in_tree` `INIT_PID`-suffix
  scan, and `send_pdeathsig` with `SEND_SIG_NOINFO` including zombie leaders;
  ktests `non_leader_exec_rekeys_forked_child_creator` and
  `zombie_leader_pdeathsig_fires_when_parent_exits`), `deliver_cpu_timers` (#599), `check_nproc` (fork and thread
  clone against `RLIMIT_NPROC` through lumen-proc's `allows_new_task`,
  after `check_clone`; root not exempt; `nproc_task_count` the ktests'
  count, #435), `check` cross-checking them in the ktests), `process/files.rs` (`Files`: the 1024-slot FD table of
  `KernelFile`s, shared/exclusive `FilesAccess` leases, `ReservedFd`
  with `install`/`install_inflight`,
  `fork_copy`, `prepare_exec`/`copy_range_into`; `FsState`/`FsInner` for
  `Cwd` and umask, #379, #380, #381, #472), `process/signal.rs` (`SignalState`,
  `ThreadSignals`, `Delivery`, `HandlerDelivery`, group exit/stop/cont,
  `wait_signal`, `sigaltstack`, `ctty`, #384, #385, #388; `Rlimits` (all 16
  Linux resources, #598) read and replaced through `Process::rlimit`/
  `Process::rlimit_checked` (`Rlimit`, `RlimitKind`), with `Process::nofile_soft`
  (bounding fd allocation and `poll`'s `nfds`, #435), `Process::vm_limits`,
  `Process::fsize_soft` and `Process::memlock_soft` (#598), and the lock-free
  `Process::rlimit_as_soft` mirror read by `current_stack_growth` (#611)),
  `lookup`/`active`/`is_active_process`/`lookup_thread`/`lookup_task_process`/
  `try_process_comm`/`write_process_comm`/`process_rlimits`/
  `try_process_maps`/`process_statm` (#598, #629, #632), `fork_current`, `de_thread` (#381, #382),
  `register_current` and `take_current` (a run's takedown in the design's
  exit order: detach, unlink, release `mm`/`files`/`fs`, then the tree, its
  `NoMem` retried), `install_current_fd`/`insert_current_fd`/
  `dup_current_fd`(`_from`)/`close_current_fd` (close and exit releasing
  POSIX and `flock` locks outside `PROCS`, `release_fd`, `release_inflight_file`),
  and #640 `close_range` (`CloseRangeFlags`, `RangeOp`, `Unshared`, shared `mark_cloexec`;
  `prepare_exec_files`/`commit_unshare_range`: preallocated private copies and
  interruptible reservation waits returning ERESTARTNOINTR before changes).
  `close_range_unshare_releases_only_callers_record_locks` and
  `close_range_shared_releases_all_members_record_locks` pin both cleanup paths;
  `close_range_unshare_interrupts_descriptor_reservation` covers interruption
  and retry after a sibling drops its reservation. `ps_rows` for the shell's `ps`,
  the advisory locks' wait queue and release count (`lock_releases`,
  `locks_released`, `wait_for_lock_release`: `F_SETLKW` and blocking
  `flock`, #254), `Stdio` (fds 0/1/2 on `/dev/console` bound to the console
  tty when interactive, `/` as cwd; opened before a run or the run is
  refused), `open_kernel_file`, `ConsoleIo`
  (`Capture`, `Serial`, `Vt(VtId)`), `in_test_process` (`add_ktest_thread`,
  `with_process_user`), and `RegisteredProcess` (#264);
  `linux/signal.rs` (#373, #384, #599: `RestartBlock`, `ERESTARTSYS`,
  `interrupted_with`, `exit_to_user` syscall/fork return hook calling
  `timer::flush_cpu_timers`, `exit_to_user_from_interrupt` non-IST return hook,
  `force_fault`, `force_sigsegv`, `force_debug_trap`, `exception` translating
  CPU faults to `SigInfo`, ktest `mf_and_ac_exceptions_map_to_signals`) and `linux/signal/frame.rs` (`deliver`/`restore`:
  `rt_sigframe` copy-out/copy-in and FPU/XSTATE snapshot/restore outside
  siglock, `FrameFailure`/`FailureReason`, #384);
  `linux/futex.rs` (#383: `FutexKey` (`Private`, `Anon`, `File`,
  `SharedAnon`: never-reused object ID + byte offset, stable across fork and
  `MADV_REMOVE`, without retaining the object; `Device`: never-reused device
  object ID + byte offset shared across fork, #734), `KeyResolution`, 256-bucket `FUTEX_BUCKETS` over
  `lumen_futex::FutexTable`, `wait`/`wake`/`requeue`, `release_user_sync`
  clearing `clear_child_tid` and walking the robust list on thread exit);
  `linux/pipe.rs` (#386: `PipeObject` over `SleepMutex<lumen_pipe::Pipe>`,
  `readers`/`writers` `WaitQueue`s and `KernelPollHead`, `read`/`write`/
  `set_capacity`/`fionread`/`poll_open`/`deliver_sigpipe`, `PipeEnd`,
  `PipeInode` for anonymous `pipefs` on dev 0:6, `FifoSlot` and
  `open_fifo` for ext4/tmpfs FIFOs; Wave B B3 #633 uses page-slot
  writability for poll, writer waits and resize, with `SpliceSource` carrying
  page alignment to `splice_core` and slot-preserving splice/tee transfers;
  `pipe_page_cells_and_descriptions_release_heap` checks that resizing and
  dropping both ends returns all live heap allocations, including unread cells);
  `linux/evfd.rs` (M9 B6, #477: `EventFd` over `SpinLock<EventCounter>` with
  `readers_seq`/`writers_seq`, `readers`/`writers` `WaitQueue`s and
  `KernelPollHead`, and `TimerFd` over `SpinLock<TimerCount>` on `TimerClock`
  with `seq`, `wq`, `KernelPollHead` and `instance`, backing
  `AnonObj::EventFd`/`AnonObj::TimerFd` and driven by `TIMERS`);
  `linux/timer.rs` (`#[path = "timer.rs"]` under `process`, re-exported as
  `linux::timer`, #392, #477, #599: `Timers`, `TimerId` (`Real`, `Posix`),
  `CpuItimer`, `CPU_ITIMERS_ARMED`, `CPU_PENDING_SIGNALS`, `CPU_EXPIRED`,
  `CPU_TIMER_PROCS`, `cpu_itimers_armed`, `get_itimer`, `set_itimer`,
  `on_cpu_tick` (from `sched::tick`), `flush_cpu_timers` (from `exit_to_user`),
  `drain_cpu_timers` (worker fallback via `ProcTable::deliver_cpu_timers`),
  ktests `cpu_itimer_countdown_user_and_prof_semantics` and
  `cpu_itimer_live_tick_delivers_sigprof`, `PosixTimer`, `TimerNotify`, global
  `TIMERS` deadline map with `Entry`
  covering `Process` and `TimerFd` targets (`TIMERFD_OWNER`, `requeue_timerfd`,
  `wake_worker`), boot-CPU `on_tick` wakeup and timer worker thread from
  `timer::init`, `create`/`set`/`get`/`delete`/`overrun`/`delivered`/`clear`);
  `linux/epoll.rs` (M9 B5, #476: `Epoll` over `lumen_epoll`'s `EpollSet`
  under `mtx` (00b), `ReadyQueue` (10e leaf), `WaitQueue` (`wake_seq`, 10f),
  source-callback `source_seq` for serial safety diagnostics,
  `KernelPollHead`, `DeferSlot<KernelLocks>` (`PollDeferred`), and global
  `EPOLL_LOOPS` (00a); `EpWatchers`/`EpWatcherSlot` for `KernelFile::epitems`
  (10c leaf), `EpWaker`, `ctl_add`/`ctl_mod`/`ctl_del`, two-phase `wait` with
  copy-out `unreport`, fallible shared `prepare_scan`, `poll_and_record`,
  `deliver`, `unlink_all`, `encode_event`/`decode_event`, and guardless
  zero-to-ready edge tracking with rearming after each guardless ET report.
  `recheck_step` derives guardless requirements from live `Subscription`
  states. Nested `Pollable::poll` retains subscriptions while outer
  epoll/poll/select recompute rechecks and allocation retries each pass
  (including ADD while blocked, DEL/last-close, and recovery after OOM).
  #750 keeps the last successful sample on a failed nested peek and
  distinguishes a pending event from a timer recheck. In `vfs/tun/tests.rs`,
  `nested_retry_preserves_consumed_edge` exercises two outer ET watches
  and `nested_retry_notifies_subscriber` checks the wake after a successful
  retry. Both run in the `tun_io_and_poll` ktest.
  `ConsoleStep` shares poll's 5 ms and serial 100 ms policy.
  `close` and `release_file` remove interests and nesting edges. Ktests cover
  confirmed infinite blocked waits, guardless nesting and drain/refill edges,
  retained guarded wakes after removal of the last guardless target, allocation
  retry, expired-timeout signal precedence, and maxevents=1 rotation);
  `linux/modules.rs` the Limine boot modules; `linux/syscall/`:
  M10 B0's starting state is `not_implemented` stubs in `mem`/`proc`/`io`/`pipe`/`fd`,
  each replaced by its issue (`proc.rs` implements B3's (#598) `getrlimit`/
  `setrlimit`/`getgroups`/`setgroups` and full 16-resource cross-process
  `prlimit64`, `mem.rs` wires `RLIMIT_AS`/`RLIMIT_DATA` into `mmap`/`mprotect`/
  `brk` and implements B2's (#597) `memfd_create` (`MFD_CLOEXEC`,
  `MFD_ALLOW_SEALING`, `MFD_NOEXEC_SEAL`, `MFD_EXEC`, with `KernelFile::new_memfd`
  in `process.rs`, `UserVmError::Permission` + Lock 1 -> Lock 4
  `try_add_writable_mapping` (`WritableReservation`) + ktest-only seam
  `AddressSpace::mmap_file_with_seal_hook` in `mm/user_vm.rs`, `/proc/<pid>/fd`
  memfd reopen naming, `MAX_RW_COUNT` regular-file write cap (`write_cap`),
  per-chunk `fatal_signal_pending` checks, and 2 MiB folio / 64 KiB
  `SPLICE_ROUND` `F_SEAL_GROW` span checks in `fd.rs` and `io.rs`, `fstatfs`
  `TMPFS_MAGIC` (zero counts) in `sys.rs`, `F_ADD_SEALS`/`F_GET_SEALS` in
  `lock.rs`, and ktests `mem_memfd_create_validation_and_proc_fd`,
  `mem_memfd_seals_mmap_mprotect_and_future_write`,
  `mem_memfd_mmap_blocks_seal_write_deterministically`,
  `mem_large_write_stops_on_fatal_signal`, and
  `mem_memfd_seal_write_races_mmap_atomically`), `task.rs` wires `RLIMIT_AS` into `execve`, and `mod.rs`'s `RLIMIT_FSIZE`
  helpers (`fsize_write_budget`, `fsize_check_limits`, `check_fsize_newsize`)
  are wired into `fd.rs`, `io.rs` and `meta.rs`, with `check_fsize_fallocate`
  wired into mode-zero fallocate by C2 #602);
  C2 (#602, closes #535/#512) routes splice/tee/vmsplice reads and pipe sendfile
  through `linux/pipe.rs::splice_core`: ordered pipe locks, bounded bounce buffers,
  prefix commits, nonblocking waits and deferred pipe notifications. `syscall/pipe.rs`
  owns pipe/socket/file adapters and copied vmsplice vectors; `syscall/io.rs` owns
  positional vectors, v2 current-position handling and mode-zero fallocate.
  Wave B B3 (#619/#620/#633): `io.rs::splice_round_remaining` computes
  source-aligned 16-slot round boundaries; `do_sendfile` and `copy_file_range`
  cap each bounce chunk at the helper's result;
  `pwritev2` retains one `IoFile` through writeback, using the borrowed
  `fd.rs::writev_file` for offset -1. `syscall/pipe.rs::vmsplice` adds one
  unmergeable slot per user-page piece of each iovec in one Lock 0 pass
  through `PipeObject::push_user_pieces`; `SpliceFlags::len` lets pipe-pair
  moves and tee preserve slots beyond the copy-buffer bound. `splice_core_with_read`
  and `SpliceRead::buffer` select the read cap inside the file-position lock,
  preserving implicit-offset serialization after pipe waits (#649). Non-final
  chunks end at source-page boundaries; pipe pairs allocate no bounce buffer,
  and vmsplice writes use the MAX_RW_COUNT cap. `push_reserved` centralizes
  reserved-slot failures. `ktest_drain` shares content readback;
  `splice_implicit_position_and_layout_follow_lseek_while_blocked` checks
  changed alignment, data and offsets, plus explicit-offset isolation. Ktests
  `io_seal_grow_splice_rounds_follow_source_alignment`,
  `io_pwritev2_sync_keeps_written_file_across_dup2`,
  `splice_nearly_full_pipe_eintr_preserves_source_and_offset` and
  `vmsplice_iovecs_keep_page_slots_and_poll_backpressure` check these paths;
  multi-slot tmpfs/memfd and ext4/copy-source geometry, large uneven
  pipe-pair transfers, slot/merge preservation, source-writer wakeups and
  `vmsplice_user_pieces_stay_adjacent_under_one_lock` have regression ktests.
  Round-2 #649 ktests also cover large/final file chunks, 128 KiB vmsplice,
  blocked reader wakes (vmsplice/splice/tee), source POLLOUT notifications,
  readerless and last-reader-close SIGPIPE, mid-iovec partial counts, and
  blocked vmsplice EINTR, with rescue paths for blocked workers.
  `test_linux_vm.py::test_memfd_seals` includes the 65535-byte unaligned round.
  The B3 row in `tests/features/fs.toml` gates these tests and the pipe/splice
  scenarios. The small-capacity splice case leaves `gvisor-mm-xfail.txt`;
  the existing M8 `m8_io.rs` fixtures use merge-first counts, and
  `test_ktest.py` counts the four deliberate pwritev2 writeback failures.
  Tmpfs `fallocate` rolls back newly allocated holes on failure and publishes size
  on success; ext4 `extend_zeroed_chunk` selects EOF under the inode lock. `net/sock.rs::UserIovec::from_kernel_output` provides borrowed
  kernel receive storage; `net/unix_gc.rs::SpliceAdmission` reuses admission taken
  before the pipe lock, with `sched::Thread::unix_admitted` tracking outer/queue
  ownership. Only sends under a pipe lock (`under_pipe_lock`, splice) defer
  UDP/ICMP loopback delivery to the network worker (`net/{udp,icmp,inet}.rs`);
  sendfile delivers inline. Non-pipe sendfile and copy_file_range use stack buffers. B2 seal and
  C1 modify-event integration points are marked in the adapters.
  `test_linux_io.py` embeds and cross-compiles the M10 C2 scenario program offline.
  Tty splice is rejected; the kernel-buffer adapters were renamed to
  `Tty::write_kernel` / `TtyEnd::write_kernel` and are used by sendfile.
  `m10_stubs_return_enosys` checks stub dispatch,
  logging, all by-decision probes and preservation of the whole frame except `rax`.
  `mod.rs` `dispatch` (each number in one arm, its constant as the pattern; M7's,
  M8's, and M9's (B0 #471) `not_implemented` stubs are all replaced:
  `socket.rs` holds B1's (#472) generic `SockOps` handlers plus #539's
  `recvmmsg`/`sendmmsg` (`sys_recvmmsg`, `sys_sendmmsg`), `evfd.rs` holds
  B6's (#477) `eventfd`/`eventfd2`/`timerfd_*` handlers, `epoll.rs` holds
  B5's (#476) `epoll_create`/`epoll_create1`/`epoll_ctl`/`epoll_wait`/
  `epoll_pwait`/`epoll_pwait2`, and C7 (#484) implements `sendfile` and
  `copy_file_range` in `io.rs`, `madvise`, `mremap`, `mlock`/`mlock2`/`munlock`, and `mlockall`/`munlockall` in `mem.rs` (VMA operations and VmLck/VmPTE in `mm/user_vm.rs`), `getresuid`/
  `getresgid`, `capget`/`capset` (#537, #653: `cap_validate_magic`, credential snapshots and checked subset transitions, NULL-data version probe) and CPU-time `clock_getres` in `sys.rs`, and CPU-time
  `clock_gettime` helpers (`CLOCK_PROCESS_CPUTIME_ID`/`CLOCK_THREAD_CPUTIME_ID`)
  in `time.rs` called from `proc.rs`; #640 adds `gettimeofday`/`time` in
  `proc.rs`, `times` and the seven scheduler-policy handlers in `sys.rs`,
  `readahead`/`fadvise64`/`syncfs` in `io.rs` (including the mounted ext4
  `syncfs_flushes_mount_and_reports_eio` ktest), `membarrier` in `mem.rs`, and
  `close_range` in `fd.rs`. `clone3`, `execveat`,
  `futex_waitv`, `signalfd*`, `io_uring_*`,
  `pidfd_*`, `rseq`, `userfaultfd` and `pkey_*` make up `ENOSYS_BY_DECISION` in `tools/harness/lumen_harness/syscalls.py`
  (ARCHITECTURE section 8; `recvmmsg` and `sendmmsg` moved to `M9_SYSCALLS`
  in #539)), `unmap_past`
  (#378; `meta.rs`'s `unmap_past_size_now`, the unmap after any failed
  truncate: `truncate`, `ftruncate`, `O_TRUNC`, #414) and the shared copy helpers, `time.rs` (`RawTimespec`,
  `read_timespec`, `write_timespec`, `ERESTARTNOHAND`, #383, shared by `futex`,
  `poll` and `signal` (`rt_sigtimedwait`)), and a module per cluster holding its handlers (`fd`,
  `stat`, `ns`, `dir`, `meta`, `io`, `lock`; M6's `mem`, with #255's
  `mmap` of a descriptor and `msync` (ktests in `mem/tests.rs`), `proc`;
  M8's clusters, #371: `task` (`exit`, `exit_group`, the ids,
  `set_tid_address`, `clone`, `fork`, `vfork`, `execve` with shebangs and
  `ArgBudget`, `wait4`, `waitid`, `setpgid`, `setsid`, `getpgid`, `getsid`,
  `getpgrp`, #380, #381, #382, #387), `signal` (`rt_sigaction`,
  `rt_sigprocmask`, `rt_sigreturn`, `rt_sigpending`, `rt_sigtimedwait`,
  `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `rt_sigsuspend`, `sigaltstack`,
  `kill`, `tkill`, `tgkill`, `pause`, `restart_syscall`, #384, #385),
  `futex` (`futex`, `set_robust_list`, `get_robust_list`, `nanosleep`,
  `clock_nanosleep`, #383), `poll` (`poll`, `ppoll`, `select`, `pselect6`
  over `wait_ready`, `PollWait` and `KernelFile::pollable`, #374, #385,
  #471), `pipe` (`pipe`, `pipe2`,
  `dup`, `dup2`, `dup3`, `mknod`, `mknodat`, #386), `timer` (`alarm`,
  `getitimer`, `setitimer` (`ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF`,
  #599; ktest `cpu_itimer_syscall_abi_validation`), `timer_create`, `timer_settime`,
  `timer_gettime`, `timer_getoverrun`, `timer_delete`, #392) and `sys`
  (`sched_yield`, `sched_setaffinity`, `sched_getaffinity`, `getpriority`,
  `setpriority`, `getrusage`, `sysinfo`, `prctl` (incl. `PR_SET_PDEATHSIG`/`PR_GET_PDEATHSIG`, #628), `statfs`, `fstatfs`,
  `clock_getres`, `getcpu`, `setfsuid`, `setfsgid`, #391; M9's clusters:
  `socket` generic `SockOps` handlers (#472) and `recvmmsg`/`sendmmsg` (#539), `evfd` `eventfd`/`eventfd2` and
  `timerfd_create`/`timerfd_settime`/`timerfd_gettime` handlers (#477), and
  `epoll` (#476));
  `fd` holds `open`/`openat`/`lseek` (with `open_fifo`, #386,
  `devpts::open`, #388, #389, and `/proc/<pid>/fd/N` reopen `-ENXIO`
  unless `O_PATH` for anon/socket inodes, #471, #472) and descriptor
  I/O/`ioctl` (`FIONREAD` on pipes/ttys/sockets, `TIOCOUTQ` on PTYs and
  `AF_UNIX` sockets, and read-only netdevice `SIOCGIF*` requests via
  `net::stack::netdev_ioctl` — `SIOCGIFADDR`/`SIOCGIFNETMASK` on `AF_INET` only,
  `SIOCGIFNAME`/`INDEX`/`FLAGS`/`MTU`/`HWADDR`/`CONF` on every socket family,
  #541, tty requests, routing
  socket `read`/`write`/`readv`/`writev` to `SockOps`, #472, and eventfd/
  timerfd `read`/`write`/`readv`/`writev` to `AnonObj`, #477) through the table, routing terminals by `VfsInode::is_tty`
  to their tty or the process's `ConsoleIo`, and the syscall ktests'
  shared helpers (`ktest_user_path`, `ktest_fd`, `ktest_fd_of`: a failure
  naming the path, `ktest_open`, `ktest_install` and `ktest_install_file`:
  a descriptor on a volume no mount holds, `ktest_failed_at`,
  `KtestTmpFile`, `ktest_unlink`), `dir` `getcwd`,
  `getdents64` (the filesystem's `readdir` cursor in `dir_cursor`), `chdir`
  and `fchdir`; `lock` holds `fcntl` (incl. `F_DUPFD*`, `F_GETPIPE_SZ`/
  `F_SETPIPE_SZ`, #379, #386) and `flock`: `lock_or_wait`, the retry loop
  over the wait queue, and `POSIX_WAITERS`, `F_SETLKW`'s `EDEADLK`
  records), and `at.rs` the file syscalls' shared parts: `reg`/`FromReg`,
  decoding a register into a handler's parameter type (`Fd`, with `Fd::file`
  the descriptor lookup, `Dirfd`, `Mode`, the VFS flags, `UserPtr`,
  `u32`/`i32`: the low 32 bits), `UserPath` (a path argument copied in),
  `start_dir` and its `Start` (the one dirfd resolution, and the only way
  to lumen-vfs's path operations: `open`, `resolve`, `mkdir`, `mknod`, `unlink`,
  `readlink`, `symlink`, `Start::link`, `Start::rename`) and
  `stat_from_metadata`/`statx_from_metadata`; the handlers' rules are in
  ARCHITECTURE section 8, "Handlers".
  M11 S3 (#657): shared `lumen_vfs::procfs::allocate_ns_ino` gives mount,
  net and user namespaces non-reusing 32-bit nsfs identities. `net/namespace.rs` owns `NetNs`, the weak `NET_NAMESPACES`
  registry (snapshot/swap/drop outside the spinlock), immutable socket namespace ownership, peer authority and refusal
  rate limiting; #660 `check_peer` also queues bounded `denied_connect` payloads,
  sharing the WARN admission and suppression count. The one `net/stack.rs` worker polls boot and private stacks;
  `inet.rs` serializes Own/Uplink selection and UDP ephemeral re-homing,
  rejects boot-port binds, checks sends and received datagrams;
  `unix.rs` keys abstract names by namespace and type. `Process::net_ns`,
  NEWNET clone/unshare/setns, and procfs net nsfs inodes retain namespace
  identity. `sandbox.rs` parses `--net`, `--mem` and `--store` and hosts C2's `agent_identity` /
  `launch_agent` (#661); `tools/linux-m11/m11_net.c`
  and `m11_mem.c` drive the S3 rows in `tests/scenarios/test_sandbox.py`.
  `net/` (M9; ARCHITECTURE sections 7, 8 and 10): `net/mod.rs` (`net::init`,
  called at boot after `linux::init`, #472/#474) and
  `net/virtio_net.rs` (#473: `VirtioNetDevice` implements lumen-net's
  `NetDevice` with 16 RX and 16 TX DMA buffers, single-descriptor frames,
  nonblocking receive/transmit/reclaim, MSI-X `BELL`, frame/drop counters,
  and the `net`/`net selftest` commands; `Health` distinguishes recoverable
  failure from permanent queue corruption; `DeviceSlot` (`Empty | Probed | Taken`)
  declines a second NIC even after `take_device`, which transfers ownership
  to its stack; RX budget exhaustion rings `BELL` for another poll; #474 adds
  `VirtioNet`, which asserts TX lengths and observes the worker-driven ARP
  selftest with typed outcomes retained past a waiter timeout, and routes
  IRQ kicks and shell diagnostics to the stack; `rng::can_retry_seed`
  reports whether an existing entropy source can still answer;
  `virtio::Doorbell::note_missed_info` counts polling recovery without a
  warning for an IRQ still in flight).
  #745 T1 adds `net/stack/tap.rs` for `EthDevice`, late attachment, link
  transitions and the snapshot shared by `net` and `/proc/lumen/net`.
  `vfs/devfs.rs` publishes `/dev/net/tun`. `vfs/tun.rs` owns authority,
  frame I/O, waits and ioctls. `linux/process.rs` reserves thread scratch,
  wakes waiters on authority changes and detaches at last descriptor close.
  `linux/epoll.rs` checks TAP authority on ADD and MOD, samples shared
  device readiness and latches terminal events per watch for blocked waits.
  `net/namespace.rs` samples boot locality
  and `net/inet.rs` commits migrations under the generation check.
  `tests/scenarios/test_net.py` boots the filtered TAP ktests without
  a PCI NIC and runs the static `tools/linux-ld/tun-probe.c` access and
  restart checks on the ordinary image.
  `net/stack.rs` (#474, #475: `NetStack::inner`, boot-reserved weak socket table,
  fixed SocketSets (499,712 bytes each on x86-64) and a reference to
  `net::socket_budget()`, initialized by `net::init` before stack startup
  and shared with AF_UNIX (#478), with use/limit visible even if inet fails;
  about 6.2 MB fixed boot storage measured at #501, plus 196,608 bytes of
  worker vectors (included in the current boot log), excluding the worker
  stack/NIC DMA; port-use counts are `u16`, independent RNG seeds, INFO and
  deferred initialization only while an entropy source can still answer;
  startup reserves the vectors and spawns before device handoff/publication,
  attaches `eth0` from `net/config.rs` (`dhcp`, static, or unattached for `off`,
  retaining DHCP or static configuration and logging that it is waiting for
  a device if no NIC is present). The sole `net` polling thread applies lease outcomes from
  `Round::lease` (`Option<Result<Lease, NetError>>`) under the lock and logs
  them (plus warn-once DHCP configuration failures) after, post-lock readiness
  notifications, deadline-preserving idle polling, generation-checked
  registrations, whole-shortfall refill failure episodes, and
  stack-backed socket/lease/TIME-WAIT diagnostics, with ktests for nonzero
  listener counts/memory, partial refill recovery, relative waits, device-state
  deadline selection and static `eth0` stack installation; #482 adds
  `NetStack::poll_loopback_inline` (bounded multi-pass zero-allocation inline
  `lo` delivery with 2-batch post-lock notifications/drops and worker handoff
  on overflow or tightened deadlines), ktest-only `NetStack::rounds`,
  `PausedWorker::worker_only`, `PausedWorker::enable_inline_lo`, and ktest
  `inline_loopback_wakes_over_32_dirty_receivers`; #559 adds ktest
  `simultaneous_tcp_close_releases_budget_while_keeping_time_wait`; #541 adds
  `LO_MTU`, pure `handle_ifreq`/`encode_ifconf` encoders and `netdev_ioctl`
  (`SIOCGIFNAME`, `SIOCGIFINDEX`, `SIOCGIFFLAGS`, `SIOCGIFMTU`, `SIOCGIFHWADDR`,
  `SIOCGIFCONF` on every socket family; `SIOCGIFADDR`/`SIOCGIFNETMASK` on
  `AF_INET` only) against live `lo`/optional `eth0` snapshots and ktests
  `netdevice_ioctls_query_interfaces_and_validate_errors` and
  `netdevice_ioctl_encoder_handles_eth0_netmasks_and_ifconf_truncation`), `net/config.rs` (#475:
  `lumen.net=` command-line parser `NetConfig`/`StaticConfig`/`ConfigError`
  (`off`, `dhcp`, `<addr>/<prefix>[,gw=<addr>][,dns=<addr>]` with subnet
  network/broadcast and on-link/non-self gateway checks), contiguous
  `DnsServers` and private-field `StaticConfig`/`DhcpLease` with `Display`,
  fixed-size `EthState`/`LeaseChange` tracking DHCPv4 leases without allocation
  under `NetStack::inner`, `INFO  net: eth0 dhcp ...` lease logging, and `net`
  command `eth0` status formatting from live stack addresses and default route), `net/inet.rs` (#474, #480, #481, #482, #483, #540, #544: `InetSocket`, `from_id_in`, fixed `Proto` delegations and `Proto::protocol` for C3/C4/C6,
  Lock 0 I/O locks, `Copy` shared `InetOpts` leaf (buffer sizes, `rcvbuf_locked`, timeouts, `LingerState`, `EchoedSockOpts`, `passcred` (#540), separate `IP_RECVERR`/`IPV6_RECVERR`, separate `AF_INET6` `IP_TTL` (`inet->uc_ttl`, echoed-only deviation because smoltcp has one `hop_limit` per socket, used by `IPV6_UNICAST_HOPS`), bind reuse flags),
  `KernelPollHead`, readiness mapping, shared `accepts_sol_ip` and `set_common_opt`/`get_common_opt` (completing section 8's `SOL_SOCKET`/`IPPROTO_IP`/`IPPROTO_IPV6` table incl. `SO_LINGER` preserving stored seconds when toggled off — negative `l_linger` clamps to `i32::MAX` as a documented deviation from Linux's HZ-dependent `int` truncation — `SO_KEEPALIVE`, per-socket `SO_PASSCRED` (#540), `SO_PEERCRED` returning `invalid_abi_cred` (#540), `CAP_NET_ADMIN`-gated `SO_DEBUG` -> `-EACCES` (#540), `SO_DONTROUTE`, `SO_OOBINLINE`, `SO_NO_CHECK` (#540), `CAP_NET_ADMIN`-gated `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` above `rmem_max`/`wmem_max` via `sock_buf_size` (#540), `SO_RCVLOWAT` with TCP capped via `tcp_set_rcvlowat` using Lumen's default buffer `131_072 >> 1 = 65_536` (deviation from Linux's 3 MiB default cap) or stored `sk_rcvbuf >> 1`, get-only `SO_SNDLOWAT`, and `SOL_IP` forwarding on non-raw `AF_INET6` per `ipv6_setsockopt`/`ipv6_getsockopt`; logs `log::error!` before `-EIO` on unexpected `NetOpt`),
  shared `endpoint`/`address`/`unspecified_endpoint`/`net_errno`/`buffer`/`prepared`/`deadline` (timeouts already tick-quantized in `lumen-sockabi`, #482) helpers,
  and shared datagram helpers `shut`/`shutdown`/`disconnect_datagram`/`local_name`/`peer_name`/`fionread_datagram`/`prepared_datagram`/`send_datagram` (running `poll_loopback_inline` after loopback sends, #482)/`recv_datagram`;
  ktests `inet_options_table_and_tcp_fionread` and `udp_loopback_delivers_inline_with_worker_paused`;
  `net/tcp.rs`, `udp.rs`, `icmp.rs` own their protocol state and delegated
  operations and constructors; C4/C3/C6 append their family/type/protocol
  constructor selection only in `sock.rs::create_socket`), `net/icmp.rs` (#483:
  `socket`, `IcmpState`/`IcmpKind`, fallible preparation outside the stack lock
  via `inet::prepared`/`prepared_datagram`, shared datagram send/recv/disconnect/shutdown/fionread, ping/raw
  names and ICMPv6-specific options incl. per-level `IPV6_CHECKSUM` (`SOL_RAW`
  vs `IPPROTO_IPV6`), ICMPv6 filter prefix storage, and ping/raw socket creation
  without `ping_group_range`; lumen-net owns echo identifiers, receive filtering
  and raw IPv4 headers), `net/tcp.rs` (#481, #482: `Proto::Tcp(TcpState)` through
  lumen-net: `create` (`socket()` constructor; smoltcp socket comes at
  `connect`/`listen`); `bind` reading `SO_REUSEADDR`/`SO_REUSEPORT` from
  `InetOpts`; `listen` and `start_connect` preparing buffers outside
  `NetStack::inner` via `inet::prepared` (freeing unused preps outside the
  lock); `accept` copying listener `InetOpts` (clearing per-socket `passcred`, #540) and `TcpState` after `s.accept` returns
  (`sk_clone_lock`/`sock_copy`), with `listener_sizes` and v4-mapped peer names;
  `connect` (`-EINPROGRESS`/`-EALREADY`/`-EISCONN`, blocking wait whose
  predicate is the retried connect consuming `take_error` on disconnect or
  falling back to `ECONNABORTED`, `SO_SNDTIMEO` expiry -> `-EINPROGRESS`, Linux
  `__inet_stream_connect`);
  `disconnect` under `recv_lock` then `send_lock` (matching Linux `lock_sock`
  serialization with `recv`/`send`) via `Stack::disconnect(id, now)`; `send`/`recv` (4 KiB stack
  chunks under Lock 0 locks released across `wait_ready`; `recv` drains the
  entire receive queue via `tcp_recv_queue` before leaving a pending error for
  the next call, `debug_assert!` on `consume`; `MSG_PEEK`, `MSG_WAITALL`,
  `MSG_TRUNC`; `-EPIPE` raises `SIGPIPE` once after releasing locks unless
  `MSG_NOSIGNAL`); `shutdown`, live names (`unspecified_endpoint`/`address`);
  options: `IPPROTO_TCP` options (`TCP_NODELAY`, `TCP_CORK`, `TCP_MAXSEG` (0 or
  88–32767 via `u16::try_from`), `TCP_KEEPIDLE`/`TCP_KEEPINTVL` (1–32767),
  `TCP_KEEPCNT` (1–127), stack-owned `TCP_LINGER2` (default 60 s, `< 0` ->
  `-1`, `0` -> 60 s, clamp 120 s), `TCP_WINDOW_CLAMP` (`0` only when closed,
  non-zero clamped up to 1152), `TCP_QUICKACK` and `TCP_USER_TIMEOUT`,
  #482, #542), `SO_RCVLOWAT` capped per `tcp_set_rcvlowat` (`sk_rcvbuf >> 1` once
  `SO_RCVBUF` is set, else `DEFAULT_TCP_RCVBUF >> 1`), `SO_ACCEPTCONN` (1 while
  listening), and shared inet options (`SO_LINGER`, `SO_KEEPALIVE`, `SO_ERROR`,
  `SO_REUSEADDR`, `SO_REUSEPORT`, `SO_SNDBUF`/`SO_RCVBUF`, timeouts,
  `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`, get-only `SO_SNDLOWAT`,
  etc.) via `set_common_opt`/`get_common_opt`; `fionread` (`-EINVAL` on
  listeners, queued bytes via `tcp_recv_queue`, including after SHUT_RD,
  #543); TCP_INFO get-only readback (#543, part of #542) and bounded inline
  loopback delivery during linger-zero close, before RST; ktests:
  `tcp_shutdown_read_preserves_queue_and_unread_close_resets`,
  `tcp_linger_zero_preserves_inline_data_without_worker`,
  `tcp_fin_wait2_receive_and_close_with_linger`,
  `tcp_info_syscall_clamps_length_and_preserves_tail` (#543),
  `tcp_echo_names_and_dual_stack_through_sockops`,
  `tcp_connect_states_and_refusal_follow_linux`,
  `tcp_blocked_waits_wake_on_every_unblocking_event`,
  `tcp_epipe_raises_sigpipe_unless_msg_nosignal`,
  `tcp_backlog_seven_queues_eight_and_unread_close_resets`,
  `tcp_recv_drains_multi_chunk_queue_before_reset_error`,
  `tcp_msg_waitall_blocks_between_chunks_until_filled`,
  `tcp_options_roundtrip_acceptconn_and_child_inheritance`,
  `tcp_disconnect_racing_recv_never_panics`,
  `tcp_keepalive_bounds_and_short_optlen_match_linux`, and
  `tcp_linger2_and_window_clamp_bounds_and_inheritance` (#542);
  `ktest_support` serves `syscall::poll`'s TCP rows),
  `net/udp.rs` (M9 C3, #480: stateless `Proto::Udp` through `lumen-net`:
  `socket`, fallible `prepare_udp` storage outside `NetStack::inner` via
  `inet::prepared`, whole-datagram staging outside the stack lock with
  `RecvTicket` peek/truncation/`FIONREAD`, dual-stack `AF_INET` routing on
  `AF_INET6` (`-EAFNOSUPPORT` on connect and `-ENETUNREACH` on send under
  `IPV6_V6ONLY`), per-destination `writable_to` send waits and
  arrival/shutdown/disconnect/close recv wakes), and
  `net/sock.rs` (#472: the generic socket file object: `SockKind`,
  `ShutdownHow`, `UserSpan`/`UserIovec`, `InFlightFile`, `SendIo` (with
  `named`), `RecvIo`, `RecvDone`, `SockOps` (with required `disconnect`),
  constructor selection only in `sock.rs::create_socket`); `net/icmp.rs` (#483:
  `socket`, `IcmpState`/`IcmpKind`, fallible preparation outside the stack lock,
  ticketed datagram I/O with peek/truncation, ping/raw names and ICMPv6-specific
  options incl. per-level `IPV6_CHECKSUM` (`SOL_RAW` vs `IPPROTO_IPV6`), ICMPv6
  filter prefix storage, and ping/raw socket creation without `ping_group_range`;
  lumen-net owns echo identifiers, receive filtering and raw IPv4 headers), and
  `net/sock.rs` (#472, #479, #540: the generic socket file object: `SockKind`,
  `ShutdownHow`, `UserSpan`/`UserIovec`, `InFlightFile` (with `downgrade` and
  `net`-private `clone_for_peek`), `SendIo` (with `named`), `RecvIo`,
  `RecvDone`, `SockOps` (with required `disconnect` and defaulted `tiocoutq`/`as_unix`, #541),
  `capable_net_admin` (with ktest `DenyNetAdminGuard`, #540), `sock_buf_size`,
  `check_debug_cap`, `invalid_abi_cred` (#540),
  `block_on`, `sockfs` on `SOCK_DEV` `0:8` with `SockInode` reporting
  `S_IFSOCK` and `socket:[ino]`, `new_socket_file`, and
  `create_socket`/`create_socketpair` dispatching `AF_UNIX` to `net::unix`
  (#478), ICMP to `net::icmp` (#483), TCP to `net::tcp` (#481), and UDP to
  `net::udp` (#480), while inet `socketpair` returns `-EOPNOTSUPP` permanently;
  ktests `sol_socket_boolean_options_roundtrip_across_families`,
  `sol_socket_rcvbuf_force_checks_capability_and_accepts_above_max`, and
  `sol_socket_timeouts_accept_larger_optlen_and_validate_ranges`, #540) and
  `net/unix.rs` (M9 C1, #478: `UnixSocket` behind `SockOps` with immutable
  `UnixType` and typed `UnixTransport` outside the lock for lock-free
  exhaustive dispatch; each transport holds one level-10c leaf lock with
  `Bind`, `PendingShutdown` surviving pre-connect/`Connecting` shutdowns, and
  generic `ConnPhase<C>`/`UnixConn<P>` over `ConnPair` or `DgramState`;
  Lock 0 `StreamPair`/`SeqpacketPair`/`DgramQueue`/`Listener`,
  level-10c `UNIX_BOUND` keyed by `(DevId, Ino)` with `BoundSocket` pins
  and `lock_id` checks against ext4 inode reuse; `UNIX_ABSTRACT` keyed
  by `AbstractKey` (bytes and type), 5-hex-digit autobind locking per attempt
  (including `SO_PASSCRED` autobind on `connect`/`send`, #479),
  a shared listener accept loop releasing Lock 0 before wait/notify and
  ending blocked accepts on receive shutdown,
  deferred datagram peer queue-space relays, admission wakeups independent
  of the quarter-rule poll watermark (on peer reads including coalesced
  stream writes, `SO_SNDBUF` raises, listener `SHUT_RD`, and dual-head
  datagram send waits covering sender `SHUT_WR`/budget and receiver peer/queue
  changes), live endpoint names in `UnixConn::names` and
  `UnixDgramEndpoint::bound_name` (shared by `DgramSender`) for late-bind
  `getpeername` and live `unix_copy_addr` source-address reporting across
  stream, seqpacket and datagram receives (bound path/abstract names, length 0
  for unbound senders and EOF),
  `SO_PEERCRED`/`SO_SNDBUF` (credentials captured at build; accepted end
  keeps `DEFAULT_SNDBUF` per Linux `unix_create1` rather than inheriting
  listener `SO_SNDBUF`; pre-connect `PendingShutdown` on client end only per
  Linux v6.12 `unix_shutdown`/`unix_stream_connect`, client `SO_SNDBUF`,
  bound name, and `Connecting -> Connected` applied atomically under
  `(listener.inner, state)` via `Listener::connect_with` and
  `apply_pre_connect` before enqueueing on the listener, #508), C5's `SOL_SOCKET` options (`SO_REUSEADDR`,
  `SO_REUSEPORT`, `SO_KEEPALIVE`, `SO_BROADCAST`, shared `LingerState` and
  `EchoedSockOpts` covering `CAP_NET_ADMIN`-gated `SO_DEBUG`, `SO_DONTROUTE`, `SO_OOBINLINE`,
  `SO_NO_CHECK` (#540), `SO_RCVLOWAT`, and get-only `SO_SNDLOWAT`, plus
  `CAP_NET_ADMIN`-gated set-only `SO_*BUFFORCE` via `sock_buf_size` with `sndbuf_limit` capped at `2 * MAX_SOCK_BUF` (#540);
  ktest `unix_c5_options_roundtrip`, #482), `SO_PASSCRED` splitting on changes in attached credentials or `Ucred::ABSENT`
  and explicit `SCM_CREDENTIALS`; #538 publishes per-end
  `UnixConn::passcred` flags (B true until accept) for send-time attachment via
  `Ucred::for_send`, preserving absent credentials on already queued data;
  ktests `unix_passcred_send_time_credentials`, `unix_passcred_stream_boundaries`,
  and `unix_passcred_before_accept` cover cmsg output, descriptor transfer,
  option transitions, peek/waitall, and pending connections. `SCM_RIGHTS` send/receive/`MSG_PEEK`
  registered with `unix_gc` under Lock 0, `PurgeBatch`/`gc_for_each_queued_fd`/
  `gc_purge` hooks for the collector, `PeerClosed` mapped to `-EPIPE` without
  `SIGPIPE` for seqpacket and `-ECONNREFUSED` (disconnecting the connected
  peer regardless of lookup path) for datagrams, `EMSGSIZE`/pending-reset/
  `SEND_SHUTDOWN`/sender-budget wait before datagram destination lookup
  (re-resolving destination across every wait), deferred disposal onto
  `Thread::deferred_release`, and shared
  boot-sized socket memory charging via `charge_net_mem`. Regression ktests
  exercise blocked readers/writers/connect with lock-free assertions and
  state-change wakes, budget-before-peer-lookup and wait-loop revalidation,
  `SO_SNDBUF` changes during `Connecting`, connected stream/seqpacket/datagram
  receive source-address reporting, unlocked drop disposal,
  credentials, error order, explicit dead-peer disconnect, datagram send
  resets and live peer names, abstract release with a live Arc, shared
  budget diagnostics, pre-connect shutdown/sndbuf/name visibility before
  accept (`pre_connect_shutdown_applies_before_accept`, #508), aborting a
  blocked connect on concurrent release without enqueueing
  (`release_while_connecting_aborts_without_enqueue`, #508), `TIOCOUTQ`/
  `SIOCOUTQ` outbound accounting across stream, dgram, seqpacket and listener
  sockets (`unix_tiocoutq_stream_dgram_and_seqpacket`, #541), and
  Linux-matching `SCM_RIGHTS` data-copy `-EFAULT` handling without fd leaks
  via `recv_stream_once` / `OnceErr` / `DiscardedMsg` / `DeferredUnlock` /
  `DgramCopyFault` / `SeqpacketCopyFault` (including coalesced fd-less stream
  prefix reads, `TIOCOUTQ` refund, and blocked-writer wake-up on discard;
  `scm_rights_recv_efault_matches_linux_and_leaks_no_fds`,
  `scm_rights_peek_efault_no_control_preserves_message_and_fd`, #546)), and
  `net/unix_gc.rs` (M9 C2, #479: level-10c `UNIX_INFLIGHT` slab registry with
  zero spinlock allocations, opaque `GcSlot`, ktest-only `total_inflight` and per-socket `unix_inflight`
  counters, and `gc_seq` bumped only when an `AF_UNIX` socket enters, leaves,
  or is peek-cloned via `peek_clone`; `check_inflight_cap` enforcing soft
  `RLIMIT_NOFILE` -> `-ETOOMANYREFS` after a synchronous collection
  (exclusive final walk on exhaustion);
  `DeferredRelease` on `sched::Thread` unwinding deep chains iteratively
  outside locks; level-00c `UNIX_GC` mark-and-sweep cycle collector with
  `KernelFile::end_refs() == inflight_count` candidates, one Lock 0 at a time,
  `gc_seq` recheck against CVE-2021-0920, bounded `MAX_GC_RESTARTS` inner
  retry budget per pass and an independent `MAX_GC_RERUNS` outer budget;
  #514's writer-preferring `UNIX_GC_GATE` / `GcQueue` admits ordinary queue
  operations shared before Lock 0, closes admission and drains readers for
  one exclusive final walk on retry exhaustion, and releases before rights
  disposal; per-thread `unix_queue_depth` asserts no nested admission or GC
  under admission, and `GcHeld` ties collector queue access to `UNIX_GC`;
  only exhausted outer reruns warn and leave sticky `GC_PENDING` preserving
  concurrent `GC_RERUN`; `sustained_scm_rights_cannot_starve_collection`
  forces sender-thread traffic each optimistic walk and checks final-walk
  exclusion, pipe EOF and baseline in-flight counts;
  `gc_gate_drains_readers_and_blocks_new_admission` checks reader draining,
  writer preference and release/wake behavior; ktests
  cover unreachable cycles with positive control, per-fd counting and exact
  heap return, `RLIMIT_NOFILE=8` ninth/tenth `-ETOOMANYREFS` and GC-rescue +
  exclusive-fallback sendmsg path, 1000-socket chain non-recursive release drained before
  `close` returns on a 64 KiB stack, epoll interest survival + `MSG_PEEK`
  cloning + `gc_seq` movement + rights-boundary stream reads, `SO_PASSCRED`
  splitting/autobind and listener inheritance across `accept`, listener
  pending cycles + `gc_seq` restart/rescue, `purge_wakes_a_blocked_writer`
  across stream/seqpacket/dgram/listener,
  `restart_cap_forces_exclusive_walk_and_non_unix_doesnt_bump_seq` incl.
  independent outer-budget completion, `exclusive_walk_resnapshots_after_peek_rescue`
  (real last-optimistic-walk rescue survives the exclusive snapshot),
  `snapshot_grows_vec_past_small_capacity`, and
  `outer_rerun_budget_prevents_close_hang`).
- `crates/lumen-demo`: fixed-point Mandelbrot, dealing image rows to CPUs
  in bands, and Game of Life with its patterns (host-tested; the `life`
  command's and the Life app's, a path dependency of `apps/`, #202).
- `crates/lumen-elf`: `stack::AuxvInfo::sysinfo_ehdr` emits optional
  `AT_SYSINFO_EHDR` first (#718). ELF symbol-table reader, `loader` (`ElfHeader`,
  bounded header-only parsing `parse_headers`/`parse_headers_with_pie_base`/
  `parse_interp_headers`, `validate_interp`, `tests/allocations.rs`, #381),
  `stack` (`build_initial_stack`, `AuxvInfo`, `InitialStack`, `StackBuildError`:
  8-byte zero end marker, then `execfn`, then `envp` and `argv` strings below
  it, contiguous and ascending (`argv[0]` lowest), 16-byte aligned `AT_RANDOM`
  and `%rsp`, #623)
  (host-tested); `shebang`
  (#343: a `#!` header from a file's first `BINPRM_BUF_SIZE` (256) bytes,
  as Linux's `load_script`: `parse` giving a `Shebang` (interpreter, at most
  one argument) or a `ShebangError` with its errno; `Nesting`, at most
  `MAX_NESTING` (5) interpreters an exec, else `ELOOP`) and `args` (#343:
  `ArgBudget`, `execve`'s byte budget for argv, envp and execfn charged
  string by string in `do_execveat_common`'s order before each copy,
  `rewrite` swapping `argv[0]` for an interpreter's words in one
  transaction, `E2BIG` before `ENOMEM`; `MAX_ARG_STRLEN`, `MAX_ARG_STRINGS`,
  `check`, `normalize_argv`) (host-tested).
- `crates/lumen-perf`: the sampling profiler's logic (#205): `Buffer`, a
  lock-free sample buffer with one writer (a CPU's timer interrupt) armed
  for a count (an arming generation in its state word), `by_function`/
  `by_thread` `Ranking`s with idle counted apart, `all_taken`, `Silence`
  (a CPU that seems to have stopped ticking: a hint), `header` over
  `Taken`s, `FnIndex` (functions by binary search, agreeing with
  `lumen_elf`'s scan) and `perf top`'s arguments (host-tested, incl. a
  writer racing re-arms and aliases at scale).
- `crates/lumen-font`: anti-aliased TrueType text: `fontdue` (no `simd`)
  behind `Face` (parsed once, shared read-only; `measure`) and `Font`
  (a face plus its own glyph cache keyed by (glyph, pixel size), bounded
  in bytes, least recently used evicted), one-line layout (`render`;
  `render_where`, which skips a glyph whose box a caller refuses before
  rasterizing it; `render_mask` into a `LineMask`) into plain coverage masks, and the
  embedded UI font, Atkinson Hyperlegible (`assets/fonts/`, SIL OFL)
  (host-tested, incl. a model LRU, a `kern` fixture and a golden mask
  whose hash the kernel's ktest also checks).
- `crates/lumen-gfx`: the desktop's pixel core: `Rect` (signed origin,
  intersect/union/clip, subtract into at most 4), `Damage` (a fixed-size
  list that coalesces, a bounding box past its size, never loses
  coverage), `Surface` (xRGB8888 with a stride: fill, clipped blits, `move_rows` (a scroll),
  `blend_mask`/`blend_mask_in` for coverage masks such as glyphs, the
  latter clipped to a damaged rect, `bands_mut`: disjoint row bands,
  `BandMut`, for threads) and `Target`, what a surface is
  presented to a span at a time (a surface; the desktop's front buffer,
  `term::ScreenCanvas`) (host-tested, incl. randomized coverage and
  every-edge clipping).
- `kernel/src/wayland/` (M12 W2 #696, W3 #697, #704, W4 #698, #706): `mod.rs` owns the
  `wayland start|stop|status` lifecycle, `/tmp/wayland-0` listener, shared
  sealed boot-layout keymap memfd, per-uid/global admission and surface-memory
  accounting, nonblocking client shutdown and joins. `client.rs` owns each
  connection's codec (`Encoder<InFlightFile>` for keymap rights), descriptors,
  bounded protocol objects, registry/output, shm pools and pixel copies, xdg
  toplevels (clearing title/app id on unmap and destroy, #704), coalesced
  configures, desktop windows, present-driven callbacks (including cursor
  surfaces) and the `surface` automation node (`focus`, `type`, `key`).
  `seat.rs` (#697) owns `SharedKeymap`, `Seat`, `wl_seat` v5 (`pointer |
  keyboard`, `seat0`), 4-keyboard and 4-pointer per-client caps, `wl_keyboard`
  (sealed XKB keymap, repeat dropping, `repeat_info`, XKB modifiers incl. Mod4
  and layout-dependent Mod5/AltGr), `wl_pointer` (hover `enter`/`leave`,
  `motion`, `button`, v5 `frame`, `set_cursor` cursor role) and focused
  `surface` `type`/`key` injection flushed per keystroke. `tests.rs` drives the
  same dispatcher and socket paths on isolated desktops. `net/unix.rs` and
  `linux/process.rs` fall back to pid/uid/gid/umask zero on bare kernel
  threads; `net/sock.rs` exposes `SendIo::kernel` and counted
  `InFlightFile::{from_kernel, kernel_clone}` for SCM_RIGHTS. Linux and PTY
  envp include the Wayland socket location. `test_wayland.py` exercises real
  weston-simple-shm, exact probe pixels/damage, errors, callbacks, restart, and
  `wl_seat` keyboard/pointer/hover/typing delivery.
  W4 (#698)'s `subsurface.rs` owns detached-tree caps (16 children, four edges),
  buffer caches, charged copies, iterative premultiplied composition and
  parent-buffered stacking/position. `decoration.rs` orders server-side
  decoration configures; `data_device.rs` accepts sources/devices without
  offers. `client.rs` integrates their lifetimes and presents. Composition runs
  once per receive batch for dirty roots, repainting the union of changed layer
  rectangles; callbacks keep their root's composite sequence. #706's seat queues
  in `lumen-wm/queue.rs` retain ordered focus/modifier snapshots and Lost entries.
  `Desktop::oldest_seat_window` and `Client::service` merge the per-window
  streams without reordering input. The W4 ktests and probe check these
  paths; heavy scenarios measure foot's shell and GTK's first committed buffer.
- `crates/lumen-wayland`: M12 W1's bounded `no_std` Wayland codec (#694) and
  W3's keymap/input tables (#697), and W4's decoration XML/tables (#698):
  `protocol` and generated `tables` describe core Wayland 1.23.1 and xdg-shell
  1.38 and xdg-decoration v1. `composition` checks detached-tree links without
  allocation and blends premultiplied ARGB, with host boundary/model tests
  (#698). The protocols have vendored MIT XML in `protocols/`; `tools/wayland-tables.py` regenerates
  the metadata and typed enum/error values. `lumen_wayland::{Decoder, Encoder}`
  owns partial frames and FIFO descriptor tokens, checks requests in libwayland's
  order, gates event versions/deprecations, and bounds messages (4096 bytes),
  queued decoder and unsent encoder rights (64 each, at most 28 per frame and
  receive/send batch; already-sent rights can accumulate at a slow reader), and
  outgoing bytes (64 KiB). `Encoder::available_bytes` supports whole-stroke room checks. `Encoder::batch` couples frame bytes to their rights;
  `consume_sent` requires the full batch fd count whenever any byte was sent.
  `Encoder::delete_id` atomically queues client-ID release. `ObjectMap` stores
  bound versions, typed reserved/retired IDs and nonshrinking high-water marks in
  at most 4096 sorted, preallocated slots with binary search; server IDs are
  allocated by `new_server_id` and freed immediately by `destroy`. Codec storage
  is about 200 KiB per client (roughly 228 KiB including frame metadata, plus fd
  tokens and transient arguments). `WireError` supplies protocol payloads or
  close reasons; `EncodeError` separates backlog from server bugs, never posted.
  `Message` offers fallible typed accessors and moves fd tokens without cloning.
  `shm::BufferLayout`, `transform`, `damage::{Rect, Region}`, `Serial` and
  `sanitize_text` validate pool ranges, inverse transforms/scales, clipped
  bounded damage and client strings. `keymap` and generated `char_tables`
  (`keymap::tests::regenerate_char_tables`, #697) map `lumen_input::KeyCode` to
  Linux evdev keycodes, embed the nine
  compiled XKB keymaps in `kernel/assets/xkb/` (`tools/gen-xkb-keymaps.sh`,
  `tools/xkb-keymaps.lock`), compute XKB modifiers, and resolve `terminal`-role
  named keys and per-layout characters into physical keystrokes. Host tests
  cover every generated message and event gate, errors/lifetimes/limits, helper
  boundaries, every layout's pinned XKB header, every `evdev + 8` code and
  every character-table entry against its XKB keymap, 10,000 seeded streams
  with allocator accounting, 20,000 fd-conservation streams, and seeded encoder
  partial sends through a client decoder, including frame rebasing and
  allocation-free queue compaction. `tests/harness/test_wayland_tables.py` checks
  regeneration and rejects over-28-fd signatures and deprecated requests.
- `crates/lumen-wm`: the desktop's window-manager logic (#152): frame
  geometry (`Metrics`: title bar, close and minimize boxes, client, borders; `Part`),
  minimize/restore and panels (#157: `open_panel`, frameless, kept in front, never
  focused, its rows reserved), #696's `Focus::Keep` opening behind the focused
  window without changing focus, `Arc<str>` titles and `Wm::set_title`,
  `Wm` (stacking, focus: a click focuses and raises, closing the focused
  one focuses the front one; `resize` (#652: updates a window's client bounds and damages old and new frames); hit testing; a left drag from a title bar
  clamped to keep a strip on the screen; the implicit grab of a client
  press, until its last button is up, it loses the focus or input is
  interrupted; ungrabbed hover routing (#697: `Wm::hovered`, `Delivery::{PointerEnter, PointerLeave}`, ungrabbed `PointerMove` over client areas, synced across stacking/focus/minimize/close/pause/gap); close-box clicks on a left release; `interrupt` (a pause,
  a pointer gap, a key gap) and `resume(baseline)` so no window keeps a
  button or key, focus changes held back while paused; every operation
  returns its `Damage` and `Delivery`s, `#[must_use]`), a window's
  `EventQueue` of `Entry`s (key events through `KeyLike`, which
  `lumen_input::KeyEvent` implements; pointer events (`Pointer::from_read`
  carries a ring read's gap, #151; `PointerEntry::Enter` rationed past 48
  without merging with moves, unconditional `Leave` queued in any free slot or setting
  `Lost` if full, #697),
  requests, a refused one handed back by `push_request` and the queued
  ones returned by `kill`; sticky `Lost`/focus/`Close` flags delivered in place and never
  pushable, presses, moves and requests rationed past 48 of 64, releases
  only after their press (seat queues keep unpaired key releases for modifiers),
  M4 unpaired releases counted apart: keys, buttons
  forgotten, buttons never pressed), `deliver` (a `Delivery` onto its
  window's queue) and the light and dark `Theme`s (host-tested, incl. a
  randomized model of damage-only repainting with focus, and
  press-pause-resume-release through the queue).
- `crates/lumen-ui`: the desktop's toolkit (#156): a retained widget tree
  (`Ui`: stacks (`Stack` handles), labels (`fixed_label`), buttons, checkboxes, text fields, text areas
  (`text_area`, #203: a `textfield` node its app draws), read-only tables (`table`, #654: `Role::Table` node its app draws), lists (`set_selected`: the app's own
  choice, the focus left where it is),
  menus with items (#157); `Ui::bar` (across, one widget pinned right); `remove`
  (generational `Widget`s: a freed slot taken again); per-widget damage (`take_damage`,
  `paint_in`); layout,
  hit testing, dispatch, painting through a `Text` trait, `FixedText` for
  tests), every widget an automation node (`NodeId` from one counter,
  `Role` with its actions, value kind and flags (incl. `Role::Terminal` and `Action::{Type, Key, Resize}`, #652; `Role::Table`, #654; `Role::Surface`, #696/#697: text progress, focused flag and
  `type`/`key`/`focus` actions, reserved for kernel Wayland windows), `Value`, `Action`,
  `StateFlags`, `AutomationNode`), `Ui::invoke` through the click's own
  handler, `App` (`ui_mut`, `apply`, `paint_over` handed an `Over`: surface, text, palette, the rects
  repainted; `take_drawn`: the app's own damage), `serve` (a request run on an app, what to answer)
  and `repaint` (lay out, paint only what changed, the app's own damage too, publishing only for the
  tree: the kernel's toolkit and an app's share it, #207; rects merged and disjoint, every rect given
  the tree's paint first), `Pacer` (an animated window's next tick: `poll`, `ticked`, `MIN_PERIOD_NS`),
  `Reply` (`ui invoke`'s reply slot, its state private: pending, running,
  cancelled, done, taken) and `counter` (the demo app's logic)
  (host-tested).
- `crates/lumen-input`: pointer input: evdev events into whole-frame
  pointer states, axes scaled to the screen (`Tablet`, `AbsAxis`), the
  buttons held (`Buttons`, one bit per `Button`: the one button set the
  tablet and lumen-wm share, #172), a
  frame's most events from the device's `EV_BITS` (`frame_bound`) and
  whether a batch may have lost frames (`may_have_lost_frames`, the one
  statement of what overruns guarantee; a model of QEMU's ring checks
  it), the arrow sprite with its save-under (`Cursor`, over a
  `Surface`; a randomized model of drawing around the arrow checks it),
  the keys pressed and held in PS/2 set 1 bytes (`Presses`, for
  `kbd`'s `presses` and `held`), and the desktop's input (#151): numbered
  event rings (`Ring`, `Seq`, `InputDevice`, a `Reader` counting what it
  missed), `PointerEvent` (with `AfterOverrun` marking frames that may
  follow a loss at the device), `KeyEvent` (with `altgr_composed` marking
  AltGr-layer compositions)/`KeyAction`/`Mods` (`is_lalt`, `is_ralt`,
  `with_ralt`, `with_capslock`, `from_bits`) from set 1 bytes (`KeyDecoder`
  over `pc-keyboard`, incl. `new_with_probe`: one press per key, agreeing with
  `Presses` wherever pc-keyboard refuses no byte, one listed exception;
  `AfterDrop` marks the first event decoded from bytes queued after a
  drop, maybe late, never early; `MarksLoss`/`Read::gap` the one loss
  check), supported keyboard layout metadata (`LayoutInfo`, `LAYOUTS`,
  `layout_by_name`, `layout_by_name_const`, #697), and the shared automation
  key-name parser (`KeyName`, `KeyNameMods`, `NAMED_KEYS`, `parse_key_name`)
  (host-tested).
- `crates/lumen-nvme` (#725) owns `Gate::submit` and `Gate::shut` (doorbell admission,
  failure and bounded drain), CAP parsing,
  deadlines, ring and CID arithmetic, command encoding, PRPs, Identify fields,
  transfer limits, namespace selection and exact serial matching.
- `crates/lumen-part` (#719): bounded GPT scanning and CRC-32, mixed-endian
  GUID text, the `BlkAddr` sort key, silent unused slots and used-entry GUID
  validation, primary-error preservation, tiny-disk skips and extent-boundary
  regression coverage. The first-34-LBA fixture is real sgdisk 1.0.10 output.

- `crates/lumen-mm`: frame-allocator logic (bitmap), typed addresses, the
  page-table format and mapper (`prepare_user_tables` reserves intermediate
  tables without touching user leaves, `PTE_DEVICE` bit 11, `Attrs::with_device`/
  `with_user_cache` UC/WB preserved by `Attrs::leaf`/`protect`, `Mapping::device`,
  `Entry::is_device`, `ProtectError::InvalidAttrs` before any writes, #734; host-tested, incl. a model comparison), the
  window tokens that confine `paging::map` (`Window::join`), and the
  kernel-stack layout (`StackWindow`: `StackSlot`s, freed ones kept as
  joined free ranges tagged with a TLB `Generation`, first fit once a
  `Flushed` covers it, #300; a model with out-of-order give-backs and a
  page-table count host-test it), lock-free stack registry (`Registry`,
  `KERNEL_STACK_RESERVE` and `register_user` reserving slots for kernel
  threads, #382), and
  `frame::RefTable` (#375: the kernel's per-frame reference counts over
  caller storage, `set_one`/`inc`/`dec` giving `Remaining`, overflow,
  underflow and re-initialisation refused; host-tested incl. a model and
  racing last decrements).
- `crates/lumen-heap`: heap allocator logic (address-ordered free list,
  coalescing; the kernel opts into `Heap<16>` while apps use the uncached
  default `Heap<0>` to avoid fuel overhead. Layout-specific search predecessors skip already-rejected
  fragments and accelerate nearby frees without changing first-fit placement.
  Insertions/enlargements invalidate a hint when an earlier block fits; removal
  repairs references to the removed node. Host tests compare hinted and uncached
  placement and count 128 search-loop iterations for 128 repeated I/O buffers behind 4096
  holes, plus randomized stress against a shadow map and exhaustive reuse after
  failed searches, coalescing across cached predecessors, and splitting).
- `crates/lumen-vm`: the `flags` module owns `VmaFlags`, flag-range
  splitting, fork filtering, locked-byte totals and remap metadata changes.
  A process's user address space as logic: the user
  layout (`USER_MIN`/`USER_MAX`, `PIE_BASE`, `MMAP_TOP`, the initial stack's
  `USER_STACK_TOP`/`USER_STACK_SIZE`/`USER_STACK_BOTTOM`, `StackLimit` and
  `StackSize::from_rlimit`/`arg_limit`, #381, #391), `Prot`, `Vma`s
  anonymous (`Backing::Anonymous` private, `Backing::SharedAnon` with object identity and offset),
  special (`Backing::Special { kind: Vvar|Vdso, offset }`, preserving split
  offsets, never coalescing and enforcing protection/remap restrictions),
  device (`Backing::Device { object, kind: DeviceKind { Bar|DmaBlock|MsixShadow }, offset }`,
  never coalescing, refusing `PROT_EXEC` and `mremap`, `allows_discard() == false`,
  single-flag `set_flag(LOCKED)` skipping without splitting,
  `map_with_limits_prepared` preparing placement before displacement,
  `protect_with_limits_if` checking holes, ceilings and limits in address order,
  shared `/proc/<pid>/maps` lines, #734), or
  file-backed (`Backing`, `Backing::is_shared`, `FileMapping`; #656's `open_id`
  prevents distinct descriptions and their mounts merging across splits/remaps), the `VmaMap` (sorted
  by start in a `BTreeMap`: `map`/`map_with_limits` with `MapPlace` hint/fixed/no-replace,
  `map_stack` (`Vma::stack: StackRole { None, Reservation, Moved }`, #613), `unmap`, `protect`/`protect_with_limits`, coalescing,
  `VmLimits`, `StackBounds::uncommitted`, `is_data_mapping`/`is_data_vma`/`charged_start`/`vma_charged_len`,
  `stack_growth_bytes` (#648), `check_expand`, `check_mremap_growth`, #598), the `Brk` cursor (`set`/`set_with_limits`,
  `with_limit_and_data`, #598), and `maps`
  (`write_maps`: `/proc/<pid>/maps` lines, the heap split at the break's
  edges, `[heap]`/`[stack]`/`[vvar]`/`[vdso]`, a file's device, inode and path (its bytes,
  each newline as `\012`, #268), names padded as Linux's `seq_pad`; `ImageRange`, an ELF image's named pages:
  `from_segment`, `trim`) (host-tested).
- `crates/lumen-bcache`: block storage (M7, ARCHITECTURE section 9): the
  `BlockDevice` trait (sectors; `BlockInfo`, `BlockError`), `BlockCache`
  (4 KiB blocks, LRU over a fixed budget, `DEFAULT_CAPACITY`; pinned blocks,
  `PinnedBlock`/`PinnedBlockMut`, never evicted; `read_at`/`write_at`;
  `sync`/`flush_blocks` in block order, then the device flush owed,
  `needs_device_flush`; a failed device write kept dirty and cached for the
  next writeback (while writeback runs), its error reaching whichever call
  wrote the block back, #331; #349: `first_failure` (every cache: the first
  failed device write or flush, kept for good); `Writeback` running, stopped
  (`stop_writeback_on_failure`: at the first failure) or frozen (`freeze`:
  writes into the cache refused too), a read miss with no clean slot then
  read uncached, `read_uncached`; #658: `invalidate_all` discards clean and
  dirty slots without writeback or allocation and `resume_writeback` re-arms
  writeback after a `StoreFull` live undo reset; `stop_writeback`/`thaw` behind the `test-util`
  feature, the ktest kernel's) and `MemBlockDevice` (in memory: injected
  errors, power loss) (host-tested).
- `crates/lumen-audit` (M11 C1 dependency, #659; ARCHITECTURE section 8):
  `no_std`, allocation-free `sha256(&[u8]) -> [u8; 32]` over RustCrypto
  `sha2` 0.10.9 with `force-soft` and no default features (MIT elected).
  Host tests pin empty, abc, 448-bit, 896-bit, million-a and NIST CAVP byte
  vectors, plus 55/63/64/65/120-byte padding boundaries;
  `ktest:lumen_kernel::audit::sha256_matches_nist_vectors` links and
  exercises abc and 448-bit hashes for the ktest ELF's codegen audit.
  #660: `record.rs` owns explicit `Kind` codes, `SyncKind`, canonical 512-byte `Record` encoding/decoding,
  `Head` chain building, `Scan` recovery/verification (including gaps and torn
  tails), `verify`, `Hex` and strict `parse_hash`. `Head::build` takes the region
  capacity. Scan tests pin data after zeros, decode failures and broken links.
  Host tests cover every kind,
  the 8-byte drop envelope (`dropped`/`body`, `MAX_BODY=392`), private
  validated records, region capacity bounds, every field, padding, tampering, truncation/rewrite
  with and without anchors, and the 32,768-record limit.
- `crates/lumen-snap` (M11 N1, #655; N2, #658; ARCHITECTURE section 8): `no_std`
  block-level redirect-on-write snapshot store engine (`crc32c.rs` software
  RFC 3720 CRC-32C and ext4 superblock checksum; `format.rs` 4 KiB header,
  A/B 64 KiB layer tables, 4 KiB map pages, trailing audit region (default
  16 MiB; start and size in the header),
  32-byte ext4 superblock base marker at `s_reserved` `0x3d8..0x3f8`, paired
  with `vendor/ext4plus` superblock marker preservation; `store.rs` `SnapEngine`
  with merged read index, 1-bit-per-block `FreeBitmap` rebuilt at boot, 64-layer
  and 90% caps, request splitting, in-place Open-layer rewrites, `take_snapshot`,
  #660 `read_audit_sectors`/`write_audit_sector` (bounded
  batch reads and direct 512-byte writes, flushed under `SnapDevice` Lock 7a, independent of volume undo;
  `audit_flush_supported` refuses unsupported durability without a volume trip;
  `audit_io_failed` distinguishes actual I/O failures from invalid slots for the volume latch),
  redo-safe `commit_layers`/`commit_with_base_marker`, N2 pre-allocated live undo
  (`prepare_live_undo`/`check_prepared_undo`/`execute_live_undo`, `#[cfg(test)] live_undo`,
  `UndoReport`, `PreparedUndo`),
  `mark_clean`/`clear_clean_if_set`, and `open_and_recover` (including `Dropping`
  boot recovery), host-tested with
  `MemBlockDevice::simulate_power_loss` at every flush boundary). Host tool
  `tools/mksnapstore.py` (with `--dump`) creates and inspects sparse stores;
  `kernel/src/shell/snap.rs` owns `snap` (`status`, `list`, `commit`) and live `undo`
  (exposed via `pub(crate) mod snap` for C2's `agent`, #661, with ktest-only
  `take_snapshot_on`)
  (`Ext4FileSystem::live_undo` in `vfs/ext4.rs`, `PageCache::discard_all` in
  `vfs/page_cache.rs`, leaf-selective `invalidate_file_cache_mappings` in
  `mm/user_vm.rs`, and `prepare_stale_detach`/`detach_stale_mounts_with` in
  `vfs/namespace.rs`).
- `crates/lumen-vfs`: the POSIX VFS core (M7, ARCHITECTURE section 9):
  the M11 S2 host mount model (#656) lives in `namespace.rs`: `Mount`/`MountId`,
  `MntNamespace`/`MountTree`, private `Path` pairs, mount write guards,
  bind/recursive-bind, namespace copy, remount, detach and pivot topology
  (#658: `VfsError::Stale`/`ESTALE`, `VfsInode::is_stale`, zero-alloc
  `DentryCache::invalidate_fs`/`InodeCache::evict_fs_into`/`VfsTables::invalidate_fs_caches_with`,
  `MntNamespace::detach_stale_mounts_with`, and stale cwd `ENOENT` in `namespace/resolve.rs`).
  `MountUse` counts real users independently of topology snapshots;
  `Path::want_write` is the common filesystem/mount write gate. `RenameGuard`
  and `retry_mount_change` cover cross-filesystem ancestry races with bounded
  retries; one `MOUNT_FLAGS` table translates mount, statfs and procfs flags.
  `namespace/resolve.rs` owns `PathLookup`/`CachedLookup`, physical path
  and symlink walks with a shared depth budget and final-parent identity,
  root clamping, bind connectivity, mount-aware getcwd and mount crossings
  through the path's namespace. `Path::mountpoint`, the component joiner,
  and `path_identity` share reconstruction logic. `compute_path_name` (#656)
  walks upward from the file or directory and stops at the reader's exact
  root Path, including plain-directory chroots and bind roots above submounts.
  Only reaching the namespace root permits procfs's fallback; getcwd and
  mount listings keep strict root-relative naming. Host tests and
  `mount_namespace_chroot_plain_directory_names_exe_cwd_and_root` cover these
  boundaries, deleted executables and getcwd outside a chroot. `ResolvedPath` and
  `ParentTarget` store one mounted Path or unmounted inode; their accessors
  never duplicate inode ownership. `OpenGuard::try_from_resolved` and
  `try_from_path` retain the reached mount; writable opens retain a
  `MountWriteGuard`, also used by mappings. `Mount::copy_into` copies mount
  policy over the shared filesystem. `VfsTables` selects one enum backend:
  the kernel `MountBackend` or `LegacyMounts` around a fixture `MountTable`.
  `MountCaches` returns retired cache references for dropping after guards.
  `InodeMountView` is legacy device-based policy; `resolve_inode_path` is
  the inode-result/fixture adapter, distinct from mount-aware `resolve_path`.
  `procfs::format_namespace_mounts` is the shared, host-tested formatter for
  scoped mount IDs, flags, subtree names and octal pathname escapes.
  `tests/mount_namespace.rs` checks these with existing in-memory filesystems
  and instrumented Lock 9, including destructor and stale-snapshot checks.
  `LookupStart::Path` routes Linux operations through that resolver while
  retaining the inode-only fixture API. Open descriptions and exec keep
  mount identity; link/rename compare mount IDs even on the same filesystem.
  `named_magic_path_recovers_renamed_file_without_following_reused_name`
  checks exec naming from a retained Path when the descriptor text goes stale,
  including reuse of the old pathname and preservation of the symlink budget.
  Removed-entry records preserve a held file's final parent/name before unlink
  or overwrite (#656 round 1 item 19); procfs reconstructs the deleted name
  through the executable's mount, following later parent-directory renames.
  Bind roots pin their inodes across source unlink, and procfs names file
  mountpoints as well as directories.
  `FileSystem`/`VfsInode` traits (`StatFs`, #391; names as bytes, #268; `Escaped`, a name's
  bytes as text, never lossily; `FileSystem::errored`, read-only after an
  error, a `MountInfo`'s `errored`, #349), the path and symlink resolver
  (`resolve_parent`'s `ParentTarget`, its last component a `Final`: root,
  `.`, `..` or a name, #309; `NamedPath` and `resolve_named_path`, #381), the mount
  table and the Lock-9 inode and dentry caches (`VfsTables`, generic over a
  `LockFamily`: the kernel's and the host tests'; `mounts_with_fs`, each
  mount with its filesystem; `InodeCache` dropping no inode under Lock 9,
  handing back each one it lets go, `Released`, #320, and keeping removed
  directories' parents for `..`, `record_removed_dir`/`removed_dir_parent`,
  #318; found by Wave B's combined ktests (#649): `DentryCache::insert` reserves eviction-queue
  growth fallibly before eviction and skips caching on failure, preserving
  existing entries and the resolved inode;
  `tests/dentry_oom.rs` refuses allocations from 32 KiB, pinning the 40 KiB
  growth failure with the pinned toolchain under exec's allocation-refusal
  seam, and checks recovery, FIFO eviction and invalidation), `OpenFile` (its inode,
  `inode()`, read from its `OpenGuard`, #264; M7's `inc_fd_ref`/`dec_fd_ref`)
  and the `FdTable` (`MAX_FDS` fds; `reserve`/`install`/`cancel`,
  `FdReservation`, `try_preallocated`, `src/tests/hazards.rs`, #379, #381;
  #640 `next_open(from)`: the lowest open descriptor at or above `from`, host-tested by
  `next_open_skips_holes_and_reservations`;
  the limit-taking family `alloc_below`, `alloc_from_below`,
  `reserve_below`, `insert_at_below`, what syscalls use under
  `RLIMIT_NOFILE`, #435),
  `poll` (`PollMask`, `PollWaker`, `Pollable`, `PollGuard`, `PollHead` with
  diagnostic-only `try_subscriber_count`, `PollDeferred` with sealed
  `DeferLink`/`DeferSlot` (one exclusive slot per entry),
  `PollDefer` with crate-private construction/drain,
  deterministic requeue-during-run and concurrent notification tests,
  #374, #476), the namespace operations (`open_inode`, `open_inode_guarded_with_truncate_error` (#414), `mkdir_at`, `mknod_at` (#386),
  `unlink_at`, `rename_at2`, ...; post-lock `fsnotify::{FsEvent,FsNotifyHooks,WatchParent,ResolvedParent,isdir_bit,bump_rename_epoch}`
  delivery via `VfsTables::{from_locks_with_hooks,with_hooks}`, `VfsInode::watch_counter`,
  `OpenGuard::release_early`, and `OpenFile::{watch_parent_raw,clone_close_ref,release_close_ref,release_open_guard}`, #601), `flock` and POSIX record locks (each
  call saying what it `released`: `FlockOutcome`, `RecordLockOutcome`,
  whose `WouldBlock` alone names the holder; `PosixWaitGraph`, who waits
  for whom, for `EDEADLK`, its search's `WaitSearch`),
  `procfs` (`/proc`'s `ProcKind`s incl. `Filesystems` + `FILESYSTEMS_TEXT`, `PidComm`, `PidLimits` + `RLIM_NLIMITS`/`write_pid_limits` (#629, #632), `PidStatm` (#598) and `SysFs`/`SysInotify`/`InotifyLimit(InotifyLimit)`
  plus `parse_proc_sysctl_int` (#601), their inode numbers, types, modes,
  `WritePolicy`, `WriteShape`, `INIT_NET_NS_NAME`, and `is_live` predicates (#549, #629), `ProcFd`:
  an fd in `0..MAX_FDS`, `ProcFd::parse`, and `parse_canonical_u32`: one
  name per number), `DevId::NSFS` (`0:10`), `DevId::MEMFD` (`0:11`, #597), `StatFs::NSFS`, `WritePolicy`, `WriteShape`, and
  `VfsInode::{write_policy, write_shape, pseudo_path}` (#549, #629), `pseudo` (what devfs and procfs share: `fill_readdir`,
  a listing keyed by entry, and `fixed_namespace_ops!`, the seven namespace
  operations each `-EROFS`), `ext4` (#292, #294: what the ext4 adapter encodes and
  decodes itself, a device node's `i_block` as `st_rdev` and Linux's signed times
  with their epoch bits, clamped as `timestamp_truncate` does; #330: the
  first block `ext4plus`'s `delete_file` frees, `first_block_freed`, and
  `Geometry`, a block's byte and its bitmap bit, `block_byte`,
  `bitmap_bit`; #355: `check_allocation`, a volume's allocation state
  checked over a reader (counts against bitmaps, every in-use inode's
  blocks and the fixed metadata owned once, live slots and directory
  entries against the inode bitmap, shared xattr refcounts) into an
  `AllocationReport` or an `AllocationError` (`Inconsistent`, or why it
  can't check), memory budgeted; `visit_inode_blocks`, `i_block_kind`/
  `i_block_kind_raw`, Linux's rule for what `i_block` holds, `has_super`;
  `testdata/allocation.ext4.zz`, made by `tools/ext4-allocation-image.py`),
  `nlink`
  (#265: `NlinkBounds`, ext4's in-memory link-count corrections: a floor
  and maybe a ceiling per inode, never trivial, the floor never above the
  ceiling; `raised_to`, after a raise on disk landed or failed), and `page`
  (#265: the page cache's arithmetic, `spans` (`PageSpans`),
  `pages_in`, `valid_len`, `resize_tail`; `short_count`, a read or write
  failing part-way, #321); `InodeType::Anon` (#471, zero mode and dirent-type
  bits) and `SetTime::resolve` (#302) in `types` (host-tested; `tests/ext4plus_htree_hash.rs`: the vendored
  ext4plus's htree hash against e2fsprogs', #313).
  #667: `fs::NewInode` carries final uid/gid/mode into create/mkdir/mknod/symlink.
  The required `VfsCacheOps::new_inode` hook computes identity before
  `ops::create_owned` applies the umask and calls the filesystem once.
  `create_passes_the_final_owner_and_never_fixes_it_up` records hook inputs,
  creation arguments and metadata setter calls; `creation_hook_failure_leaves_no_entry`
  proves hook failures never call the filesystem or create an entry.
- `crates/lumen-futex`: futex wait queues as logic (M8, #338; ARCHITECTURE
  section 8): `FutexTable<K, W>` (an opaque key, FIFO per key: `enqueue`,
  `wake` with a bitset and Linux's count rule, `requeue`, `requeue_into`
  across buckets, `cancel`), caller-allocated `FutexNode`s, `Woken` drained
  after the bucket lock drops, `BucketIndex` (Linux's `lock_ptr` recheck:
  `cancel_in` finds a requeued waiter's bucket, `CancelOutcome::AlreadyWoken`
  for a wake that won), `check_requeue_counts`; the `futex(2)` protocols in
  its crate docs (host-tested, incl. a model, and no allocation in any queue
  operation, `tests/zero_alloc.rs`).
- `crates/lumen-signal`: Linux x86-64 signals as logic (M8, #339;
  ARCHITECTURE section 6): `Signal`, `SigSet`, `Blocked` (never `SIGKILL`
  or `SIGSTOP`), `DefaultAction`; `pending` (`PendingSignals`: a process's
  shared queue and one per thread, `PendingSignal`, `ThreadSlot`, `Target`, `SigInfo`
  (`fault` with `si_addr`, `timer`/`set_timer_overrun`), `SenderClass`, `Disposition`, stop/continue
  cancellation, `select_target`, timer enqueue/dequeue/discard); `timer`
  (#392: `Setting` with `realtime`, `forward`, `missed`, `delivered`,
  `enqueue_refused`, `alarm_seconds`, `tests/timers.rs`); `frame` (`build`: an `rt_sigframe` image,
  `FrameImage`; `restore`: `rt_sigreturn`'s checks, `Restored`,
  `ValidatedFp`, `FpFallback`, `RestoreConfig`); `restart` (`decide`:
  `ERESTART*` against the handler and `SA_RESTART`, `RESTART_SYSCALL`);
  `altstack` (`AltStack::configure`, `SS_AUTODISARM`); `abi` (the frame's
  layouts, pinned) (host-tested).
- `crates/lumen-pipe`: a POSIX pipe as logic (M8, #342; ARCHITECTURE
  section 10; Wave B B3 #633): `Pipe` (a ring of page cells and
  `{offset, len, mergeable}` slot metadata, `head` as the write index, `set_capacity`
  for `F_SETPIPE_SZ`, `PIPE_BUF` writes all or nothing, `peek` and a
  `Peeked` committed after the copy out, reader and writer counts,
  `Released::Last`, `readable`/`writable`/`reader_hung_up`/`writer_error`,
  `fionread`; `fifo`, no ends open), `WriteProgress` (a blocking write's
  merge-first chunks, `next_copy`, `written` and slot-based wake rules; `WriteStep`, `InterruptedWrite`,
  `FaultedWrite`), `push_slot` (unmergeable page pieces), `move_slots`
  (whole-slot flags retained, partial copies unmergeable), `tee_slots`
  (unmergeable copies), `free_slots` (backpressure and shrink admission),
  and an independent deque-of-slots randomized model (host-tested, incl.
  no allocation outside creation and
  `set_capacity`, `tests/zero_alloc.rs`, including `next_copy`/`free_slots`;
  #649 pins whole-page `next_chunk` rounding and `written` after a merge).
- `crates/lumen-epoll`: `epoll(7)` interest sets, ready lists and nested-set
  loop checks as logic (M9, #455; ARCHITECTURE sections 9 and 10), split
  across two locks: `EpollSet<K, T>` behind B5's sleep mutex (`ep->mtx`:
  key-to-slot table, per-interest payload `T` with `Option<PollGuard>`,
  events, user `data`, slot generations; `add` with fallible `Vec::try_reserve`
  and `ReadyQueue::prepare_grow` (`Errno::NoMem` for slot/storage reservation
  only; `BTreeMap::insert` is infallible) returning opaque `Added`, zero-alloc
  `modify` returning opaque `Modified`, `remove` returning `(Handle, T)`,
  allocation-free `remove_range` and `drain` yielding `(K, Handle, T)`), and
  `ReadyQueue` behind the level-10e leaf spinlock (`ep->lock`: generational
  `Handle`-indexed intrusive ready list with `Handle::INVALID`, copied watch
  masks, `in_ready`/`in_scan`/`armed`/`woke_during_scan` flags; zero-alloc
  `wake -> Wake` (`Queued`/`AlreadyQueued`/`Filtered`/`Stale`; every matching
  source wake — `Queued` or `AlreadyQueued`, whether newly queued, already
  `in_ready`, or `in_scan` — wakes waiters and notifies `PollHead` subscribers
  via `should_wake_waiters`/`should_notify_subscribers`), `activate(&mut set, Added) -> Option<Storage>`
  confirming growth capacity and taking over stale slots, `apply(Modified)`,
  `unlink`, `install(Storage)`, `events_available`, full-list two-phase
  `begin_scan`/`Scan` + `finish_scan` (`ScanDone.wake_waiters`, `Event`,
  `ep_done_scan` order) / `finish_peek` (`PeekDone.wake_waiters`) /
  `abort_scan`, and `unreport` for copy-out rollback under `ep->mtx`
  (scan/rollback results wake `ep->wq` waiters only, never `PollHead`
  subscribers)); plus `LoopCheck<Id>` (cycle and Linux v6.17+ `EP_MAX_NESTS` =
  4 bidirectional depth check with refcounted edges) and `Errno`/`EPOLL*`
  constants from `linux-raw-sys` (host-tested, incl. randomized models and
  `tests/zero_alloc.rs`).
- `crates/lumen-inotify`: host-tested Linux inotify core (M10, #584):
  `User`/`Limits` share atomic instance/watch quotas; `Inotify<K>` owns cyclic
  watch descriptors, mask updates, one-shot/removal notifications and the
  bounded event queue (consecutive merge and one pending overflow marker).
  `Event` owns raw names and encodes padded UAPI records; `read`, `read_one`,
  `peek_len`, `fionread` and `readable` expose queue state; `Cookies` supplies
  rename-pair cookies. `src/tests.rs` covers allocation/reuse, masks, limits,
  merge, overflow, encoding, short reads, readiness, move cookies and
  IN_IGNORED. VFS path resolution, unlink filtering, syscall copies and Pollable
  wiring live in `kernel/src/vfs/inotify.rs` (#601). Adapter entry points:
  `User::new`, `User::create`, `Event::new`, `Cookies::next_cookie`, `check_mask`,
  `add_watch`, `remove_watch`, `deliver`, `queue_overflow`, `read`, `read_one`,
  `peek_len`, `fionread`, `wd_of`, and `Errno::to_errno`. `tests/zero_alloc.rs`
  checks allocation-free reads, `clear_watches`, and overflow reporting, plus
  fallible queue growth. #601 replaces linear watch scans with `O(log N)`
  `BTreeMap` indices (`by_wd`/`by_key`), makes `User` limits dynamically
  updatable via `AtomicUsize` (`User::set_max_user_watches`,
  `User::set_max_user_instances`, `User::set_max_queued_events`, capturing
  `max_queued_events` at instance creation), adds zero-alloc
  `Inotify::clear_watches` (`mem::take`), `read_one`/`peek_len`, and
  `const Cookies::new`.
- `crates/lumen-eventfd`: Linux `eventfd` counter and `timerfd` expiry-count
  logic (M9, #458; #450, PR #469): `EventCounter` (`new`, `write`, `read`,
  `write_bytes`, `read_bytes`, `readable`, `writable`, `count`,
  `is_semaphore`, `EventfdFlags`), `TimerCount` (deadlines on the worker's
  monotonic clock, `u64::MAX` never fires; `ITimer`, `#[must_use] Requeue`,
  `arm`, `arm_realtime`, `settime`, teardown `disarm`, `on_expiry` matching
  `lumen_signal::timer::Setting::forward`, read-time forwarding
  `read`/`read_bytes`/`readable`, `next_wakeup`, `get`, `TimerClock`,
  `TimerfdCreateFlags`, `TimerfdSettimeFlags`), `itimerspec_to_ns`, error
  types (`WouldBlock`, `WriteError`, `ReadBytesError`, `InvalidFlags`,
  `Invalid`, `ClockError`), and UAPI constants (`IO_SIZE`, `MAX_COUNTER`,
  `KTIME_MAX_NS`, `EFD_{SEMAPHORE,NONBLOCK,CLOEXEC}`,
  `TFD_{NONBLOCK,CLOEXEC,TIMER_ABSTIME,TIMER_CANCEL_ON_SET}`,
  `CLOCK_{REALTIME,MONOTONIC,BOOTTIME,REALTIME_ALARM,BOOTTIME_ALARM}`)
  (host-tested, incl. differential model tests and `Setting` cross-checks in
  `tests/model.rs` and zero allocations in `tests/zero_alloc.rs`).
- `crates/lumen-tty`: a terminal line discipline as logic, after Linux's
  n_tty (M8, #340; ARCHITECTURE section 10): `LineDiscipline` (`receive`
  each input byte: canonical editing, echo, `ISIG`'s `JobSignal`; `read`
  after `read_decision`'s `Decision` with a `ReadTimer` for
  `VMIN`/`VTIME`; `write` through `OPOST`; `set_termios` with `Flush`,
  `flush_input`, `set_winsize` saying whether `SIGWINCH` is due,
  `poll_readable`, `readable_bytes`, `accepts`), `Termios`
  (`console_default`), `Winsize`, the `Output` sink, `Effects`/`Wake`, and
  `background_write_signal` (`SIGTTOU` or `EIO` for a background writer)
  (host-tested, incl. no allocation after construction).
- `crates/lumen-sockabi`: #543 (part of #542) adds get-only `TCP_INFO`,
  a 248-byte Linux v6.12 wire image, size/offset pins and every-prefix
  truncation tests in `opt::tcp_info_tests`.
  Linux x86-64 socket ABI byte formats as pure
  `no_std` logic (M9, #457): `sockaddr` (`Family`, `Call`, `SockAddr` with
  `decode`/`decode_dest`/`encode`, `UnixName`, `UnixBytes`, `peek_family`,
  `clamp_msg_namelen`: per-call `AF_INET` incl. `AF_UNSPEC` for
  `Bind`/`SendTo`/`SendMsg`, `AF_INET6` incl. `SIN6_LEN_RFC2133` and
  `udpv6_sendmsg` `AF_UNSPEC` no-address, `AF_UNIX` unnamed-for-`Bind`/
  path/abstract/`SendTo`-empty no-address, `SendMsg` clamping and empty
  no-address), `cmsg` (`CmsgIter`, `CmsgWriter`, `Cmsg`, `RightsIter`,
  `Ucred` with signed `pid`, `cmsg_align`/`cmsg_len`/`cmsg_space`: x86-64
  8-byte alignment, `SCM_MAX_FD` enforced on decoding by
  `rights_fds`/`count_rights_fds`, and
  `rights_capacity`/`push_rights`/`push_creds`/`mark_truncated` with
  `MSG_CTRUNC`), `opt` (`OptKind` incl. `IntOrByte`, `OptVal` incl.
  `IntOrByte` and `Timeout`, `Linger`, `Timeval`/`Timeout` with
  `MAX_TIMEOUT_SECS`/`TIMEOUT_HZ`, `SockOpt` with `settable()` excluding
  get-only options incl. `SO_SNDLOWAT`, `decode_opt` skipping `optlen < 4`
  for string options, `write_opt`/`write_opt_for`, and `check_optlen` for
  `SOL_SOCKET`/`IPPROTO_IP`/`IPPROTO_TCP` getsockopt covering the M9 census
  options and `SO_*TIMEO_{OLD,NEW}`), and `abi` (pinned x86-64 wire structs
  `SockaddrIn`, `SockaddrIn6`, `SockaddrUn`, `Msghdr`, `Cmsghdr`, `RawUcred`,
  `RawLinger`, `RawTimeval`, packed `EpollEvent`, and socket constants
  cross-checked against `linux-raw-sys`) (host-tested, incl. structured
  fuzzing). #483 appends `Icmp6Filter`, `Ipv6Checksum`, `Ipv6RecvHopLimit` and
  `RawChecksum` (`IPV6_HOPLIMIT` (52) is a cmsg type only, not a sockopt),
  pins `SOL_RAW`/`IPPROTO_ICMP`/`IPPROTO_ICMPV6`/`IPV6_CHECKSUM`/
  `IPV6_RECVHOPLIMIT`/`ICMPV6_FILTER`/`ICMP6_FILTER_LEN` in `abi.rs`, splits
  set-side `OptVal::Icmp6FilterUpdate(Icmp6FilterUpdate)` (private `len`) from
  get-side `OptVal::Icmp6Filter([u8; ICMP6_FILTER_LEN])`, derives `MAX_OPT_LEN`
  from `OptKind` sizes, and accepts filter prefixes in syscall option copying.
  `opt::icmp_tests` checks wire numbers, level separation, lengths, truncation
  and filter bytes. #482 quantizes finite positive timeouts via private-field
  `QuantizedDuration` (`Timeout::from_duration` and `Timeval::to_timeout`,
  rounding up to whole ticks derived from `TIMEOUT_HZ` so `{0, 1}` stores 1 ms
  and reads back `{0, 1000}`), adds `OptVal::as_int`, host-tested `LingerState`
  (`active_secs_for`; preserving seconds when toggled off; negative `l_linger`
  clamps to `i32::MAX` as a documented deviation from Linux's HZ-dependent
  truncation), `normalize_rcvlowat`, `normalize_tcp_rcvlowat`, and
  private-field `EchoedSockOpts` (explicit `rcvlowat_cap_base` parameter on
  `set`; `SO_SNDLOWAT` get-only, reading `1`). #540 adds `SO_NO_CHECK` (`11`,
  `SockOpt::NoCheck`) to `abi.rs`, `opt.rs`, and `EchoedSockOpts`. #542 adds `TCP_LINGER2` /
  `TCP_WINDOW_CLAMP` constants and `SockOpt::{TcpLinger2,TcpWindowClamp}`,
  `TCP_FIN_TIMEOUT_{DEFAULT,MAX}`, `TCP_WINDOW_CLAMP_MIN`,
  `normalize_tcp_linger2`, and `normalize_tcp_window_clamp`.
- `crates/lumen-unix`: `AF_UNIX` stream/datagram queues, listen backlog,
  and ancillary data as logic, after Linux v6.12 `net/unix/af_unix.c` and
  `net/core/sock.c` (M9, #456; ARCHITECTURE section 10): `Ancillary<F>`
  (`Ucred`, `Ucred::for_send`/`Ucred::ABSENT` for send-time credential
  attachment and overflow identities (#538), host credential regression tests
  in `ancillary.rs`, `SCM_MAX_FD`, `drain_fds`, zero-alloc `take_fds`/`TakenFds`
  with partial-install-safe `next_delivered` for `MSG_CTRUNC`,
  `RecvAncillary`), `StreamPair<F>` (lazy `ByteRing` growing via
  `NeedBuffer`/`ByteStorage`/`grow_buffer`, strict `sk_sndbuf` cap with
  fixed `SEGMENT_OVERHEAD` (64 B) — a deliberate deviation from Linux's
  per-skb `sndbuf / 2 - 64` chunking with overshoot, kept non-spinning by
  partial writes — `NeedSegment`/`SegmentStorage`/`grow_segments`, Linux
  `unix_stream_read_generic` fd/credential boundaries with required
  `cred: Ucred` and `check_creds`, `read` vs `recv` zero-length target-1
  semantics, `recv_with`/`peek_sender` (`StreamRecvOutcome::Data { faulted, .. }`:
  all-or-nothing copy-out for fd-carrying segments so a faulting segment and
  its fds stay queued, partial-copy prefix for coalesced fd-less segments so
  faults on write boundaries match Linux; #546), `MSG_PEEK` preserving bytes/fds
  while clearing a pending
  `Reset` per `sock_error`, `ShutdownHow`, `purge_recv`, `close`/
  `close_reset`/`take_error`/`Reset`/`UndeliveredAncillary::had_unread_bytes`,
  quarter-rule `writable`, `Readiness::err`, `can_admit` (matching coalescing
  admission), `in_flight_fds`, `outq_len` (#541), `for_each_queued_fd`), `DgramQueue<F, A, S>` (message boundaries,
  unified `Datagram<F, A, S>` with per-message `DgramPayload` and required
  `cred: Ucred`, no receiver byte cap, `MSG_TRUNC`, `max_dgram_qlen`
  skipped when `peer_is_sender`, `NeedSlot`/`DgramSlotStorage`/`grow_slots`,
  `SendBudget` with Linux `used < limit` overshoot admission, `-EMSGSIZE`
  at `sndbuf - 32`, quarter-rule `writable`, and fixed 32 B per-datagram
  charge — a deliberate deviation from Linux's `skb->truesize` — `DgramPeer`
  without `-EISCONN` plus `may_accept_from`, `purge`/`set_reset`/
  `take_error`/`send_shutdown`/`close`/`DgramUndelivered`,
  `recv_with` returning `DgramRecvResult` / `#[must_use]` `DgramCopyFault`
  (`Peeked` | `Consumed`; twin `SeqpacketRecvResult` / `SeqpacketCopyFault` on
  `SeqpacketPair`) so non-peek copy faults consume and return the discarded
  datagram for unlocked disposal while `MSG_PEEK` faults leave it queued
  (#478, #546),
  `for_each_queued_fd`), `SeqpacketPair<F, S>` (#478: connected pair of
  `DgramQueue`s with per-direction `SendBudget`, `SeqpacketRecvOutcome`,
  `MIN_SEQPACKET_SNDBUF`, Linux's sum-of-record-bytes `FIONREAD`,
  bidirectional `shutdown`/`close`/`close_reset`,
  `purge_recv`, `grow_slots` and `for_each_queued_fd`), `PendingShutdown` plus
  `StreamPair::apply_pre_connect`/`SeqpacketPair::apply_pre_connect` (#508), and
  `Listener<C>` (`clamp_backlog`/`SOMAXCONN`, non-allocating `listen` via
  `ListenerStorage`/`grow_storage`, FIFO `accept`, `connect`/`connect_with`
  (#508), full-backlog `WouldBlock`, `pending`, `close`/`PendingConnections`)
  (host-tested, incl. a Linux-loop randomized model, `tests/zero_alloc.rs`, and
  `tests/oom.rs`).
- M11 S1 credential integration (#653): `linux/process.rs` owns the
  `SpinLock<Credentials>` compare-and-swap loop (credential and uid-counter Arcs), dumpable/NNP, inheritance and
  commit side effects; `process/table.rs` maintains per-real-uid NPROC charges
  at link/reap/uid migration and enforces signals and nice changes. Unchecked
  signal-state delivery is named send_thread_privileged/send_process_privileged;
  tty/orphan delivery uses the privileged process path.
  `linux/syscall/cred.rs` adapts set-ID calls, credential prctls and namespace
  validation; `sys.rs` adapts capget/capset and affinity; `proc.rs` handles
  groups and rlimits; `futex.rs` gates robust-list reads. `exec.rs`,
  `syscall/task.rs` and `mm/user_vm.rs` apply exec credentials and auxv IDs,
  noexec mapping restrictions and shared-write set-ID removal.
  `vfs/cred.rs` supplies the required paired VFS permission/new_inode hooks; host `lumen-vfs`'s resolve,
  ops and mount modules handle directory search, namespace mutations, mount
  flags, pre-create ownership and MountPolicy's writer bound. Metadata/access calls check
  DAC and ownership; tmpfs/ext4 strip set-ID bits before data changes.
  `vfs/procfs.rs` exposes IDs, capability sets and nsfs identities with
  ptrace checks; `devpts.rs` assigns slave ownership. Networking call sites
  enforce effective capabilities, UNIX pathname access and SCM credentials;
  `unix_gc.rs` charges in-flight rights by real uid; `tty.rs` checks tty
  stealing and the read-mode rule after own-session/leader/busy checks. `linux/sandbox.rs` and the shell command
  launch bounded ambient grants. `tools/linux-m11/m11_cred.c`, rootfs staging,
  `tests/scenarios/test_sandbox.py` and `tests/features/sandbox.toml` exercise
  the launcher, set-ID control and denied operations. `tools/ext4-image.sh`
  accepts builder metadata overrides so set-ID staging works on hosts that
  strip these mode bits; `tests/harness/test_rootfs.py` verifies the resulting
  image. M11 syscall census ownership and argument checks live in
  `tools/harness/lumen_harness/syscalls.py` and `tests/harness/test_syscalls.py`.
- `crates/lumen-cred` (#653, M11 S1): host-tested `no_std` credential
  decision logic. `Creds` owns private
  IDs, sorted `Arc<[u32]>` groups, capability sets, securebits and `UserNs`.
  `ids.rs` owns checked set-ID transitions and filesystem capability fixups;
  `caps.rs` owns capset subset rules, bounding drops, securebit locks and
  ambient reductions; `exec.rs` owns the set-ID/root/ambient/NNP transform
  and secure-exec/dumpable outputs. `permission.rs` owns DAC, real-ID access,
  sticky-directory, chmod/chown, write-time set-ID removal, signal and ptrace
  decisions, plus init_owner/Owner, may_fork/resource_exempt, may_renice,
  may_prlimit, may_send_ucred and owner_or_capable. Child capability sets are reported separately and never grant
  authority through `capable`. `tests/transitions.rs` checks Linux v6.12
  edge cases and S1 departures; `tests/r2.rs` covers reviewer mutants and
  round 2 regressions; `tests/invariant.rs` checks fixed-seed
  sequences of all credential transitions and confinement to sandbox grants.
- `crates/lumen-proc`: the POSIX process tree as host-testable logic (M8, #341;
  ARCHITECTURE section 8): `ProcTree` (pids from 2 to a maximum, wrapping,
  never one in use as a pid, pgid or sid; `spawn_init`, `spawn_root`,
  `fork`, `exec`, `exit` with a reaper giving an `ExitOutcome` of
  `ExitAction`s (`Notify`, `Released`, `HangupThenContinue`), `stop`/`cont`
  giving a `StateChange`; `wait4_request`/`waitid_request` and `wait`
  (`WaitReady`, `Report`); `setsid`, `setpgid`, `getpgid`, `getsid`,
  `tcsetpgrp`, `tcsetpgrp_job_control`, `Controlling`, `Sigttou`,
  `Tcsetpgrp`, `PidRef`/`retain_pid` (#388), `pgrp_members`,
  `is_orphaned_pgrp`; a process's threads,
  `add_thread`/`remove_thread`/`threads`, their tids busy, #372;
  creating-thread tracking `fork_by`/`creator`/`RekeyCursor`/`rekey_creator`/`rekey_creator_next` (#628);
  `nproc_task_count`, the tasks `RLIMIT_NPROC` counts, and
  `allows_new_task`, the soft-limit check, #435;
  `check_invariants` behind `test-util`), `WaitStatus` (`word`,
  `siginfo`), `ExitStatus`, `RusageSlot`/`SlotRef`, `Errno`/`Bug`/`Error`
  (host-tested, incl. a model, `tests/alloc.rs`: what each operation
  allocates, `tests/threads.rs` (#382), and `src/tests/pid.rs` (#341, #388)).
  M11 S3 (#657): `budget::MemBudget`, `PageCharges` and `Reservation` own
  atomic resident/table charges, charge-neutral moves and refunds;
  `RateLimit` tests warning admission and suppression counts. `MovingReservation` carries
  charge-neutral CoW/mremap ownership; partial rollback and guard tests pin
  its invariants. The kernel process table scopes candidates by budget Arc
  identity before `oom::choose_victim` applies the host-tested badness ordering.
  #663: `store_quota::StoreQuota` owns bounded transactional page accounting,
  single-volume binding and cumulative counts for a 64-layer lineage.
  `linux/process/store_quota.rs` supplies the sleeping admission lock and
  reset-rearmed refusal warnings; `Process::store_quota` retains authority
  across fork/clone and exec independently of MemBudget.

- `crates/lumen-trace`: lock-free trace ring (host-tested, incl. threads;
  `read_since`: a polling reader's events since a sequence number, each
  number copied or counted missed once), `kind` (every kind's number, `Stream`
  incl. `Stream::Linux = 2` (#654) and `stream_of`: which ring each goes to, and
  typed layouts: `Switch`/`ThreadState`, `RunQueue`, `Irq`, `LockWait`,
  `Syscall`, `PageFault`/`FaultOutcome`/`Resolution`, `FutexWait`), `counts`
  (#654: `LinuxTraceMode`, `LinuxCountsHeader`, `LinuxProcCounts`, bounded
  counts encoder/decoder), `syscall` (#654:
  `MAX_SYSCALL_NR = 512`, Linux x86-64 `syscall_name` table), `TextRing`, the byte ring of log lines `dmesg` reads (not lock-free), `repeats` (`klog::hold_repeats`' table; `Seen::is_held`, the logger's print-or-hold),
  and `ThreadName` (#276: a thread's name, 16 bytes inline like Linux's `comm`: at most 15 bytes cut
  at a character boundary, control characters (C0, DEL, C1) and U+2028/U+2029 as `?`; `from_path`,
  a path's last component, the name a binary run by `linux /path` gets; `From<&str>`, the kernel's
  names, refuses one that wouldn't fit by a debug assertion; names written as literals at a call
  naming a thread are linted, `tests/harness/test_thread_names.py`; app names are at most 11 bytes).
- `crates/lumen-time`: `vvar` owns the atomic data ABI, seqlock, shared
  clock eligibility/conversion and warp decision; `Clock` uses an inline
  `NonZeroU64` divisor (#718). Timekeeping arithmetic: `slice_ticks` (nice-weighted
  scheduler slice, #377), calibration (windows'
  steadiness, the ones with the smallest bounds filling in, how far off a
  median can be for either rate, `tsc_error_ppm`, a window slow to read
  stretched, the verdict against each clock's tolerance, `within_bounds`,
  the stall knobs' parser and `stall_ticks`, their share of a window), tick/ns
  conversion, timer counts, log time formats (`Stamp`, `Millis`),
  percentages and rates, one clock's reading placed between two reads of
  another and retaken while too wide (`Bracketed`, `first_narrow`: the
  ktests' clock cross-checks), the RTC's registers as a date (`rtc`), and
  Limine's boot times against the timeline's origin (`handoff`: the
  `before kmain` line and its check, none a time bound) (host-tested).
- `crates/lumen-rand`: ChaCha20's block function (RFC 8439 vectors), the
  entropy pool (mixing, fast-key-erasure streams), and pure helpers for
  the sources: `retry`, `fill_words`, `all_same`, `below` (host-tested
  with fakes).
- `crates/lumen-queue`: lock-free single-producer, single-consumer byte
  queue (interrupt handler to thread; host-tested, incl. threads).
- `crates/lumen-term`: terminal emulator core: `vte` escapes into a cell
  grid, scrollback, damage tracking, DECCKM (`ESC[?1h`/`ESC[?1l`), zero-alloc
  DSR (`5n`/`6n`) and DA (`c`/`0c`/`>c`) reply queueing (`REPLY_CAP`),
  `join_rows_capped`, lock-safe `prepare_resize`/`apply_resize` (#652)
  (host-tested, incl. a randomized model renderer and `no_alloc` write gate),
  `encode` (#652: shared keyboard/key-name encoder with 8-byte output,
  normal/DECCKM cursor keys, `EncodeOpts::{has_altgr, altgr_composed}` for
  AltGr vs Meta, Ctrl/Alt modifiers and F1-F12), `render::Renderer` (drawing only what changed on a
  `CellTarget`, `resize`, the cursor solid or hollow: the console's and the
  terminal windows' renderer, #155), and `vt::Router`, a key ring per virtual terminal (the
  kernel fills them with each key routed to the terminal shown then).
- `crates/lumen-shell`: shell core: word splitting with quotes (checked
  against `shlex`; commands split at `|`), the line editor (history,
  completion; ANSI and plain output), the command table (names, completion
  words, usage and help lines), pipelines (text or records in tables, a
  cell that wouldn't read back as one word printed quoted (`quoted`); the
  filters `grep`, `where`, `sort`, `first`, `count`, `select`), serial
  bytes to keys, a key press to the line editor's key (`Key::from_press`,
  shared by text mode and terminal windows, and `Key::from_term_key` over its
  `lumen-term` dependency, #652), `Key::Closed`/`Event::Closed`
  (a closed console's input), `Key::interrupts` (Ctrl-C or Closed: what
  commands polling for a key stop on), and `agent` (#661: C2's bounded NDJSON
  control protocol, exact routable `Peer`/decimal parsing, `/etc/lumen-agent.env`
  validation, prompt formatting, `OutputLines` output escaping/splitting,
  `select_undo`, and two-phase `Steps` counter) (host-tested).
- `crates/lumen-acpi`: ACPI table parser: RSDP, XSDT/RSDT, MADT, HPET, MCFG,
  FADT (PM1 control blocks) and the DSDT's `_S5_` by byte search
  (host-tested on handcrafted tables).
- `crates/lumen-pci`: PCI configuration space behind a `ConfigSpace` trait:
  headers, BAR sizing, the capability list walked with a loop guard, a
  brute-force multi-function scan into `DeviceInfo`, ECAM offsets, the
  warnings' text (`Problem`), names for q35's and the virtio devices,
  finding the MSI/MSI-X capability a write would land in
  (`CapList::interrupt_cap_at`, `msi_len`), MSI-X's table location and
  entry encoding (`msix`), and virtio's capabilities with
  the checks around `PciTransport::new` (`virtio`) (host-tested against a
  fake configuration space); #688 `virtio::common` names the queue size and
  descriptor/available/used addresses, pinned by `common_queue_offsets_match_the_spec`.
- `crates/lumen-uart`: 16550 UART logic: presence probe (scratch or
  interrupt enable register), FIFO detection, `\n` as `\r\n` in 15-byte
  bursts (one FIFO slot left for the crash reporter's byte), the receive
  interrupt's setup, the handler's drain bounded by its queue's room, and
  the reader's policy (`read_next`, `available`) (host-tested against a
  model UART, the reader also against an interrupt that comes only on an
  edge).
- `crates/lumen-png`: PNG for Lumen: the encoder `screenshot` uses
  (`encode`: RGB8 `Rows` into a `Png`, unfiltered, zlib from
  `miniz_oxide`, the rows' and the file's buffers refused rather than
  aborted, the compressor's own boxes excepted), the decoder the
  wallpaper and the viewer app use (`decode`: any PNG into `0x00RRGGBB` pixels with
  `zune-png`, only the image's own chunks handed to it; a bad, truncated,
  corrupt or too big file an error, never a panic), CRC-32, and
  the base64 frame a PNG travels in over serial, streamed from the stack
  (host-tested, incl. a refusing allocator, a golden file PIL decodes,
  every truncation and every flipped byte of a file).
- `crates/lumen-app-api`: the WASM app interface's types (#199, section 8),
  with #696's kernel-only `surface` role excluded from app-published trees,
  as for `terminal`;
  shared by the kernel and the apps (built for wasm32 too): `Error` codes,
  `LogLevel`, `Kind`, `Grant`, `Listable`, `Grants`, `manifest::find`
  (walking the module's sections itself, never panicking), `limits` (each
  app's worst case `APP_WORST`, `APP_OVERHEAD`'s named parts, checked at
  compile time; `slots`), `handles::HandleTable` (ids never reused),
  `range` (guest ranges), `text` (`LogText`: log text cut and sanitised,
  line separators too), `end` (`Outcome`, `EndReason`, `EndCell`: the
  first recorded wins; `CloseGrace`), `host` (the `lumen` functions'
  signatures, `ENTRY`, `MEMORY`, all pinned, incl. `trace_linux` and
  `trace_linux_counts`, #654), `trace` (`trace_read` and `trace_linux_counts`
  layouts, `LinuxTraceMode`, `LinuxProcCounts`), `args`, `layout` (#206: `Canvas`, `Rect`, `TextDraw` and their
  checks: `Canvas::pixels` giving a `CheckedCanvas`, the one way to a
  clip's rows, `Rect::clip` giving a `Clipped`, `commit_count`), `event`
  (#206: `Event`, the wire type `window_next_event` hands an app,
  postcard; its wire tables `ThemeId`, `KeyCode`, `Mods`/`mods`,
  `Buttons`/`buttons`, `SetValue`, and the conversions from `lumen-input`'s,
  `lumen-wm`'s and `lumen-ui`'s types and back, `toolkit_key`), `tree` (#207:
  `Tree`, what `window_publish` takes: role-fused `Node`s in pre-order,
  decoded node by node and checked, `from_automation`/`rows` both ways to
  lumen-ui's rows), `answer` (#207: `AppAnswer`, `Refusal`), `request`
  (#207: `take`, `Running`: a window's request on the kernel's side), `IdMap`
  (#207, in `tree`: a window's ids both ways), `wire`
  (`wire_enum!`, `DecodeError`, `decode_exact`, `Capped`, `CappedVec`), `sys`
  (the `lumen` imports, declared once for the SDK and testkit; wasm32 only)
  (host-tested, incl. `tests/decode_peak.rs`: the heap's peak under hostile
  lengths, and `tests/publish_peak.rs`: `window_publish`'s steps on the
  worst trees against `TREE_COPIES_BYTES`, counting allocators).
- `crates/lumen-calc`: the calculator app's logic (#207): keys in, the
  display out, left to right in exact decimal fixed point (host-tested).
- `crates/lumen-clock`: the clock app's logic (#200): `TimeOfDay` (from
  Unix seconds, `--at`'s `H[H]:MM[:SS]`, `HH:MM:SS` shown), an integer sine
  table in half-degree steps (no floats), `Hands`, `point` and `line`
  (Bresenham) on the face; `face::Face`, the clock's window as a
  `lumen_ui::App` (its drawing and its hands' boxes as damage, checked
  against full repaints); `args` (`run clock`'s arguments); `rtc` (what it
  shows while RTC reads fail, as the taskbar's clock) (host-tested).
- `crates/lumen-edit`: the text editor app's logic (#203): a buffer with a
  cursor, edits undone and redone (a typing run as one), the text's, a
  line's and the history's `Limits`, `normalise`, `Loaded`, the status
  line, a view's scroll, the `Change` naming the lines to redraw, the keys
  (`command`: undo and redo by the layout's letters) and the view across
  (`view`: bounded by what it shows) (host-tested, incl. a randomized model
  against a naive editor and real keymaps through `lumen-input`).
- `crates/lumen-snake`: Comet's logic (#201, an original snake-style
  game): the sky's cells, steering, growth, the edge, tail and asteroids
  ending a flight, levels (`rocks`, sparing the cells ahead), stardust on
  empty cells, `Rng` (seeded SplitMix64: one seed, one game), `Game::step`
  reporting exactly the cells it changed (the app's damage), the labels'
  texts and `LABEL_W` (each measured in the UI font) (host-tested).
- `crates/lumen-view`: the image viewer app's logic (#204): an image at 1:1
  (`actual`, `Pan`) or fitted (`fitted`, `scale`: nearest neighbour), what
  it decodes (`admit`: the file's length, then the size and inflated bytes
  from the header), `prepare` (its one call for an image: `Prepared`, or
  `Why`, out of memory told apart), and its memory plan (`MEMORY_BYTES`;
  `tests/memory.rs` runs `prepare` on the bundled images, worst-case PNGs
  and the longest file through `lumen-heap` over its heap size)
  (host-tested).
- `crates/lumen-synth`: sound synthesis for the shell's `beep` and
  `play`: fixed-point oscillators (square, triangle, sine table,
  LFSR noise), ADSR envelopes, saturating mixing, the melody notation
  (`t=140 w=sine C4/8 r/8`), and `Source`s that fill interleaved 16-bit
  PCM buffers (host-tested).
- `crates/lumen-xray`: the X-ray app's logic (#208, #654, #724):
  `live_views` caps CPU lanes at eight while Linux cursors cover all CPUs;
  host test `linux_streams_outnumber_visible_lanes` exercises the full
  `LinuxView::drain_cpus` range used by `apps/xray/src/lib.rs`. The app labels
  the lane cap as "CPUs 0-7 of 0-<last> shown"; `test_xray` checks it at ten CPUs.
  Trace events read from
  each CPU's main and X-ray rings into per-CPU state (`View`, `Cpu`:
  `Presence` unread, online or offline; the run queue from the newest `runq`
  event, the thread from the newest `switch`, counts known from a ring's
  first read, numbers missed, odd events (undecodable, or a kind in the
  wrong ring by `stream_of`), where each ring's next read starts; a ring's
  backlog (its first read, after `resume`, after coming back online) giving
  only the newest queue and thread) and the lanes'
  columns (`Column`, `Span`: empty, counted, a backlog's gap, offline;
  `COLUMNS`); `linux` (#654: `LinuxView`, `LinuxProc`, `LinuxEvent` aggregating
  `Stream::Linux` events and exact `trace_linux_counts` into syscalls/s (sorted
  descending, ties by `pid`), top-5 named syscalls, faults by outcome, futex
  waits/duration, `lost` upper bound, and whole-row capped tab/newline
  `table_text` with a `+N more` row); `replay`, the fixed traces for CPU and
  Linux frozen views (host-tested).
- `vendor/ext4plus`: ext4plus 0.1.0-rc.2's crate file with Lumen's fixes
  on top, each its own commit, its code marked `Lumen (#n)`
  (`[patch.crates-io]`, out of the workspace; #313: the htree hash's
  signedness from `s_flags`; #350: the allocators' search bounded to one
  pass over the groups, only `NoSpace` retried shorter, a count/bitmap
  mismatch reported as its own error; #655: `Superblock::set_lumen_snap_marker`
  preserves the 32-byte base marker at `s_reserved` `0x3d8..0x3f8` across
  superblock writes before recomputing `s_checksum`, host-tested in
  `crates/lumen-vfs/tests/ext4plus_snap_marker.rs`; #658: per-volume
  `AtomicU32` `next_generation` seeded at mount assigns unique non-zero
  `i_generation` on `Inode::create` across free and reallocation, plus
  zero-allocation in-place reload (`prepare_reload`/`ReloadPrepareError`,
  `reload_in_place`/`reload_in_place_with_sb`, `ReloadScratch`, stack-allocated
  descriptor scratch, `Inode::read_into`/`into_raw_buf`, `Journal::clear`, and
  `Ext4Error::ReloadShared`/`CorruptKind::ReloadGeometryMismatch`), host-tested
  in `crates/lumen-vfs/tests/ext4plus_inode_generation.rs`).
- `vdso/`: separate `no_std` staticlib workspace (#718); `linker.ld`,
  `versions.ld` and `link.sh` produce the two-hash LINUX_2.6 image with five
  functions and five weak aliases. `kernel/build.rs` embeds it; `audit.py`
  checks the image and instructions with negative tests in `test_audit.py`.
- `apps/`: the WASM apps (M5), their own cargo workspace (out of the root
  one; every directory but dot ones a member, named after its crate; output
  in `target-apps/`) for `wasm32-unknown-unknown`, `no_std`
  `cdylib`s; `make build` (`make apps`) builds each into
  `build/apps/<name>.wasm`, the runtime's test apps (`test-<name>`) into
  `build/apps/tests/`, skipping libraries (`lumen-app`, the SDK, #206;
  `testkit`); `template`, the app `make app NAME=` copies
  (`tools/new-app.sh`); `calculator` (#207, the first app on the SDK's
  `ui::Toolkit`, lumen-ui inside the app); `clock` (#200, an analog face
  on `run_until`, `--at` freezing it); `comet` (#201, the snake-style
  game on `run_until`, `--seed N --step` for tests); `editor` (#203, on `lumen-edit`); `life` (#202, Conway's Game of Life on
  `run_until`, lumen-demo's rules; the launcher's Life); `viewer` (#204, bundled images
  decoded inside the app by `lumen-png`, `apps/viewer/images/` made by
  `tools/viewer-images.py`); `xray` (#208, #654: CPU and Linux tabs over the trace rings
  and `trace_linux_counts`, `--replay` frozen for both tabs); the SDK's loops (`run_with`'s
  `Taken`, `run_until` for a `Ticking` app, both returning `Ended`;
  `Event::offer`; `with_area`, `palette`) for the animated apps; the
  layout, the SDK, the
  test apps and `testkit` are described once, in ARCHITECTURE section 8
  ("Building and bundling"). `make lint` and `fmt` cover them. The kernels embed them
  (`app::BUNDLED`, `app::TEST_APPS`); the harness validates them in
  `wasmtime` and checks the app interface's shape.
- `tools/harness/lumen_harness/`: #719 `gpt.py` writes and validates primary
  and backup GPT metadata; `tests/fixtures/gpt` retains real sgdisk 1.0.10
  output and its recording command. `Devices`/`QemuOptions` select NVMe,
  e1000e and USB through `LUMEN_HW_PROFILE=native`, independent of driver
  availability. #725 `Devices.writable_cmdline` and `tests/conftest.py` set
  or omit the NVMe serial allowlist for each ISO.
  `__init__.py` (`require_image`,
  `require_dev_rootfs`, `require_runtime_rootfs`, `require_heavy_shard` with
  the shared heavy shard-budget method), `qemu.py` (the only place QEMU command lines
  are built; Virtio devices through
  `Devices`, including `Devices.snapstore`
  and `Machine.snapstore_image` kept across boots (#655); `press`/`type_text` for keys,
  `move_pointer`/`click` for the tablet; #453: restricted IPv4 user networking,
  #745 `net_model="none"` emits `-nic none` and rejects networking requests,
  `Devices.services` TCP guest forwards to per-run Unix sockets (`Service`
  port/path tuples), `_user_netdev` shared option builder,
  `require_user_network` slirp capability check, `wait_restricted_dhcp_lease`
  / `RESTRICTED_DHCP_LEASE_LINE` (#487), `user_network_probe_args`
  for CPU-free Ethernet injection tests: UDP is dropped; TCP outside guestfwd
  is reset), `netfix.py` (#453: `NetFixture`,
  HTTP/HTTPS/TCP echo on private Unix sockets, `SERVICE_PORTS` names the ports
  (repo shares HTTPS), `https_handlers` registers additional named handler-backed
  HTTPS ports (#661), `net.socket(name)` looks up a socket, `net.versions`
  exposes pinned lockfile package versions from `__init__` and `package_member`
  reads verified files from the package cache (#487), and `net.services`
  composes with a scenario's `Devices`;
  one relay per connection, no idle deadlines; guest EOF drains replies,
  service EOF drains/drops late guest bytes; expected disconnects are informational;
  relay stderr goes to `relay.log` (or `/dev/null` if unavailable),
  service requests/errors to `services.log`;
  timestamp/PID and service connection IDs correlate events; both logs copied
  to optional artifacts on teardown (late relay output may be lost); unexpected
  service errors fail or annotate an existing body exception;
  per-run CA (with `IP:10.0.2.100` in `_certificates` SAN, #661) and signed apk
  index from sha256-checked, hard-linked packages
  (read-only symlink fallback for cross-filesystem/protected caches);
  `apk_repository=False` skips repository construction and APK signing keys,
  needs no package cache, and preserves APK configuration in `prepare_image`;
  `prepare_image` replaces CAfile bundles and all inherited CApath entries with
  the run CA (PEM plus a new-style OpenSSL subject-hash link); all fixture
  certificate generation, apk signing and hashing use #452's OpenSSL >= 3
  discovery (LUMEN_OPENSSL, Homebrew, PATH). It replaces `/etc/apk/repositories` with the local
  repository URL, installs local /etc/hosts and a loopback resolver
  into an ext4 copy, with inherited apk keys replaced by the run key; UDP/DNS scenarios use guest
  loopback, not host UDP forwarding; host tests in `tests/harness/test_netfix.py`,
  synthetic APK inputs shared with the probe in `tests/harness/conftest.py`
  and the archive helper in `tests/harness/netfix_fakes.py`),
  `qmp.py` (`QmpClient.connect`'s `stop` abort hook for early-exit probes, #533;
  #710: events before the greeting and during capabilities retained; greeting
  reads share the original connect deadline with a min(timeout, 1 second)
  floor, including one read after a late connect; capabilities then gets
  `timeout` per read; other greetings rejected, non-object replies break the
  client; socketpair regressions in `tests/harness/test_qmp.py`, including
  sub-second and post-event floors with a module-local fake clock, mapped in
  `tests/features/harness.toml`), `tap.py`, `image.py`,
  `audit.py` (also checks `.lumen_fixup_nofault`, #373, requires smoltcp
  crate-root definitions in each ELF and crate IR through
  `check_smoltcp_symbols`/`check_smoltcp_ir`, #459, and emits and checks LLVM
  IR across both normal and `ktest` kernel builds and every Cargo dependency
  compiled for `x86_64-unknown-none` via `emit_kernel_ir`, `check_cargo_config`,
  `parse_cargo_ir_artifacts`, `CrateIr`, `IrAuditResult`, `rlib_code_symbols`
  and `check_crate_irs`, #470 — appending `--emit=llvm-ir,link` via Cargo's
  `--config` array merging in `build/audit-target` (`--emit=llvm-ir` uses a
  single codegen unit, so CGU splitting differs from the shipped build while
  attributes match), rejecting rustflags environment overrides in `Makefile`
  (kernel build recipes, `audit`, and `test`) and `emit_kernel_ir` plus
  unsupported `[build]`/`[target.'cfg(...)']` rustflags scopes, rejecting
  stale `.ll` files or `.rcgu.ll` multi-CGU siblings, requiring definitions in
  `smoltcp`, `wasmi`, `rhai`, `ext4plus`, and `sha2` (#659), rejecting positive
  SIMD/SHA/AMX target features and conflicting feature enables/disables
  (#659), banning AMX registers and instructions in both ELFs, cross-checking
  zero-define `macro_rules!`-only/generic/data dependencies with
  `llvm-nm --defined-only` for zero `T`/`t`/`W`/`w`/`i` code symbols
  (such crates get only the code-model check and this cross-check), and
  rejecting unattributed `define`s;
  prebuilt sysroot rlibs `core`, `alloc`, and `compiler_builtins` are not
  built by Cargo and receive only the binary checks — their stack probes and
  `noredzone` come from target defaults and precompiled `core` has no forced
  frame pointers; `emit_kernel_ir` also rejects `SMOLTCP_*` environment
  overrides without Make), `status.py`
  (#486: validated PR/heavy feature tiers, `PR_RESULT_FILES`, separate scenario evidence, stateless gates;
  `tests/conftest.py` stamps JUnit commits (tracked changes append `-dirty`) and
  orders `SLOW_SCENARIOS` first via `order_slow_first` / `pytest_collection_modifyitems`,
  interleaved with fast scenarios for xdist's `--maxschedchunk=1` initial batches (#533);
  #681 filters non-heavy scenario nodeids first using `scenario_shards.py`'s
  UTF-8 crc32 membership (`crc32(nodeid.encode("utf-8")) % M == N-1`,
  `LUMEN_SCENARIO_SHARD=N/M`, validated at configuration). Membership stays
  independent of collection order and subsets. The hook
  reports deselections and leaves host/heavy tests untouched. Empty shards fail
  with pytest exit 5, pinned serially and with xdist by
  `test_empty_scenario_shard_exits_five`;
  heavy evidence and PR scenario writes must match clean HEAD,
  and status writes include failed/missing rows even without KVM;
  `__main__.py` owns `status --tier pr|heavy|all`; `.github/workflows/ci.yml`
  runs `host` (fmt-check, lint, libc-test, rootfs-dev, test-host, mirror check; no KVM) in parallel
  with `build, audit, test (1/2)` and `(2/2)` (#681: build, KVM scenarios and
  same-shard TCG re-run; only shard 1 saves Rust/dependency caches;
  setup-uv restores on both shards with only `save-cache` restricted to shard 1)
  and `flag audit` (#679: build and codegen audit, restores ci's caches without saving).
  `status` needs host, ci and audit and downloads `host-test-results`,
  `ci-<shard>-test-results` and `audit-test-results` (`audit.json`). It runs unless
  cancelled, merges both `scenarios-<shard>.xml` files with `merge-junit`, and
  checks cross-file duplicate cases with `python -m lumen_harness.scenario_shards
  scenarios-1.xml scenarios-2.xml` (paths under `build/test-results/`) before
  `make status-check` (#533, #679, #681). Repeated call/teardown cases within one
  shard are allowed; overlap diagnostics name both files. Missing/unreadable files
  and invalid XML produce one-line CLI errors, covered by
  `test_scenario_shard_checker_reports_input_errors`. Missing inputs or overlap fail
  the merge step while still allowing the feature table to render; a final
  check rejects a failed matrix attempt even with old artifacts. After a successful
  merge and duplicate check, and only when the scenario matrix succeeds,
  `pr-scenario-results` preserves `scenarios.xml` for
  the lead's STATUS refresh; its name excludes it from the gate's download.
  `test_status_refresh_readme_artifacts_match_workflows` checks the refresh
  instructions against CI/Heavy artifact names and contents (#681).
  `SCENARIO_JUNIT` keeps Make's local default `scenarios.xml`; CI's TCG JUnit and failure uploads
  also carry shard numbers. Partition, filter/rerun, cache and gate behavior
  is covered by `test_ci_config.py`'s #681 tests. Absent audit
  evidence fails the table's gate (unreadable/malformed audit files render as not run
  with a diagnostic; only JSON `true` passes), and a final step rejects a non-successful audit job
  even with an earlier attempt's artifact. `test_audit_runs_in_its_own_job_and_gates_the_feature_gate`
  pins ordering, artifacts, cache reuse and the final failure step;
  `test_feature_gate_requires_audit_results` checks missing/failed/passing audit evidence.
  `make test-heavy` and
  `.github/workflows/heavy.yml` run one KVM worker after a cheap PR diff gate; `test_status.py` and
  `test_ci_config.py` check tier isolation, scenario ordering and workflow/Make wiring,
  plus reclaim's early shard-1 gate, fixed gate slots (`test_heavy_gate_slots_are_pinned`),
  and heavy decorators/module marks with checked autouse fixtures or named exceptions
  (`test_every_heavy_scenario_is_shard_pinned_or_excepted`, #678)),
  `wasm.py` (the built apps checked: `wasmtime` validation with the
  proposals past rustc's defaults that wasmtime-py can switch off
  switched off (`OFF`, each a real `Config` setting), and a reader for custom sections,
  a name twice refused: `target_features`, the `name` section's functions),
  `crash.py` (crash-report parsing, `backtrace`, `page_walk`, `OVERFLOW` and
  `assert_main_stack_overflow`, accepting allowed interrupt/exception entry
  frames above the recursion frame when an interrupt lands at the guard page —
  1-frame pre-prologue shapes, 2-frame direct-callee `+0x0` shapes above the
  entry stub, or 2+-frame prefixes with the entry stub directly above recursion,
  `lumen_exception_dispatch` above that, and any symbolized handler frames
  above, `#492`), `rng.py` (#496: `EgdServer` with request/answer timestamps and
  `EgdSnapshot`, `check_virtio_rng_probe` classifying boots as `HEALTHY`
  (requiring positive `INFO  rng: sources:` evidence for `virtio-rng`),
  `HOST_STALL`, or `FAILED` — neither EGD nor file/builtin backends can tell a
  host stall from a lost notify on a single boot, so a clean `status 0x0f`
  timeout with a healthy backend (for EGD: connected, no error, and no
  ignored/unanswered request) is treated as `HOST_STALL` and retries are
  recorded durably rather than prevented — plus `boot_with_virtio_rng`, `boot_for_devices` and
  `boot_with_egd_rng` booting up to `DEFAULT_PROBE_ATTEMPTS` times only on
  `HOST_STALL`, snapshotting/restoring any writable `blk_image` via zero-copy
  CoW reflink where supported (logging a note without copying up front when
  reflink is unavailable), and making every retry durable and visible on green
  CI via `rng_probe_retries` JUnit properties, per-boot retained logs under
  `build/test-results/rng-retries/<module>/<test>/boot-<k>/attempt-<N>/`
  (uploaded by `ci-<shard>-test-results` in `ci.yml` and `heavy-results-*` in
  `heavy.yml`; TCG re-runs write under `build/test-artifacts-tcg/rng-retries/`),
  and `RNG-PROBE-RETRY` via `warnings.warn` and stderr), `audio.py` (wav files as QEMU's
  wav audiodev writes them: pitch by zero crossings, Goertzel amplitude),
  `screen.py` (the screen's rows through the serial shell's `term text`, a
  terminal window's through `term text <window>`),
  `gui.py` (input steps confirmed one at a time: `pointer_move`,
  `pointer_down`/`pointer_up`, `drag` against `mouse`'s frames and state,
  `confirmed_keys`/`type_confirmed` against `kbd`'s presses, bytes and
  held keys, `KEY_BYTES` the keys it models; the desktop's `windows`,
  `desktop_status`, `wait_settled`, `desktop_check`, `settled_screendump`;
  `wait_window`, `wait_no_window`, `close_window` (`ui invoke`'s close, then
  the window's going), `TITLE_H`, `client_box`, `client_pixels`;
  the automation tree's `ui_tree`, `node`, `wait_ui`, `invoke`,
  `press_buttons` (each answered, or still running and then settled: `Invoked.still_running`),
  `press_button`, `press_animated` (in a window that may animate: confirmed by `wait_ui`, never
  settling; `invoke`'s `animating` retries a held slot instead of settling, `INVOKE_HELD_TIMEOUT`),
  `desktop_counter`; `parse_records` reads quoted cells with `shlex`),
  `calibration.py` (a boot calibration's verdict line, and the TSC's
  HPET-or-PIT choice, read back and checked against the numbers they print:
  `judged`, `verdict`, `weighed`, `no_other_warnings`, `warned_exactly_when_past`;
  `fallback`, `tsc_reference`, `unexpected_boot_warnings`, `assert_quiet_boot`;
  the clocks' tolerances, and `agree`: two rates within 2% or their bounds,
  `CANT_TELL_PPM` the most those may add up to), `clock_diags.py` (the
  clock cross-check ktests' diagnostics, `check_clock_diags`),
  `census.py` (the flake census: CI's red first attempts per day, how many
  passed on a re-run, the tests that failed them, and a floor on retried
  virtio-rng boots per day and per test from `SCENARIO_JOB`/`SCENARIO_SHARD_JOB`
  and `SCENARIO_STEP`'s
  historical and numbered shard jobs (#681), summing retries across shards and
  counting each red run once; a red scenario shard also reads its passing sibling's
  `RNG-PROBE-RETRY` lines — reusing already-read failed scenario logs on red
  runs and scanning passing `push` runs on `main` non-fatally above
  `RATE_LIMIT_FLOOR`, counting distinct `(test, boot)` pairs across both
  warnings and stderr, distinguishing `RngStatus.NOT_SCANNED` (PR runs and red
  runs whose scenario job passed) from `RngStatus.UNREAD` (fetch errors,
  malformed responses, incomplete numbered shard sets (using the name's denominator),
  budget skips, or cut-short steps missing
  `PYTEST_SUMMARY`) in `≥N (k unread, m not scanned)` cells and separate rows
  (`RNG_LOG_UNAVAILABLE`, `RNG_NOT_SCANNED`, `rng_retries_in_log`, #560);
  `ci.yml` only, heavy-tier `heavy.yml` retries not read; from job logs through
  `gh`; `make census`, and weekly in the `flake-census` workflow's summary),
  `app_limits.py` (#278: `lumen_app_api::limits`' `MAX_APPS`,
  `KERNEL_RESERVE` and `APP_WORST` copied, checked against limits.rs by
  `test_app_limits`, and `slots`, the count `run` works out from the frames
  `mem` says the allocator owns),
  `screenshot.py` (`screenshot`'s frame read back and checked;
  `Machine.screenshot_via_serial`),
  `shell.py` (`run`: a serial command's output, the log's lines taken out
  and kept, a WARN or ERROR failing it unless allowed or host-timed;
  `PROMPT`, `PROMPT_LINE` for line-anchored table commands; `heap_line`, `mem_frames`, `assert_frame_floor`, `blk_dirty`
  (4 KiB blocks), `parse_kv_lines`, `settle_screen_shells`),
  `klog.py` (`AUDIT_RECORD_INFO`, `AUDIT_TORN_WARN`, `AUDIT_DISABLED_ERROR`, and `AUDIT_VOLUME_DEVICE_ERROR` catalog #660 completion/recovery/refusal;
  `SANDBOX_NET_DENIED`/`SANDBOX_OOM_KILL` match S3 refusals and victims;
  the kernel log line's format, as kernel/src/klog.rs
  prints it; `HOST_TIMED`, the warnings a loaded host can cause on its own,
  each tied to the kernel's text — incl. the 2 s TLB shootdown stall warning, #376 — and `unexpected_warnings`, a run's "no
  warning" check without them; `HOLDING`, `HELD_BACK`, `HELD_ALL`: a
  `klog::hold_repeats` guard's lines), `rootfs.py` (matched `e2fsprogs` discovery,
  per-test `alpine-rootfs.ext4` (`copy_rootfs`) and `alpine-dev.ext4`
  (`copy_dev_rootfs`, CoW clone via `cp -c`/`--reflink=auto`, #344) copy
  isolation, `e2fsck -fn`, `debugfs`, `debugfs_names`, `dump_regular`, and
  `stage_guest_files` (reading and staging ext4 images, any error line failing),
  `llvm-readobj` dynamic musl ELF checks, `run_busybox`: a `linux
  /bin/busybox` run's output, exit code and leaked frames (`BusyboxRun`,
  `BUSYBOX_EXIT`), #324, and `warm_up`: one uncounted
  `linux /bin/busybox true`, leaking 0 frames or 1, before exact counts),
  `syscalls.py` (#337, #451, #471, #580, #595: M8–M10 syscall censuses — stdlib-only
  `build` turning `strace -f -X raw` traces into deterministic
  `tests/linux/m<8|9|10>-census.toml` with socket families/types/protocols,
  sockopt `<level>:<optname>` pairs, epoll/message/timerfd/eventfd flags and
  ioctls; `report` / `report --milestone M9` (`report_m9`) comparing against
  the kernel's dispatch table, M6–M9 tables, ROADMAP M9/M10 rows, M8+M9
  `ENOSYS_BY_DECISION`, CPU-time clocks, and #450 design probes;
  `report_m10` compares M6–M9 tables with runtime arguments (reservation
  lengths, protections, advice, signal/altstack flags, probes and limits),
  without treating table membership as semantic coverage; fixture tests in
  `test_syscalls.py` cover M10 parsing and validate the recorded workflow census;
  #640 adds `PLANNED["post-M10"]`, reduces the ENOSYS list to 16, reads
  `POST_M10_SYSCALLS` as `post-M10`, and tests table renaming and both historical
  report sections in `test_post_m10_table_and_renamed_table_guard`.
  #595's `test_m10_table_covers_the_census` pins all design rows, owner tags,
  dispatch/stubs, `PLANNED["M10"]`, and the `ENOSYS_BY_DECISION` additions
  (`io_uring_*`, `pidfd_*`, `rseq`, `userfaultfd`, `pkey_*`); and
  dispatch/stub validators `M8_ARGS`/`M9_ARGS`/`M10_ARGS`/`EXPECTED_ARGS`, `arm_problems`,
  `STUB_MARK`/`stubs`/`stub_problems`, and `design_issues` for M8–M10, plus `design_enosys` for M10),
  `libctest.py` (#345, #396, #519, #527, #554: musl libc-test transcripts, one
  `EXIT <path> <code>` line per test, read as `Outcome` (`PASS`, `FAIL`,
  `TIMEOUT`, `ERROR`), a runner error never a verdict;
  `tests/conformance/libc-test-xfail.txt`, each entry a reason and an issue
  with optional `flaky` kind, a listed pass failing the run; single retry on
  timeouts and flaky failures with `RETRY ` prefix (`run_with_retry` taking
  a bool or `Result -> bool` `retry_failure` and optional
  `before_failure_retry` hook); `NATIVE_RETRY_FAILURES` (#422) filtered to
  libc-test's coarse-clock timestamp `t_error` lines (`_IPC_CLOCK_EDGE`, #554)
  with `wait_mid_second` over `NATIVE_RETRY_WINDOW` (`0.3`–`0.7` s past a
  whole second, avoiding Linux's coarse-clock edge on failure retries) and
  `run_native`'s injectable `clock`/`sleep` seam (#527); the built binaries'
  linkage checked; `run_native`, the host reference run, `runtest -t 30`;
  `kill_group` and `wait_group_gone` waiting for killed process groups to
  exit or become zombies on Linux, bounded by `GROUP_EXIT_WAIT_S`).
- `tools/fetch-gvisor-tests.sh`, `tools/build-gvisor-tests.sh` (`make
  gvisor-tests`, #454): commit-pinned gVisor, googletest and Abseil git trees,
  verified with fsck in worktree-local `build/gvisor-sources`. Fetch may
  download; build uses verified git archives offline. Standalone CMake/Ninja
  with zig 0.15.2 targets static x86_64-linux-musl; Release is `-O3 -DNDEBUG`,
  source paths are remapped for reproducibility, and zero `PT_GNU_STACK`
  preserves musl's default pthread stack size (as GNU ld does).
  #680's standalone `lumen_harness/gvisor_build.py` owns `SOCKET_BINARY_COUNT`,
  `MM_BINARIES`, `Rule`, `build_rules` and `host_identity`; `gvisor.py` re-exports
  the same objects. `lumen_harness/elf.py` owns `Elf`/`read_elf`, re-exported by
  `libctest.py`. Both modules import only stdlib, with no relative imports.
  The build's two Python heredocs load these files directly by path, so the
  harness package's `__init__.py` and guest runner dependencies never run.
  `gvisor.build_rules`/`Rule` parse the pinned BUILD vocabulary, rejecting
  unknown expressions/attributes; 34 socket/epoll/eventfd/timerfd source
  closures use object libraries to retain parameterized registrations.
  #582 adds an opt-in `GVISOR_TEST_SUITE=mm` profile in
  `build/gvisor-mm-tests`: 17 binaries, grouped by family in `gvisor.MM_BINARIES`.
  Alongside mmap (including mprotect cases), mremap, madvise, memfd, sigaction,
  sigprocmask, sigreturn and sigtimedwait, the offline static build now includes
  msync, mlock, munmap, exceptions, fault, inotify, rlimits, splice and sendfile
  (all names end in `_test`). Dropped candidates: `sigiret_test` has no target
  in the pinned BUILD; `prctl_test` has unsupported BUILD `data` for
  `//test/cmd/test_app`, accessed via RunfilePath; `sigaltstack_test` has
  unsupported BUILD `data` for its `sigaltstack_check` RunfilePath helper.
  Selected-target failures make the image builder reject the build.
  The default 34-target profile
  and its measured reference stay separate. `GVISOR_DIR=build/gvisor-mm-tests
  tools/mkrootfs-gvisor.sh build/alpine-gvisor-mm.ext4` stages the mm image.
  `tools/run-gvisor-mm-native.sh [output.txt]` runs the existing per-case,
  root/netns reference path on x86-64 Linux, then records the complete
  result (default `tests/conformance/gvisor-mm-native.txt`). The committed
  17-binary reference was recorded by run 46608659429: 498 passes,
  three failures, five skips and one timeout across 507 cases. Static musl
  retries EINTR in sigtimedwait, so NullTimeoutReturnsEINTR times out.
  Annotated outcomes are not passes. The mm-reference job records even after
  a case timeout, rejects harness errors/incomplete runs, and gates all outcomes
  against this committed reference. Only the mm native/record invocations
  opt in with `--allow-timeout`; the committed `--baseline` suppresses native
  retries of listed timeouts while retaining the 300 s watchdog. On a runner
  with the pinned sources/toolchain, first run
  `GVISOR_TEST_SUITE=mm tools/build-gvisor-tests.sh`, then
  `sudo -E tools/run-gvisor-mm-native.sh`; preserve `build/gvisor-mm-tests/`
  manifests, reports and logs as the reference artifact. This script is the
  #465 native workflow's opt-in mm equivalent; it performs no downloads.
  `test_conformance.py::test_gvisor_mm_suite` (#607, M10 D5) gates the
  separate image/reference against `tests/conformance/gvisor-mm-xfail.txt`,
  using the socket suite's strict loader and binary-name validation. Native
  timeouts retain their short watchdog without an xfail; hardware exception
  cases require KVM evidence and remain strict. A local TCG run is expected
  to fail on the four ExceptionTest cases. Build with
  `make gvisor-mm-tests rootfs-gvisor-mm`. The heavy workflow builds the
  mm image and splits both suites independently with `LUMEN_GVISOR_SHARD`;
  mm binaries use the default duration pending KVM measurements; refresh with
  `PYTHONPATH=tools/harness python3 -m lumen_harness.gvisor durations --suite mm <reports-dir>`. Separate
  `LUMEN_GVISOR_MM_REPORT` artifacts prevent overwriting socket reports.
  `_gvisor_executor` associates warnings with exact cases, and
  `_unexpected_gvisor_logs` allows file-backed SIGBUS only for eleven named
  mmap/mremap death tests. `test_gvisor_mm.py` checks offline build selection,
  native routing, strict expectations, case-scoped logs and heavy CI wiring.
  The adapter preserves gtest/Abseil initialization and SIGPIPE masking
  without Benchmark or Bazel runfiles. `tests.txt`, `not-built.txt` and
  `build-report.json` record binaries, omissions, sizes, hashes, build time,
  runner kernel and cmake/ninja versions; per-target logs explain failures.
  `lumen_harness/gvisor.py` owns case/list parsers, frozen `Run`, and
  `run_binary` in batched or per-case mode. The reference runs each exact case
  as root in its own process and network namespace (`unshare --net`, with
  `lo` up), matching gVisor test/runner and a fresh Lumen boot. Retries also
  get fresh namespaces. Both runners set `GVISOR_PLATFORM_SUPPORT` to the pinned
  native capability string, so Lumen gaps fail instead of skipping. Each attempt
  gets a fresh `TEST_PREMATURE_EXIT_FILE`; absence after exit 0 is saved in a
  `.log.normal-exit` sidecar (guest: a token-bound serial marker before cleanup).
  A RUN without a verdict passes only with that evidence, exit 0 and no printed
  failure. Printed failures win; otherwise timeouts, crashes and nonzero exits
  remain errors/timeouts. Printed verdicts, including
  the socket suite's verdicts, keep their existing classification. This isolates
  socket state and stress tests' reductions of `ip_local_port_range`; failed
  namespace setup is fatal, with no fallback to the host network. Its watchdog
  allows 300 s per case (the guest runner uses 60 s, or 15 s in
  `GUEST_LISTED_TIMEOUT_S` for cases listed as `timeout`, #550), with a
  separate 120 s listing budget; process groups are killed before reaping (a
  live timed-out leader gets a second `kill_group` after `_wait_exit_unreaped`
  to close the `fork` race) and waited on via `wait_group_gone` (raising
  `OSError` if members survive, #519). Every TIMEOUT not listed as `timeout`,
  and every `flaky` FAIL, retries once; cases explicitly listed as `timeout`
  run once without retry (#550).
  The retry decides, including ERROR or missing output; first attempts stay
  in the report. Crashed/unfinished cases become ERROR and batches resume
  past them. ERROR and missing results are never excusable. Xfail kinds
  allow FAIL (`fail`), SKIP (`skip`), single-attempt TIMEOUT (`timeout`), or
  PASS/FAIL/TIMEOUT (`flaky`), each with a reason and issue. `compare` requires
  every baseline pass minus xfails; annotated native skips may skip or pass.
  Native timeouts accept PASS/FAIL/SKIP/TIMEOUT (never ERROR), use `GUEST_LISTED_TIMEOUT_S` (15 s) as the
  guest watchdog without retry, and are charged once in duration estimates.
  `check_xfail_binaries` checks the entire list against `tests.txt` before
  per-binary comparison. Explicit resume filters contain only remaining cases
  so a long positive list is never doubled by exclusions.
  `native-report.json` records final cases, first attempts, listed/not-run
  counts, errors and unmeasured binaries; identity metadata includes uid,
  capabilities, mode, `netns: per-case`, zig version and kernel. Builds clear
  stale native output.
  `gvisor record <downloaded gvisor-reference artifact dir> --output
  tests/conformance/gvisor-native.txt` rejects incomplete or non-root/batched
  runs or reports without `netns: per-case`. It records pass IDs plus annotated
  skips/failures. The `durations` subcommand (`binary_durations`,
  `format_binary_durations`, #550; see `gvisor_guest.py`'s module docstring)
  aggregates per-binary durations from shard reports to refresh
  `gvisor_guest.BINARY_DURATIONS_S`, deduplicating equal-content copies and
  rejecting conflicting duplicates, errors, unrun cases, or missing baseline
  binaries (unless `--allow-partial`). The reference test compares the entire set with a bounded
  diff; missing baselines fail the gvisor-reference workflow.
  `tests/harness/test_gvisor.py` checks the helpers
  and native gate; `test_ci_config.py` shares action-pin checks across workflows.
  `.github/workflows/gvisor-reference.yml` gates the full native reference
  separately from ci.yml's feature gate. Run 46096200249 (per case, root,
  a netns per case) measured 8,324 cases: 8,031 pass, 293 skip, none failing;
  native 552 s, job 14m11s (a cold build 434 s, run 46062869835); limits are
  15/30/45 minutes, >2x headroom each. M9 D4 (#490, #550) wires Lumen execution:
  `tools/mkrootfs-gvisor.sh` (`make rootfs-gvisor`) builds deterministic
  `build/alpine-gvisor.ext4` (Alpine minirootfs and the 34 static binaries
  under `/gvisor/`); `lumen_harness/gvisor_guest.py` holds the serial-framed
  per-case guest runner (isolated process groups, 60 s per-case watchdog and
  15 s watchdog for listed `timeout` cases, bounded frame output, single
  retries on every TIMEOUT not listed as `timeout` and every `flaky` FAIL with
  no retry on listed `timeout`, per-case attempt durations, kernel-log collection,
  deterministic greedy longest-first duration-balanced sharding via
  `BINARY_DURATIONS_S`/`DEFAULT_BINARY_DURATION_S` and `LUMEN_GVISOR_SHARD=i/n`
  allowed in CI returning a `Selection`, live per-binary progress lines with
  slowest cases on real stderr, and a local-only `LUMEN_GVISOR_BINARIES` subset
  selector forbidden under `CI`) while `lumen_harness/gvisor.py` stays
  stdlib-only for native CLI callers and provides `Shard`, `binary_durations`
  and shard-aware binary comparison;
  `tests/conformance/gvisor-xfail.txt` holds reviewed expected failures;
  `tests/scenarios/test_conformance.py::test_gvisor_socket_suite` runs the
  heavy-tier gate on loopback only with incremental schema-3 reports and is
  mapped in `tests/features/net.toml` (`tier = "heavy"`).
  `tools/gvisor-build-cache.sh` (#680) packs/unpacks socket and mm builds
  under `build/gvisor-build-cache/<suite>`: only the five manifests and
  `cmake/<name>` binaries, with completeness, size and SHA-256 verification.
  Rejected packs invalidate `tests.txt` and remove the suite image so stale
  images cannot bypass build validation; `verify` checks staging read-only;
  successful unpack publishes `tests.txt` last and makes binaries executable.
  `.github/workflows/heavy.yml` runs 4 parallel duration-balanced matrix shards
  (60-minute limit, always building `build/alpine-runtimes.ext4` with cached
  `build/deps/alpine-runtimes` packages — `ci.yml` never builds it — and
  uploading `gvisor-report-<i>.json` and per-shard JUnit artifacts with
  `overwrite: true`)
  and a downstream `heavy-gate` job downloads the shard JUnit artifacts
  (`pattern`/`merge-multiple`), merges them via `lumen_harness merge-junit`
  (failing on any missing shard), and runs `status --check --tier heavy`, which
  requires every shard `1..n` to pass (`status.py` shard aggregation).
  #680 caches both cross-build outputs with an exact `gvisor-build-v1` key:
  hash the three build/fetch/zig scripts, the pack/unpack/verify script, and the two
  standalone modules. After apt installs the build tools, the single key step
  appends 16 SHA-256 hex digits over CMake's first version line and Ninja's
  version. Missing, failing, or empty version commands fail before publishing
  a key. Packer changes and tool-version changes therefore select new entries.
  The host AST test derives the paths loaded by the heredocs, rejects relative
  or harness-package imports anywhere in those inputs, and checks exact key
  coverage, including cache scripts derived from Heavy's pack/unpack/verify steps.
  Both new modules select Heavy and the native-reference workflow.
  Host tests pin re-export identity and run both heredocs without the package,
  checking generated targets, CMake registrations and every report field.
  Verified hits skip both cross-builds. Rejected entries (exit 1) warn with
  suite names, key and deletion command, then rebuild both suites; other exits
  fail the step. Both image targets always run after builds or verified unpack.
  Nightly always builds fresh; on a lookup hit shard 1 restores staging after
  building the images and runs read-only `verify` on both suites. Rejection
  fails with the suite, key and `gh cache delete <key>` fix, without unpacking
  or adding permissions. Existing entries stay until deleted or the key changes.
  Only shard 1 saves an absent key after building and
  packing both suites itself. Sources/zig still fetch and verify on every run.
  Heavy restores CI's Rust cache (`shared-key: ci`) without saving its own.
  `.github/workflows/cache-cleanup.yml` (#680, #681) uses `pull_request: closed`
  with a same-repository head guard; fork tokens cannot delete entries, which
  expire after 7 days, and repository policy blocks `pull_request_target`. It never checks out
  or executes PR-controlled content; only the PR number enters through `env`,
  and the shell rejects non-digits before any `gh` call. It deletes only that
  PR's `refs/pull/<number>/merge` cache entries; list failures fail the job, while
  delete races warn and continue. Cleanup processes up to ten pages of 100,
  reports distinct entries found and successful deletes, then re-lists and fails
  if entries remain. `tests/harness/test_ci_config.py` covers the cache inputs,
  wiring, real pack/unpack/verify, typed rejection diagnostics, image invalidation,
  cleanup shell and PR path selection.
- `tools/fetch-deps.sh` probes curl once, on the first download, and retries
  every error when supported, with legacy flags on older curl. All four
  downloads remain sha256-checked. Offline flag, fallback, cache, checksum,
  and failed-download tests: `tests/harness/test_fetch_deps.py`.
- `tools/fetch-zig.sh` (`make deps-zig`, #368): zig 0.15.2 into
  `build/deps/zig`, sha256-pinned per host, ziglang.org then two community
  mirrors, installed under `build/deps/zig.lock`; a C cross-compiler for
  host-built Linux test binaries only. `tools/build-libc-test.sh` (`make
  libc-test`, #369, after `tools/fetch-libc-test.sh`'s pinned checkout):
  libc-test's `src/functional` and `src/regression`, static and dynamic,
  with `zig cc -target x86_64-linux-musl` into `build/libc-test/`
  (`tests.txt`, `not-built.txt`). `tools/syscall-census.sh` (`m8`, `m9` or `m10`),
  `tools/census/workloads.sh` (#337), `tools/census/m9-workloads.sh`,
  `tools/census/local_server.py` (loopback HTTP/HTTPS + UDP DNS responder
  for `census.test`), `tools/census/m9_net_bench.c` and
  `.github/workflows/syscall-census.yml` (#451): unattended Docker/Podman strace
  census on pinned stock Alpine 3.21 x86-64 generating `tests/linux/m8-census.toml`
  and `tests/linux/m9-census.toml`. #580 adds `tools/census/m10-workloads.sh`,
  `m10_go.go` and `m10_node.cjs`: offline Go goroutines/HTTP, Cargo local
  proc-macro, Node JIT/libuv/HTTP/local npm and C++20 shared-library builds.
  The PR workflow matrix runs M9 and M10 independently; its M10 artifact
  supplies `tests/linux/m10-census.toml` after a successful Linux run. M10
  retains strace's `???() = ?` records in an `unidentified` table and report
  entry, without assigning a syscall number; M8/M9 parsing stays strict.
- `tools/mkrootfs-runtimes.sh` (#581), `tools/alpine-runtimes.{txt,lock}`:
  opt-in `make deps-runtimes rootfs-runtimes`, shared Alpine lock/fetch/stage,
  `tools/alpine-image-lib.sh` and ext4 helpers, producing
  `build/alpine-runtimes.ext4` (`lumen-runtimes`; `heavy.yml` always builds it
  with cached packages, while `ci.yml` never does). The lead resolves the lock on a networked host; no placeholder lock is shipped.
  `tools/runtimes/` holds small D1–D4 sources installed at `/opt/m10`:
  Go file proxy, Cargo vendor/proc-macro/build script, npm local tarball, C++20.
  `tools/runtime-sources.py` generates deterministic archives and verifies every
  source/artifact against `sources.lock`; its explicit `lock` command refreshes
  pins and discovers new sources after deliberate edits, excluding generated artifacts
  and build outputs. Check/stage/files refuse unknown files with cleanup or re-lock advice;
  Make reads the same explicit source list from the lock. Both APK locks are
  checked against the durable mirror; upload runtime APKs with
  `tools/mirror-alpine-packages.sh upload tools/alpine-runtimes.lock build/deps/alpine-runtimes`.
  Run `sh /opt/m10/run.sh go|rust|node|cpp` from a writable image/copy. `tools/runtime-feasibility.sh` and `runtime-measure.py`
  run fresh native Linux containers at 2/4 GiB with no external networking,
  recording monotonic wall time, kernel peak RSS (maximum over waited-for
  descendants, not aggregate), and sampled per-process VmPeak across the process
  tree (a lower bound),
  image size and the heavy job's 1200-second budget. `fits_native_budget` is
  evidence only, not a job failure; workload timeouts/setup failures fail the job
  and retain JSON rows and per-run logs. The timeout is configurable with
  `LUMEN_RUNTIME_TIMEOUT_SECONDS` (default 300 seconds: eight runs fit in 40 minutes plus setup).
  The matrix is prewritten with `not_run` rows before container setup, so interrupted
  runs retain rows for workloads that never start. Guest RAM and KVM/TCG
  timings remain unmeasured, not inferred from container results.
  `.github/workflows/runtime-feasibility.yml` uploads the measurements for the
  lead to post on #579. `tests/harness/test_rootfs_runtimes.py` uses tiny APK
  fixtures by default; `LUMEN_TEST_RUNTIME_IMAGE=1` requires the real downloaded
  closure and makes three full builds (one under umask 077), comparing them with
  each other and the first with `build/alpine-runtimes.ext4` in that workflow.
- `tools/ext4-image.sh`, `tools/mkrootfs.sh`, `tools/mkrootfs-dev.sh`,
  `tools/mkrootfs-gui.sh`, `tools/mkrootfs-gvisor.sh`, `tools/linux-m7/`,
  `tools/linux-m8/`, `tools/linux-m9/`: `tools/ext4-image.sh` (#530) is the
  shared deterministic ext4 image builder (`--check` for matched e2fsprogs
  discovery, bottom-up fixed-epoch mtimes, #248 `mke2fs` flags with optional
  `-N` inode count, `tools/ext4-signed-hash.sh` #308 signed directory hashes, `debugfs` inode
  uid/gid/ctime/atime normalization, `e2fsck -fn` with the #308 hint, and
  atomic rename) called by `tools/mkrootfs.sh` (`build/alpine-rootfs.ext4`),
  `tools/mkrootfs-gvisor.sh` (`build/alpine-gvisor.ext4`), and
  `tools/mkrootfs-dev.sh` (`make rootfs-dev`, #344), which builds
  `build/alpine-dev.ext4` from the minirootfs, `build/linux/*`, and the Alpine
  v3.21 closure of `gcc`, `g++`, `make`, `musl-dev`, `binutils`, `git`,
  `sqlite`, `vim`, plus M9's `curl`, `ca-certificates`, `python3`,
  `python3-dev`, `py3-setuptools`, `ruby` and `ruby-dev` (#452), resolved and
  unpacked by `tools/alpine-lock.py` (`tools/alpine-packages.{txt,lock}`),
  fetched by `tools/fetch-alpine-packages.sh` (`make deps-dev`) with durable
  GitHub release mirror `tools/mirror-alpine-packages.sh`
  (`alpine-apk-mirror`);
  #452 keeps one developer image; `alpine-lock.py ca-store` reproduces
  Alpine's CA bundle, absolute PEM links and new-style subject hashes,
  preserving configuration order and deduplicating fingerprints, while refusing
  subject-hash collisions and entries in `/usr/local/share/ca-certificates`.
  `stage` pins the certhash hook; no guest install scripts run. The build requires
  OpenSSL ≥ 3 (`LUMEN_OPENSSL`, Homebrew openssl@3, then PATH), and leaves
  fixture destinations in `/etc/ssl` and `/etc/apk/keys` for #453's `prepare_image`.
  `tests/harness/test_rootfs_dev.py` checks M9's runtime ELF closures,
  extension build files, exact trust-store layout and deterministic image rebuilds;
  `tools/mkrootfs-gui.sh` (`make deps-gui`, `make rootfs-gui`, `make run GUI=1`,
  #695) builds `build/alpine-gui.ext4` (`lumen-gui`, `FIXED_UUID`
  `4c756d65-6e2d-3132-8000-000000000001`) from the minirootfs,
  `tools/alpine-gui.{txt,lock}` (using `tools/alpine-lock.py`'s per-package file
  filter: `pkg:path,path` wanted syntax, 5th `paths=` lock field and third lock
  header line, listed regular-file-only extraction refusing symlinks/hardlinks
  and directories, skipped install scripts logged per script, and needed-whole
  refusal) and `/usr/local/bin/wl_probe`, checking `wl_probe` is static and
  `weston-simple-shm`'s transitive `DT_NEEDED` closure at build time via
  `lumen_harness.rootfs.check_transitive_dt_needed`; `lumen_harness` adds
  `require_gui_rootfs()` and `rootfs.copy_gui_rootfs()`;
  `mkrootfs-gui-apps.sh` (#698, `deps-gui-apps`/`rootfs-gui-apps`) builds
  `alpine-gui-apps.ext4` with UUID `4c756d65-6e2d-3132-8000-000000000002`.
  `tools/alpine-gui-apps.{txt,lock}` pins the closure; `tools/gen-gtk-caches.sh`
  generates the committed `tools/gui-apps-caches/`. It verifies/copies them through `alpine-lock.py gui-apps-caches`,
  handles the twelve pinned install-script cases, and checks foot/GTK ELF
  closures. `require_gui_apps_rootfs` selects that heavy image; heavy.yml
  builds it on shard 4 and checks/caches its APK closure. Cache checks and
  corruption tests live in `tests/harness/test_rootfs_gui_apps.py`. The ci.yml
  host job also fetches/caches the APKs and checks their mirror for the PR-tier
  install-script and case-collision tests.
  `tests/harness/test_rootfs_gui.py` covers the file filter, transitive
  `DT_NEEDED` resolution, plumbing, `wl_probe` case table parity, and both
  fixture and built-image determinism tests;
  `lumen_harness.rootfs.resolve_soname` confines library lookup to the guest;
  `tools/linux-m7/` `#![no_std]` dynamic musl test binaries (`m7_test`, its modes
  for #255's exit scenarios, and `libm7.so`;
  `m7_vfs`, #254's exit scenarios' program: `posix`, `locks`, `keep` (a
  tree left for fsck), and `lock-hold`/`lock-probe`, two processes at once,
  every check a raw syscall by number); `tools/linux-m8/` (#371): M8's
  test programs, built the same way into `build/linux/` and staged in both
  images, sharing `common.rs` (the raw `syscall`, `say!`, argv, `Fail`,
  #640 `wait` and `child_end`):
  `m8_post_m10` (#640, static `Makefile` target) registers the
  `post-m10-small-syscalls` and `post-m10-image` modes in `post_m10.rs`:
  raw ABI/error ordering, clock/accounting brackets, fork/exec membarrier
  registration, and inclusive close_range/CLOEXEC/CLONE_FILES checks, booted
  on two CPUs by `test_linux_proc::test_post_m10_small_syscalls`;
  `m8_proc` (`fork-wait`, plus submodules `exec.rs` (#381; #656 checks
  renamed-fd identities and unlinked-fd ` (deleted)` identities with reopened
  ELF bytes, including a CLOEXEC source descriptor), `signals.rs`
  (#384, #599: `ucontext-recovery` covering `SIGSEGV` ucontext recovery,
  `#AC`, x87 `#MF`, SSE `#XM`, `ITIMER_VIRTUAL`/`ITIMER_PROF`),
  `signal_waits.rs` (#385), `futex.rs` (#383, #390), `threads.rs`
  (#382, #390), `sessions.rs` (#387), `timers.rs` (#392), `small.rs`
  (#391); and `posix-shm`/`posix-shm-fail`, its inline `posix_shm`:
  `shm_open` and named semaphores on `/dev/shm`, #433), `m8_io` (`console-poll`, #374, #389; `pipes`, #386), `m8_vm`
  (`shootdown`, #390), `m8_pty` (PTY integration checks, #388;
  `ptyrun-relay`/`ptyrun-child`, the relay's backpressure, partial writes
  and `SIGWINCH`, #437), and
  `ptyrun` (D3's PTY runner: `--script <file> -- <program>` scripted PTY
  master and interactive console-to-PTY relay forwarding `SIGWINCH`, #395, #437);
  `tools/linux-m9/` (#471; #483/#481 move the shared `Socket` wrapper (with
  `local_port`, `listen`, `accept4`, `shutdown`, `poll`), `Sa`, `Iovec`/`Msghdr`,
  `loopback`, `checksum`, `install_handler`/`restore_default` over `m9_sigreturn`,
  and socket/poll/signal constants into `common.rs`): M9's test programs, built
  the same way into `build/linux/` and staged in both images, sharing `common.rs`
  (the raw `syscall`, `say!`, argv, `Fail`, `run_checks`, `Socket`, `Sa`,
  syscall/errno/socket constants, and the sigreturn trampoline): `m9_net` (C6
  #483 `icmp` for ping identifiers, raw echo headers, ICMPv6 options,
  `IPV6_UNICAST_HOPS` 0, IPv4/IPv6 `getpeername` port retention, `recvmsg`
  `MSG_TRUNC`, peek and disconnect; C4 #481 `tcp`, `tcp-echo-lo` and
  `tcp-echo <host> <port>` for loopback/wildcard/dual-stack echo, `listen(7)`
  queueing 8 with a 9th waiting, refusal, non-blocking connect states, `poll`
  masks, resets and negative `SO_LINGER` graceful EOF, `AF_UNSPEC`
  disconnect/reconnect on established sockets and listeners, half-close,
  `SIGPIPE`, and remote echo over `eth0`; C8 #485 `stress` for 500 sequential
  loopback TCP connections, 25 bursts of 8 each over IPv4 (backlog 7) and IPv6
  (backlog 16) across all CPUs, and
  loopback throughput measurement), `m9_unix` (C1
  #478: `c1` and `c1-blocked` checks for stream/datagram/seqpacket over
  `socketpair`, `/tmp`/ext4 paths, abstract/autobind, `unlink` while bound,
  `SO_PEERCRED`, stale-node `ECONNREFUSED`, shutdown/EOF/`SIGPIPE`,
  `FIONREAD`, zero-length read/recv and reset ordering, explicit datagram
  destinations, and `ps`-confirmed blocked `connect`; synchronous checks
  use nonblocking I/O and reap the credential child before accepting so
  failures report a reason),
  `m9_io` (B5 #476: epoll LT/ET/one-shot, nested and fork waits confirmed
  blocked through ps before writes, timeout floors and normal/interrupted
  pwait mask restoration; C8 #485: mixed TCP socket/eventfd/timerfd epoll
  check and `epoll-stress` for 4 processes x 1000 pipe/eventfd descriptors
  across all CPUs), `m9_proc` (C7 small syscalls and B3 rlimits; #649
  pins sendfile into a pipe holding a 100-byte prefix to 15 free slots,
  61440 bytes, with offset and payload checks in `test_m9_small_syscalls`)
  and `dnsd` (C3 #480: loopback UDP
  DNS responder on `127.0.0.1:53` answering A/AAAA for one CLI name, NOERROR
  NODATA for other types, NXDOMAIN for other names, modeled on
  `local_server.py`'s `dns_reply`; `m9_net udp` checks IPv4/IPv6 boundaries,
  dual-stack v4-mapped sources, `MSG_PEEK`/`MSG_TRUNC`/`FIONREAD`, connected
  filtering and `AF_UNSPEC` disconnect with auto-bound port release,
  65507/65487/1472 and `SO_SNDBUF` `EMSGSIZE`, ephemeral ports, non-blocking
  `recvmsg`/`poll`, and child send-then-exit delivery).
- `tools/linux-m11/` (#652, #653, #654, #656, #657, #658): M11 test probes staged in
  `alpine-rootfs.ext4` and `alpine-dev.ext4`: `m11_winch` (Rust, built with
  `$(MUSL_EXE)`) prints `W <n> <rows> <cols>` for foreground SIGWINCH/PTY
  resize. The static musl C probes use `zig cc`: `m11_cred` checks credentials,
  capabilities, set-ID and namespace access, with daemonized `ready PID`
  targets; `m11_escape` checks sandbox mount restrictions, mountinfo,
  option strings, pathname/fd escape attempts, inherited-fd and foreign
  mount-listing denials, and read-only writes. Nodev enforcement is a ktest;
  the noexec-root scenario runs `m11_cred`;
  `m11_xray` (`-pthread`) exercises 1000 `getppid`, 64 anon faults, 32 child
  CoW faults, and a futex wait/wake handshake for X-ray's Linux workload
  scenario. `m11_net` checks peer policy and abstract socket isolation;
  `m11_mem` coordinates budget members and a larger outsider; `m11_undo` (#658)
  parks across live `undo` holding a pre-snapshot file, a post-snapshot file,
  and a post-snapshot directory open/mapped/cwd, verifying pre-snapshot bytes
  on refresh, `ESTALE`/`SIGBUS` on the stale file, and `ENOENT`/`ESTALE` on
  the stale cwd/dirfd. `test_sandbox.py` drives the credential, escape, net,
  and mem probes, and `test_fs.py` drives `m11_undo`.
- `tools/linux-m12/vdso_probe.c` (#718): resolves both hashes and aliases,
  counts all six clocks and libc wrappers, checks clock/CPU behavior across
  migration and syscall fallback. `test_linux_proc.py` drives the probe,
  forced TSC warp and dynamic Alpine date.
- `tools/linux-m12/wl_probe.c` (#695): static musl C Wayland wire-protocol
  probe built with `zig cc` (`build/gui/wl_probe`, outside `build/linux` so the
  other images don't pick it up) and staged at `/usr/local/bin/wl_probe` in
  `build/alpine-gui.ext4`. Speaks the Wayland core and xdg-shell wire protocols
  directly (no libwayland) over `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`, with
  `paint` (64x48 XRGB8888 four-quadrant toplevel plus `SIGUSR1` top-left
  quadrant damage commit), `seat` (#697: paints and prints `wl_seat` keyboard
  and pointer events), `frames N` (waits for frame callback and
  `wl_buffer.release`), and `bad <case>` (all 19 wave-1/W2 protocol-error and
  remap cases), plus W4's `sub`, `bad cycle`, and `bad subsurfaces` (#698).
- `tests/scenarios/`: QEMU tests. #725 `test_blk.py` covers NVMe persistence,
  read-only roots and stores, reboot and shutdown. `test_net.py` (M9 networking,
  sockets, `AF_UNIX`, UDP, ICMP and stress; B0 skeleton #471, B2
  `test_virtio_net_frames` #473, B4/C3 `test_dhcp_dns_and_loopback` #475/#480,
  C1 `test_af_unix_and_scm_rights` #478, C3 `test_udp_datagrams_over_loopback`
  #480, C4 `test_ipv4_and_ipv6_tcp_echo` #481, C6 `test_ping_over_loopback`
  #483, C8 `test_connection_and_epoll_stress` #485; waits for restricted DHCP
  through `wait_restricted_dhcp_lease`, #526),
  `test_linux_user.py` (M6/M7 ring-3
  entry, faults, ABI, busybox and `dlopen`), `test_linux_proc.py`
  (processes, `fork`/`exec`/shebangs, signals/`sigaltstack`, signal waits,
  `futex`/nanosleep, pthreads, sessions/groups, interval/POSIX timers, small
  syscalls, MT stress, POSIX shared memory and semaphores on `/dev/shm`
  #433, `test_sigsegv_ucontext_recovery` #599), `test_linux_io.py` (`poll`/`select` on console,
  pipes/FIFOs, PTY termios/job control, `ash -i` console job control,
  `ptyrun`'s console relay, #437; epoll and pwait, #476;
  `test_inotify_watch`, #601),
  `test_linux_vm.py` (cross-CPU `munmap`/`mprotect` TLB shootdowns;
  `test_page_cache_reclaim_under_memory_pressure` runs on heavy shard 1 only
  (`_RECLAIM_HEAVY_SHARD`; other shards skip before image setup; unsharded local runs run it);
  #678),
  `test_mm_scale.py` (#583, M10 heavy measurement spike): isolated 2/4 GiB
  q35 guests, allocator reservation sizes/heap snapshots, census and 4/8/32 GiB
  sparse reservations, VMA fault scaling, 1/4-CPU mprotect, non-sparse ext4
  reads beyond RAM, and 1 GiB populated fork/exec. `tools/linux-m10/mm_scale.c`
  owns the guest probes, built offline with pinned Zig and injected only into
  per-test images (not the developer image), removed after QEMU closes. Sparse
  probe IDs are sparse_census/sparse_4g/sparse_8g/sparse_32g. Persistent JSONL in
  `build/test-results/mm-scale/` is uploaded by heavy results even on green runs;
  stdout is captured and the per-test artifact copy survives only failures.
  `tools/harness/lumen_harness/mm_scale.py` and `tests/harness/test_mm_scale.py`
  own transcript verdicts: crashes, unexpected signals, malformed/incomplete
  runs fail after recording outcomes, including sparse reservation ENOMEM. Only
  cache/fork SIGKILL backed by a kernel OOM log records partial capacity results;
  printed row failures still fail. Only heavy shard 2 runs these cases (or all
  cases when LUMEN_GVISOR_SHARD is unset). Allocator metadata uses bitmap
  covered span (including storage rounding), not guest RAM. VMA counts are
  intended counts assuming no merging. Unavailable counters are explicit;
  aggregate costs are not isolated costs.

  `test_alpine.py` (Alpine minirootfs coreutils plus M8's D1 `ash` #393,
  D2 `gcc`/`g++`/`make` #394, D3 `git`/`sqlite3` and `vim` over `ptyrun`
  #395 gates, M9's D1 `apk`/`curl` HTTPS gate #487, D2 `python3`
  `asyncio`/`sqlite3`/setuptools C-extension gate #488 and D3 `ruby`/`gem`
  gate #489, with M8 D2/D3 and M9 D2/D3 helpers `_ash_script_lines`,
  `_SH_PREAMBLE` (incl. `require_in_log`), `_record_a3_footprint`, and
  `_assert_persisted_elf_so`, plus shared `stage_guest_files`/`dump_regular`
  (`rootfs.py`) and `assert_frame_floor` (`shell.py`), and #355's allocation
  check on both images, no leaked blocks), `test_conformance.py` (both suites
  boot through `boot_with_virtio_rng`, #560: M8 D4 musl `libc-test` core against
  `tests/conformance/libc-test-xfail.txt`, #396; M9 D4 `@pytest.mark.heavy`
  `test_gvisor_socket_suite` against `gvisor-native.txt` and
  `gvisor-xfail.txt`, #490), `test_runtimes.py` (M10 heavy-tier runtime gates
  on 2 GiB guests from `build/alpine-runtimes.ext4`, work directories on ext4,
  floors and outcomes only, with autouse `_runtime_shard_gate` /
  `_RUNTIME_SHARDS` pinning D1–D4 across the 4 heavy shards so after
  `merge-junit`, `junit_results` (which ignores `<skipped/>`) sees exactly one
  result per test; shared helpers `_require_runtime_rootfs`, `_runtime_guest`,
  `_run_driver`, `_record_runtime_metrics`, `_shutdown_and_fsck`, and
  `_preserve_runtime_logs` (D1–D4)
  plus `_assert_x86_64_elf` (D1, D2, D4); feature rows in `tests/features/runtimes.toml`:
  D2 `test_rustc_tiny_smoke` and `test_rustc_cargo_with_proc_macro` #604
  checking the pinned `rustc 1.83.0` version, one-file compilation, `/opt/m10/run.sh rust`,
  and a fresh offline locked build of the pinned workspace reporting proc-macro,
  vendor, build-script and thread results; ext4 cache/temp/target directories,
  shared metrics, the frame floor, log artifacts, `e2fsck` and persisted ELF checks;
  D1 `test_go_run_smoke` and `test_go_build_goroutines_and_http` #603 use
  those shared helpers for pinned Go 1.23.9 version/run/test/build and #581's
  unchanged `/opt/m10/run.sh go` with its `file://` GOPROXY fixture and an
  assertion on its saved `census.local/workload` test success line; D1's extra
  program supplies printed WaitGroup/channel fanout and HTTP results and checks
  NumCPU/GOMAXPROCS against guest SMP from Lumen's affinity mask; frame floors,
  flat elapsed-time/version metrics, log artifacts and persisted report/ELF
  checks after sync/e2fsck; sources, home and all caches live on ext4 in
  `/work-go`, with per-step and driver watchdogs budgeted for shard 1.
  D3 `test_node_eval_smoke` and `test_node_v8_jit_libuv_http_and_npm` #605
  running `node --version`/`node -e`, `/opt/m10/run.sh node`, and a staged
  offline `npm install --install-links` (verified `Type: directory`) + `npm test
  --offline` exercising deterministic V8 optimizing JIT, WebAssembly linear
  memory (OOB `RuntimeError` before and after `memory.grow(1)` together with
  >= 8 GiB `VmSize` delta and `PROT_NONE` guard-region floors in trap-handler
  mode showing the `SIGSEGV -> trap handler -> RuntimeError` path; recording
  `/proc/self/statm`, `/proc/self/status` `VmPTE`, and largest `PROT_NONE` VMA
  in `/proc/self/maps` before/after), `fs/promises`, libuv timer floor,
  `fs.watch` (no event before the write; a change event on `watched.txt` after
  it; Linux libuv: inotify), `worker_threads`, and loopback HTTP with `e2fsck`,
  log artifact capture, and persisted file checks;
  D4 `test_cpp20_multifile_build` #606 running `/opt/m10/run.sh cpp` plus a
  parallel `make -j2` multi-file C++20 build exercising `<thread>`,
  `<filesystem>`, `std::format`, concepts, and cross-`.so` exception unwinding
  with `e2fsck` and persisted ELF checks), and `test_smp.py` (MT stress, #390; #724: caps, invalid values at
  10 CPUs, first-occurrence precedence, no-memory holes with trace/perf and
  shell counts, and 32 CPUs on heavy shard 2).
  `tests/harness/`: harness self-tests (incl. `test_crash.py` (#492),
  `test_rng.py` (#496), `test_rootfs.py`,
  `test_rootfs_dev.py`, `test_rootfs_gui.py` (#695), `test_libctest.py`,
  `test_syscalls.py`, `test_census_dns.py`, `test_ci_config.py`),
  and `test_scenario_typing.py`, a lint: a raw key in a scenario needs
  `# unconfirmed: <why>`, and lumen_harness types raw only where it
  implements it; `test_thread_names.py`, a lint: every thread name written
  as a literal at a call naming a thread in kernel/src fits in a
  `ThreadName` (15 bytes, #276), failing on a name argument it can't read
  and on a function taking a `ThreadName` it doesn't list.
  `tests/features/*.toml`: feature → test map (the CI feature gate and STATUS.md).

- `tests/scenarios/test_agent.py` (#660, M11 C1):
  `test_audit_survives_undo_and_detects_tamper` obtains real refused-connect
  records, checks trusted heads across snapshot undo/reboot, flips a payload
  byte in its private store between boots, and checks the first bad sequence.
  `test_ktest.py::check_audit_log_lines` pins the one-shot recovery/refusal
  diagnostics; its VFS catalogue includes the audit-induced Device trips, and
  the expanded combined ktest suite uses a 384 MiB guest (#660).
  `tests/features/agent.toml` owns C1's host, ktest, and scenario gates (C2 adds
  its own rows).

- M11 C2 (#661): `kernel/src/linux/process/agent.rs` owns the `agent` shell
  command, one active background session, UID-wide teardown of `setsid`
  descendants (`process::signal_uid`, sharing `ProcTable::signal_matching` with
  `signal_session` over a pre-reserved `notified` buffer), escaped/prefixed
  output drain (`lumen_shell::agent::OutputLines`), socket-backed
  `AgentControl` fd 3 (per-thread replies and `poll`/`fionread`, `MSG_PEEK`
  `EOPNOTSUPP`, dead-owner pruning), bounded NDJSON requests, two-phase durable
  step snapshots, peer-confirmed console grants (`wait_killable`, typed
  `NetPolicy::with` superset widening), and session-scoped whole-volume undo.
  `linux/sandbox.rs::launch_agent` reuses `setup_mounts`, `uid_in_use` and
  `load_initial`, refuses while any earlier agent UID is live, validates
  `/etc/lumen-agent.env` via `check_env_metadata` and
  `lumen_shell::agent::parse_env`, gives sessions the shared group
  `AGENT_GID` (`agent_creds`; plain `sandbox` refuses it, `sandbox_creds`)
  and prepares `/srv/agent` with `prepare_agent_workspace` (#676), keeps `dumpable` at 0, creates a session without a controlling tty
  and installs CLOEXEC fd 3 after loading node.
  `Stdio::agent` gives it only null stdin and an output pipe.
  `crates/lumen-shell/src/agent.rs` owns the dependency-free protocol parser,
  exact routable IPv4 peers and `decimal`, `parse_env`, tool validation, prompt
  text, `OutputLines` escaping/splitting, `select_undo`, and the two-phase
  `Steps` counter (`begin`/`commit`/`fail`; kernel snapshot-before-audit
  ordering is pinned by `agent_step_reply_follows_snapshot`); its host tests
  exercise parser bounds, env validation, output splitting, undo selection,
  failures and the 60-step limit. Adjacent kernel tests cover framing/split-4K/
  overlong `send`/`MSG_PEEK`/dead-owner recovery (preserving in-flight busy
  owners), real snapshots, refused snapshots, concurrent requests with
  per-thread `poll`/`fionread`, exec/procfs, terminal isolation, grant allow/
  multi-grant widening, killable grant interruption (stop/exit/release vs
  non-fatal kick), real `setsid` descendant teardown, one-active-agent gate,
  `active` clearing after started `done`/exit, env-file metadata checks,
  reserved agent-gid refusal (`sandbox_creds_reserves_agent_gid`), and
  shared-group workspace collaboration across sessions on ext4
  (`sandbox_agent_workspace_shared_group_allows_later_session_writes`, #676).
- `tools/lumen-agent/` (#661, #676) holds the SDK-based `agent.mjs` (sets umask
  002 at startup (#676), `read_file` capped at a single 64 KiB read and 16384
  result characters, stripping `ANTHROPIC_*` from `run` child environments,
  answering unknown tools locally without a step, default model
  `claude-sonnet-5-5`), `sdk.lock`, verified registry/mirror fetch (`fetch.py`,
  `make deps-agent`) and deterministic runtime-closure image staging
  (`mkrootfs.sh`, `make rootfs-agent`).
  The image installs `/usr/lib/lumen-agent` read-only and stages `/srv/agent`.
  `tools/harness/lumen_harness/mock_claude.py` owns the four-step Messages script;
  `netfix.py` supplies additional named handler-backed HTTPS ports and an IP SAN.
  `tests/harness/test_mock_claude.py` exercises that service through IP-verified
  TLS and rejects missing/incorrect tool results, wrong model/stream/tools/ids,
  and non-dict results. `test_agent_sdk.py` checks archive extraction,
  traversal/link/dependency/identity rejection, cache SHA-256 validation, and
  offline mirror fallback/error paths; `test_agent_program.py` drives the real
  JS loop with an SDK test double and confirms a refused step cannot execute
  its write tool, `run` children see no `ANTHROPIC_*` env vars, unknown tools
  skip `step`, `request_grant` forwards the reply, large-file/`/dev/zero` reads
  return bounded UTF-8 results, and startup umask 002 applies regardless of
  whether `write_file` or `run` runs first (#676).
  `tests/scenarios/test_agent.py` adds
  `test_userspace_agent_undo_and_capability_denial` (placed on heavy shard 4;
  ~20.4-minute worst-case watchdog sum), registered as the `agent-heavy` gate
  in `tests/features/agent.toml` alongside the C2 host, ktest and harness rows.
  `.github/workflows/heavy.yml` caches the SDK and builds the agent image on
  shard 4; `tests/harness/test_ci_config.py` covers its input filters, build
  ordering and the scenario's missing-image failure on Linux CI (#661).

### PCI passthrough at boot (#733, X2)

- `crates/lumen-vfio/src/lib.rs` owns `Selection`, `VALIDATED`, memory size
  parsing, capability and BAR checks, and `Release` over `Function`.
  `config.rs` filters config bytes and BAR sizing through `ConfigFilter`.
  `irq.rs` validates VFIO sizes and prepares atomic IRQ binding changes.
- `kernel/src/main.rs` calls `pci::passthrough::init` before native probes.
  `pci/mod.rs` owns `claim_passthrough`, checked ECAM writes and the
  `Binding::Passthrough` column. `drivers.rs` skips those functions.
  `pci/passthrough.rs` checks the boot map, implements hardware reset,
  reserves permanent MSI vectors and tracks groups, quarantine and the
  shared block. `mm/dma.rs` owns the quarter-RAM cap and independent
  `DmaOwner::Passthrough` slot.
- `crates/lumen-vfs/src/procfs.rs` names the fixed inodes. Kernel
  `vfs/procfs.rs` and `shell/commands.rs` share the hardware report for
  `/proc/lumen/passthrough` and `passthrough`.
- `tools/harness/lumen_harness/qemu.py` owns the fixed-slot NVMe, seeded
  disk, digest and root guard. `tests/conftest.py` adds the boot option.
  `tests/harness/test_qemu.py` checks construction and
  `tests/scenarios/test_pci.py` compares the two disk addresses with QMP.
- For #733, `lumen_vfio::InspectionError` separates read-only policy
  refusals from hardware failures. `Hardware::prepare` verifies the BAR
  snapshot and capabilities across Bus Master disable. `pci/msix.rs`
  shares checked MSI-X table access between native drivers and reporting.
- For #733, `lumen_vfio::Command` checks COMMAND samples and
  `InterruptCaps` bounds MSI and MSI-X within conventional config space.
  `SetIrqs::prepare` checks payload bytes before active bindings.
  `pci::sample_ecam` supports reporting without ECAM, and
  `mm::dma::passthrough_block` is the checked boot allocation entry point.

### LKL on Lumen (#732, X1)

- `tools/lkl.lock` and `tools/lkl/lock.py` pin the upstream Git archive,
  builder, build inputs and release checksum. The script derives the
  `lkl-<sha256>` tag from `[inputs]`, checks the inputs, runs Docker,
  fetches the asset and stages the binaries.
- `tools/lkl/0001-vfio-pci-no-IOMMU-path.patch` (GPL-2.0, text alongside)
  owns pre-boot VFIO setup, DMA translation and failure handling, the INTx
  decision, PCI KUnit cases and the NVMe test options in the LKL tree.
  `config.fragment` selects the no-MMU kernel and `kunit.c` runs its PCI suite.
- `tools/lkl/build.sh`, `relink.sh` and `bundle.sh` build, statically link
  and package the six programs, sources, notices and relink kit.
  `.github/workflows/lkl.yml` runs the scenarios on the artifact and
  publishes new input tags on main. `Makefile` exposes `deps-lkl`,
  `lkl-build` and `rootfs-lkl`. `tools/rootfs-lkl.sh` builds the Alpine image.
- `tests/harness/test_lkl_lock.py` checks the pin, download and bundle offline.
  `tests/scenarios/test_lkl.py` runs boot, a fresh ext4 disk and the DMA
  KUnit suite on per-test image copies. `tests/features/lkl.toml` lists the exits.
- For #732, `tools/alpine-image-lib.sh` shares minirootfs preparation with
  `tools/rootfs-lkl.sh`. `tools/lkl/lock.py` refreshes input hashes and writes
  the verified tag and digest to `/opt/lkl/RELEASE`. Both scenarios check
  that marker and all executables before boot. The scenario shards in
  `.github/workflows/ci.yml` build locally only for an unpublished release.
- The #732 release job sets `LUMEN_LKL_REQUIRED=1` for both guest scenarios.
  `tests/scenarios/test_lkl.py` fails on missing or stale inputs in that job
  and skips them for optional runs. `tests/harness/test_lkl_lock.py` exercises
  both modes, the fetch CLI and source archive checks offline.
- For #744 (T0), `tools/lkl/config.fragment` selects built-in Ethernet,
  Intel igb and packet sockets with their prerequisites. `build.sh` checks
  each setting in the merged `.config`. In `tests/harness/test_lkl_lock.py`,
  `test_lkl_network_config` checks the network and PCI settings in a fixture
  and in the pinned archive's `source/kernel.config` when present. The LKL
  release job requires the archive.
- For #746 (T2a), `crates/lumen-vfio/src/lib.rs` lists QEMU NVMe and igb
  in `VALIDATED`. In `tools/harness/lumen_harness/qemu.py`, `net_model="igb"`
  selects slot 3 and `lumen.passthrough=0000:00:03.0@8086:10c9` on restricted
  user networking. `tests/harness/test_qemu.py::test_igb_passthrough_args`
  checks placement, services and exclusions. `test_igb_model_replacement`
  checks that only the selected model controls NIC passthrough.
  `test_igb_options_memory` checks the 1 GiB default and explicit overrides.
- The fifth program, `tools/lkl/net.c` (`lkl-net -n noiommu0@0000:00:03.0`),
  moves frames between LKL's packet socket and Lumen's TAP. Its `--selftest`
  scripts startup, forwarding and shutdown. The pinned patch reports VFIO
  live bindings, interrupt thread and teardown failures, and the first
  igb interrupt on each queue.
  `tests/scenarios/test_lkl.py::test_igb_passthrough_network` checks Lumen's
  lease, a host file digest, RX and TX interrupts and orderly release.
- For #746 (T2b), `lkl-net` checks the IRQ bindings before and after
  closing TAP, the packet socket and both stop fds. Before halt it selects
  its own group and BDF from `/proc/lumen/passthrough`, requires exactly
  one matching record with `state=open` and `block=held` and prints only
  that record. A failed check or print fails the orderly stop. Both igb
  scenarios compare the record with the live sample.
  `test_igb_passthrough_network_kill_and_reuse`
  checks detach, FLR and worker exit after SIGKILL, then a new TAP
  generation, lease, download and both queue interrupts in the same boot.
  `crates/lumen-vfio/src/irq.rs` tests masking all ten entries before programming.
  `kernel/src/pci/msix.rs` tests counting unmasked entries 8 and 9 beyond
  the eight vectors visible to the guest.

- For WF0 (#754), `tools/lkl/pump.c` and `pump.h` share packet setup, TAP
  readiness, frame checks, workers and teardown. `net.c` keeps igb discovery,
  MSI-X and post-close checks. Its `--positional` control exercises the VFIO
  patch's BAR fallback. The separate `--fail-pread` and `--fail-pwrite`
  controls check the error latch. `kernel/src/vfs/vfio.rs` counts successful
  BAR mappings since group open in `kernel/src/pci/passthrough.rs` (`user_maps`).
- The sixth program, `lkl-wifi`, uses `tools/lkl/wifi.c` for hwsim, the event
  queue, command acknowledgments, first failure and TAP lifetime.
  `wifi-hooks.h` declares the hooks used by the patched upstream sources.
  `wifi.h` defines the interface with `wifi-wpa.c`
  (AP, station and one supplicant loop), `wifi-shim.c` (socket map and poll)
  and `wifi-ap.c` (DHCP, HTTP and packet captures). `kernel/src/net/stack/tap.rs`
  masks its MAC in both reports, including after detach.
- `tools/lkl/wpa.config` and `wpa.patch` configure the in-memory PSK fixture.
  Only hwsim disarms AP inactivity timers at station creation and association.
  Only the hwsim boot in `wifi.c` changes mac80211's beacon and probe settings.
  The release bundles pinned supplicant and libnl sources, separate archives
  and a wrapped partial link. `test_lkl_wifi_config` checks the staged kernel
  config and symbols in the LKL workflow, where the release is staged (the
  PR feature gate counts only the release-independent tests). Host fixtures check the fragment and symbol rules
  offline. The Wi-Fi scenarios in `tests/scenarios/test_lkl.py` check
  association, leases, rekey and reuse. They require a stable link through
  transfers and both rekeys, then a fresh TAP generation after deliberate
  loss or SIGKILL. `test_wifi_interrupt` checks SIGTERM reporting and TAP
  release after a live transfer. `test_igb_positional_io` repeats the igb transfer with
  unmapped BARs.

### Mixed MSI-X pages (#755, WF1)

- `crates/lumen-vfio/src/lib.rs` owns the provisional AX211 model in
  `VALIDATED` and checks its identity, single BAR and real MSI-X layout.
  NVMe and igb keep dedicated pages. `abi.rs` owns region flags, mapping
  errors and `bar_access` for exact shadow extents and live CSR windows.
  `crates/lumen-pci/src/msix.rs` decodes BIRs, offsets and real lengths.
- `kernel/src/pci/mod.rs` returns the inspection snapshot from
  `claim_passthrough`. In `pci/passthrough.rs`, `Hardware::prepare` checks
  layout across DMA stop and rechecks identity for mixed models. After
  the PCI locks drop, `select` calls `publish`, which saves the mixed
  summary from `record` in `INSPECTED` and warns only on refusal.
  `shell_report` prints those lines before the live procfs report.
- `prepare_shadow` clears both page-rounded spans each session.
  `check_transfer` checks every BAR target before validating the user
  buffer, so protected gaps take precedence. `window::BarWindow` routes
  positional I/O to the locked shadow or a single volatile hardware access.
  `vfs/vfio.rs` checks `admit_bar_map` before registration and
  `Hardware::page` repeats the mixed BAR refusal at lookup.
- `lumen-vfio` tests `ax211_requires_exact_layout`, `mixed_msix_ranges`
  and `validated_live_windows_avoid_msix_extents`. Ktests cover preflight
  (`mixed_msix_claim`), warnings and shell output (`mixed_msix_record`),
  positional access (`mixed_msix_io`) and mapping (`mixed_bar_mmap`).
  `tests/features/dev.toml` also lists dedicated-layout regressions.

### Diskless Wi-Fi image and input cleanup (#756, WF2)

- `kernel/src/linux/modules.rs` keeps raw `bootfs:` tags out of legacy
  module lookup, parses tags into `BootFile` records and checks reserved
  memory ranges. VFS init calls `warn_unusable_legacy` once to report skipped
  untagged modules. `kernel/src/vfs/bootfs.rs` checks the set for duplicates
  and reads immutable slices by offset. Only a valid, nonempty set gets
  a mountpoint in `devfs.rs` and a mount in `vfs/mod.rs`.
  The ktest check in `page_cache.rs` rejects reserved frames.
- `crates/lumen-tty/src/input.rs` scrubs queued input before removal.
  In `kernel/src/`, `tty.rs` clears staged keys. `ConsoleSession` marks
  its VT private via `vt::set_private` until teardown restores defaults.
  `keyboard.rs` redacts the `input::KEYS` history copy on the shown VT
  for the whole session, including echoed input. `shell/sysinfo.rs` labels
  these events in `kbd events`. VT queues keep real keys. Kernel shells,
  the desktop and its terminal windows retain full history.
- `kernel/src/vfs/vfio.rs` drops the retired container after unlocking the
  group. `kernel/src/pci/passthrough.rs` wipes held DMA memory before
  returning it to the pool and retains quarantined runs.
- `make deps-wifi-fw` runs `tools/fetch-wifi-fw.sh` and `tools/wifi_fw.py`
  with `tools/wifi-fw.lock`. `make iso-wifi` stages the release with
  `tools/lkl/lock.py` and builds the two entries with `tools/mkiso.sh`.
  The packer also accepts individual test modules from `tests/conftest.py`.
  `tests/harness/test_wifi_image.py` exercises local fixtures. The LKL
  workflow's `scenarios` job requires `test_lkl::test_wifi_boot_modules`
  with the verified release on both candidate and published tags.

### Held PCI probe and Wi-Fi console (#757, WF3)

- `tools/lkl/0001-vfio-pci-no-IOMMU-path.patch` adds the opt-in PCI
  override, iwlwifi status callbacks and restart and reset guards.
  `wifi-probe.c` discovers the held device, checks the manifest and both
  firmware files, stages and reads them back, binds and checks MVM, ALIVE,
  PNVM, rfkill and IRQs. It filters complete printk lines for verbose
  scans and checks the driver link and passthrough state before halt,
  even after driver release. A device fault interrupts mid-scan paging.
  After halt the owner pages through diagnostics even on failure. Cancelling
  leaves the skipped count, first failure and unbind result visible.
  `test_wifi_probe_pins` checks the loader against the ISO inputs.
  `test_wifi_firmware_order` uses igb and the Linux test firmware loader
  with dummy boot modules and injects resets both as the first fault
  and after a prior failure. `wifi.c` reports the first device fault once
  independently of the first failure.
- `kernel/src/tty.rs` handles console `TIOCGDEV` including `/dev/tty`
  (`console_device_number`). `keyboard.rs` encodes Ctrl+backslash as
  0x1c for tty VQUIT. The kernel shell ignores it. The echoed name and
  echo-off passphrase share session privacy.
  `tools/lkl/wifi-console.c` checks the foreground VT, restores termios,
  audits disposable fixture credentials and polls the HTTP socket with
  owner notifications and commands. `wifi-wpa.c` ranks raw scan results,
  pins the PSK BSS, derives the key and observes authorization and failure.
- `test_wifi_prompt` checks scan pages, selection, live echo restoration,
  cancellation, command rejection and privacy, including matching and
  different IDs in the disk audit control.
  `test_wifi_dhcp` checks digest rejection and `test_wifi_kill_and_reuse`
  exercises both kill paths and clean quits before association and at
  both prompts.
  These scenarios use the pinned LKL release. AX211 runs follow A0–A4
  in `docs/USING.md` outside CI.

### VFIO no-IOMMU descriptions and interrupts (#735, X3b)

- `crates/lumen-vfio/src/abi.rs` owns the fixed ioctl prefixes, PCI region
  offsets, MMIO bounds and MSI-X shadow layout. `irq.rs` validates the
  payload length and verifies MSI-X updates and rollback using the checked
  table in `kernel/src/pci/msix.rs`.
- `kernel/src/vfs/devfs.rs` publishes the opt-in nodes. `vfs/vfio.rs`
  owns caller checks, the exclusive session token, group attachment, descriptor
  dispatch and device mappings. `mm/user_vm.rs` validates WB shadow pages
  within a UC BAR mapping.
- `kernel/src/linux/process.rs` owns counted VFIO descriptions, exec close
  and the shared address space checks at credential and clone publication.
  `linux/sandbox.rs` marks sandbox processes. `linux/syscall/{cred,fd,io,mem,socket}.rs`
  enforce user namespace, ioctl, positional I/O, mmap and SCM_RIGHTS rules.
  `crates/lumen-cred/src/caps.rs` names `CAP_SYS_RAWIO`.
- `kernel/src/pci/passthrough.rs` owns the DMA `Lease`, exclusive group
  opens, filtered config and BAR I/O, interrupt bindings, `vfio-irq/<n>`
  and asynchronous reset or quarantine. `linux/evfd.rs` signals waiters
  using the saturating counter in `crates/lumen-eventfd/src/eventfd.rs`.
- `Makefile` builds `tools/linux-ld/vfio-probe.c` and `tools/rootfs-lkl.sh`
  installs it in the guest. `tests/scenarios/test_lkl.py` checks access,
  the device ABI, NVMe reads and reuse after SIGKILL. `tests/features/dev.toml`
  lists the host, kernel and scenario exits.
