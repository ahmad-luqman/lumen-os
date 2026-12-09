//! `AF_UNIX` stream, datagram, and seqpacket sockets (M9 C1, #478;
//! ARCHITECTURE sections 7, 8, 9, and 10).
//!
//! Puts `lumen-unix`'s non-allocating queues ([`StreamPair`], [`DgramQueue`],
//! [`SeqpacketPair`], [`Listener`]) behind `sock.rs`'s [`SockOps`] file object,
//! adding:
//! - path-bound `S_IFSOCK` inodes on tmpfs/ext4 keyed by `(DevId, Ino)` in
//!   `UNIX_BOUND` (hard links reach the same socket; `unlink` while bound frees
//!   the path while keeping the socket alive; stale nodes return `-ECONNREFUSED`);
//! - the abstract namespace in `UNIX_ABSTRACT` and 5-hex-digit autobind;
//! - `SO_PEERCRED` (from `connect`/`listen`/`socketpair`), `SO_SNDBUF`, and
//!   attached credentials or `Ucred::ABSENT`;
//! - queue/listener `GcQueue` (UNIX_GC_GATE shared admission + Lock 0), level-10c leaf locks
//!   (`UnixSocket::state`, `UNIX_BOUND`, `UNIX_ABSTRACT`, `SendBudget`), and
//!   readiness notification after every lock is released.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cmp::Ordering as CmpOrdering;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use lumen_net::Charge;
use lumen_sockabi::{
    AF_UNIX, EchoedSockOpts, Family, LingerState, MSG_NOSIGNAL, MSG_PEEK, MSG_TRUNC, MSG_WAITALL, OptVal, SockAddr,
    SockOpt, Timeout, Ucred as AbiUcred, UnixBytes, UnixName,
};
use lumen_unix::{
    AcceptOutcome, Ancillary, ByteStorage, ConnectOutcome, DEFAULT_INITIAL_BUF, DEFAULT_MAX_DGRAM_QLEN,
    DEFAULT_SEGMENT_CAPACITY, DEFAULT_SNDBUF, Datagram, DgramCopyFault, DgramPayload, DgramPeer, DgramQueue,
    DgramRecvOutcome, DgramSendOutcome, DgramSlotStorage, End, ListenError, Listener, ListenerStorage, PendingShutdown,
    Readiness, RecvAncillary, SOMAXCONN, SegmentStorage, SendBudget, SeqpacketCopyFault, SeqpacketPair,
    SeqpacketRecvOutcome, SetSndbufError, ShutdownHow as UnixShutdownHow, StreamPair, StreamRecvOutcome,
    StreamSendOutcome, Ucred as UnixUcred,
};
use lumen_vfs::{
    AccessMode, DeferLink, DeferSlot, DevId, Ino, InodeType, PollDefer, PollDeferred, PollGuard, PollMask, PollWaker,
    Pollable, ResolveFlags, VfsError,
};

use crate::linux::pipe::deliver_sigpipe;
use crate::linux::{errno, process};
use crate::net::sock::{
    InFlightFile, RecvDone, RecvIo, SendIo, ShutdownHow, SockKind, SockOps, SockPair, UserIovec, block_on,
};
use crate::net::unix_gc::{self, GcHeld, GcQueue};
use crate::sync::SpinLock;
use crate::vfs::{KernelLocks, KernelPollHead, tables};

/// Monotonic socket identity for `DgramPeer::may_accept_from` and mutual-peer checks.
static NEXT_UNIX_ID: AtomicU64 = AtomicU64::new(1);

/// Wrapping 20-bit counter (`0..2^20`) for 5-hex-digit abstract autobind names
/// (Linux v6.12 `net/unix/af_unix.c` `unix_autobind`).
static AUTOBIND_NEXT: AtomicU32 = AtomicU32::new(1);

/// Reserve queue capacity from the same boot-sized budget used by inet.
/// The budget exists before entropy-dependent stack startup; unavailable or
/// exhausted storage returns ENOBUFS (ARCHITECTURE section 7).
fn charge_net_mem(bytes: usize) -> Result<Charge, u32> {
    super::socket_budget().ok_or(errno::ENOBUFS)?.try_charge(bytes).map_err(|_| errno::ENOBUFS)
}

fn sndbuf_error(error: SetSndbufError) -> u32 {
    match error {
        SetSndbufError::Invalid => errno::EINVAL,
        SetSndbufError::NoMemory => errno::ENOMEM,
    }
}

fn swap_if_grew(grew: bool, current: &mut Charge, new: Charge) -> Charge {
    if grew { core::mem::replace(current, new) } else { new }
}

/// Carrier types whose drop may release queued `InFlightFile`s or detached
/// payloads and must therefore pass through [`dispose`] outside every lock.
trait Disposable {}

impl<F> Disposable for Ancillary<F> {}
impl<F> Disposable for lumen_unix::UndeliveredAncillary<F> {}
impl<F, A, S> Disposable for Datagram<F, A, S> {}
impl<F, A, S> Disposable for lumen_unix::DgramUndelivered<F, A, S> {}
impl Disposable for DgramPayload {}
impl Disposable for DgramState {}
impl<T: Disposable> Disposable for Option<T> {}
impl<A: Disposable, B: Disposable> Disposable for (A, B) {}

/// Dispose of detached payloads/control data outside every socket lock.
/// For `InFlightFile`-carrying batches, use [`drain_undelivered`] or
/// `unix_gc::defer_and_drain` so descriptor drops unwind iteratively on the
/// current thread's deferred-release list (ARCHITECTURE section 10).
fn dispose(undelivered: impl Disposable) {
    drop(undelivered);
}

fn drain_undelivered(mut undelivered: lumen_unix::DgramUndelivered<InFlightFile, (), DgramSender>) {
    let mut rights = Vec::new();
    while let Some(mut item) = undelivered.pop_next() {
        let len = item.len();
        if let Some(mut anc) = item.ancillary.take() {
            rights.extend(anc.drain_fds());
        }
        item.sender.refund(len);
        dispose((item.payload, item.ancillary));
    }
    dispose(undelivered);
    unix_gc::defer_and_drain(rights, true);
}

/// Detached rights, datagram budget refunds, and poll notifications collected
/// during a `unix_gc` purge while `UNIX_GC` is held, to be applied and dropped
/// strictly after `UNIX_GC` is released.
pub(super) struct PurgeBatch {
    rights: Vec<InFlightFile>,
    dgram_refunds: Vec<(DgramSender, usize)>,
    wakes: Vec<(KernelPollHead, PollMask)>,
}

impl PurgeBatch {
    pub(super) const fn new() -> Self {
        Self { rights: Vec::new(), dgram_refunds: Vec::new(), wakes: Vec::new() }
    }

    /// Take detached `InFlightFile`s for deferred drop outside `UNIX_GC`.
    pub(super) fn take_rights(&mut self) -> Vec<InFlightFile> {
        core::mem::take(&mut self.rights)
    }

    #[cfg(feature = "ktest")]
    pub(super) fn wake_count(&self) -> usize {
        self.wakes.len()
    }

    /// Run all datagram sender refunds and readiness notifications outside
    /// `UNIX_GC` and after purged rights have been closed/dropped.
    pub(super) fn finish_notifications(self) {
        for (sender, len) in self.dgram_refunds {
            sender.refund(len);
        }
        for (poll, mask) in self.wakes {
            poll.notify(mask);
        }
    }
}

/// Extract received `SCM_RIGHTS` on a consuming receive under Lock 0,
/// unregistering fds from `UNIX_INFLIGHT` without allocating. Drop any
/// returned [`unix_gc::OldRegistryStorage`] outside Lock 0.
fn take_inflight_rights(anc: Ancillary<InFlightFile>) -> (Vec<InFlightFile>, Option<unix_gc::OldRegistryStorage>) {
    if anc.fds.is_empty() {
        return (Vec::new(), None);
    }
    let old_reg = unix_gc::unregister_inflight(&anc.fds);
    (anc.fds, old_reg)
}

/// Clone `SCM_RIGHTS` on a `MSG_PEEK` receive under Lock 0 through
/// `unix_gc::peek_clone` (which bumps `gc_seq` for unix sockets, preventing
/// CVE-2021-0920). Never returns an `OldRegistryStorage`.
fn peek_inflight_rights(anc: &Ancillary<InFlightFile>) -> Result<Vec<InFlightFile>, u32> {
    if anc.fds.is_empty() {
        return Ok(Vec::new());
    }
    unix_gc::peek_clone(&anc.fds)
}

/// Reserve `UNIX_INFLIGHT` capacity outside Lock 0 for `fds` about to be sent.
fn reserve_for_fds(fds: &[InFlightFile]) {
    if !fds.is_empty() {
        unix_gc::reserve_inflight(unix_gc::count_unix_files(fds));
    }
}

enum RegisteredSend<T, O> {
    Done(O, Option<unix_gc::OldRegistryStorage>),
    NeedGcCap(T, usize),
}

/// Under Lock 0, register `fds_of(&payload)` in `UNIX_INFLIGHT`, run
/// `do_send(payload)`, and roll back `UNIX_INFLIGHT` if `do_send` did not
/// queue the message (`rollback_fds` returns the unqueued fds). Drop any
/// returned `OldRegistryStorage` after releasing Lock 0.
fn send_with_inflight<T, O>(
    payload: T,
    fds_of: impl FnOnce(&T) -> &[InFlightFile],
    do_send: impl FnOnce(T) -> O,
    rollback_fds: impl FnOnce(&O) -> Option<&[InFlightFile]>,
) -> RegisteredSend<T, O> {
    let fds = fds_of(&payload);
    if fds.is_empty() {
        return RegisteredSend::Done(do_send(payload), None);
    }
    if let Err(need) = unix_gc::try_register_inflight(fds) {
        return RegisteredSend::NeedGcCap(payload, need);
    }
    let outcome = do_send(payload);
    let old_reg = rollback_fds(&outcome).and_then(unix_gc::unregister_inflight);
    RegisteredSend::Done(outcome, old_reg)
}

fn dgram_send_returned_fds<A, S>(outcome: &DgramSendOutcome<InFlightFile, A, S>) -> Option<&[InFlightFile]> {
    match outcome {
        DgramSendOutcome::Sent(_) => None,
        DgramSendOutcome::MessageTooLong(d)
        | DgramSendOutcome::BrokenPipe(d)
        | DgramSendOutcome::PeerClosed(d)
        | DgramSendOutcome::NeedSlot(d)
        | DgramSendOutcome::WouldBlock(d) => d.ancillary.as_ref().map(|a| a.fds.as_slice()),
    }
}

fn partial(bytes: usize, error: u32) -> Result<usize, u32> {
    if bytes > 0 { Ok(bytes) } else { Err(error) }
}

fn epipe(bytes: usize, flags: u32) -> Result<usize, u32> {
    if bytes == 0 && flags & MSG_NOSIGNAL == 0 && crate::linux::process::try_current_thread().is_some() {
        deliver_sigpipe();
    }
    partial(bytes, errno::EPIPE)
}

const PEER_HUP: PollMask = PollMask::IN
    .union(PollMask::RDNORM)
    .union(PollMask::OUT)
    .union(PollMask::WRNORM)
    .union(PollMask::RDHUP)
    .union(PollMask::HUP);

/// Ordered wrapper over [`UnixBytes`] for `UNIX_ABSTRACT`'s `BTreeMap` key
/// without heap allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AbstractKey(UnixBytes, i32, u64);

impl Ord for AbstractKey {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.2.cmp(&other.2).then_with(|| self.1.cmp(&other.1)).then_with(|| self.0.as_bytes().cmp(other.0.as_bytes()))
    }
}

impl PartialOrd for AbstractKey {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// Path-bound `AF_UNIX` sockets keyed by `(DevId, Ino)` (level-10c leaf).
static UNIX_BOUND: SpinLock<BTreeMap<(DevId, Ino), BoundSocket>> = SpinLock::new(BTreeMap::new());

struct BoundSocket {
    socket: Weak<UnixSocket>,
    // Pin this VFS object so cache lookups retain its identity. This does
    // not prevent ext4 from reusing the disk inode number after unlink:
    // lookup also compares lock_id, rejecting a different object with that
    // number. Linux pins its dentry (v6.12 af_unix.c:1301-1302).
    inode: Arc<dyn lumen_vfs::VfsInode>,
}

/// Abstract AF_UNIX names are keyed by namespace, type and bytes, as Linux
/// v6.12 net/unix/af_unix.c:1159 unix_find_abstract(net, ...) requires.
/// Abstract-namespace `AF_UNIX` sockets keyed by type and bytes after the leading NUL
/// (level-10c leaf).
static UNIX_ABSTRACT: SpinLock<BTreeMap<AbstractKey, Weak<UnixSocket>>> = SpinLock::new(BTreeMap::new());

/// Approximate per-segment slot size for budget accounting of `SegmentStorage`.
const STREAM_SEG_SLOT_BYTES: usize = 64;

/// Approximate per-datagram slot size for budget accounting of `DgramSlotStorage`.
const DGRAM_SLOT_BYTES: usize = size_of::<Datagram<InFlightFile, (), DgramSender>>();

/// Approximate per-pending-connection slot size for budget accounting of `ListenerStorage`.
const LISTENER_SLOT_BYTES: usize = size_of::<usize>() * 4;

fn current_ucred() -> UnixUcred {
    let pid = process::try_current_pid().unwrap_or(0);
    let c = crate::vfs::cred::current();
    UnixUcred::new(pid as i32, c.uids().real, c.gids().real)
}

fn current_peercred() -> UnixUcred {
    let pid = process::try_current_pid().unwrap_or(0);
    let c = crate::vfs::cred::current();
    UnixUcred::new(pid as i32, c.uids().effective, c.gids().effective)
}

const fn to_unix_cred(c: AbiUcred) -> UnixUcred {
    UnixUcred::new(c.pid, c.uid, c.gid)
}

fn to_abi_cred(c: UnixUcred) -> AbiUcred {
    let reader = crate::vfs::cred::current();
    AbiUcred { pid: c.pid, uid: reader.visible_id(c.uid), gid: reader.visible_id(c.gid) }
}

const fn invalid_abi_cred() -> AbiUcred {
    super::sock::invalid_abi_cred()
}

const fn to_unix_shutdown(how: ShutdownHow) -> UnixShutdownHow {
    match how {
        ShutdownHow::Read => UnixShutdownHow::Read,
        ShutdownHow::Write => UnixShutdownHow::Write,
        ShutdownHow::Both => UnixShutdownHow::Both,
    }
}

fn timeout_to_deadline(timeout: Timeout) -> Option<u64> {
    super::inet::deadline(timeout)
}

fn readiness_to_poll_mask(r: Readiness) -> PollMask {
    let mut mask = PollMask::EMPTY;
    if r.readable {
        mask |= PollMask::IN | PollMask::RDNORM;
    }
    if r.writable {
        mask |= PollMask::OUT | PollMask::WRNORM;
    }
    if r.rdhup {
        mask |= PollMask::RDHUP;
    }
    if r.hup {
        mask |= PollMask::HUP;
    }
    if r.err {
        mask |= PollMask::ERR;
    }
    mask
}

/// Thin [`Pollable`] wrapper over a [`KernelPollHead`] for [`block_on`].
struct HeadPollable(KernelPollHead);

impl Pollable for HeadPollable {
    fn poll(&self, _mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        (PollMask::EMPTY, waker.map(|w| self.0.subscribe(Arc::clone(w))))
    }
}

/// [`Pollable`] subscribing one [`block_on`] waker to two [`KernelPollHead`]s
/// (sender and receiver for datagram sends) without nesting their locks.
struct DualHeadPollable<'a> {
    a: &'a KernelPollHead,
    b: &'a KernelPollHead,
    extra: SpinLock<Option<PollGuard>>,
}

impl<'a> DualHeadPollable<'a> {
    fn new(a: &'a KernelPollHead, b: &'a KernelPollHead) -> Self {
        Self { a, b, extra: SpinLock::new(None) }
    }
}

impl Pollable for DualHeadPollable<'_> {
    fn poll(&self, _mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        let Some(w) = waker else {
            return (PollMask::EMPTY, None);
        };
        let guard_b = self.b.subscribe(Arc::clone(w));
        *self.extra.lock() = Some(guard_b);
        (PollMask::EMPTY, Some(self.a.subscribe(Arc::clone(w))))
    }
}

/// Where a bound `AF_UNIX` socket is registered in the global tables.
#[derive(Clone, Copy, Debug)]
enum BoundAddr {
    Path {
        name: UnixBytes,
        key: (DevId, Ino),
    },
    Abstract(AbstractKey),
    /// Inherited from a listener by an accepted socket: reported by
    /// `getsockname` and blocks re-binding, without owning any global table entry.
    Inherited(UnixName),
}

impl BoundAddr {
    fn unix_name(&self) -> UnixName {
        match *self {
            Self::Path { name, .. } => UnixName::Path(name),
            Self::Abstract(key) => UnixName::Abstract(key.0),
            Self::Inherited(name) => name,
        }
    }
}

/// Remove `bound` from `UNIX_BOUND` or `UNIX_ABSTRACT` if it still points to
/// `self_weak`. Takes one level-10c lock; call outside `UnixSocket::state`.
fn unregister_bound(bound: BoundAddr, self_weak: &Weak<UnixSocket>) {
    match bound {
        BoundAddr::Path { key, .. } => {
            let removed = {
                let mut map = UNIX_BOUND.lock();
                if map.get(&key).is_some_and(|entry| Weak::ptr_eq(&entry.socket, self_weak)) {
                    map.remove(&key)
                } else {
                    None
                }
            };
            // Dropping the last inode reference may take VFS locks; the
            // level-10c table lock must already be released.
            drop(removed);
        }
        BoundAddr::Abstract(key) => {
            let mut map = UNIX_ABSTRACT.lock();
            if map.get(&key).is_some_and(|w| Weak::ptr_eq(w, self_weak)) {
                map.remove(&key);
            }
        }
        BoundAddr::Inherited(_) => {}
    }
}

/// Immutable `AF_UNIX` socket type stored on [`UnixSocket`] outside its lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UnixType {
    Stream,
    Seqpacket,
    Dgram,
}

impl UnixType {
    const fn from_sock_kind(kind: SockKind) -> Result<Self, u32> {
        match kind {
            SockKind::Stream => Ok(Self::Stream),
            SockKind::Seqpacket => Ok(Self::Seqpacket),
            SockKind::Dgram => Ok(Self::Dgram),
            SockKind::Raw => Err(errno::ESOCKTNOSUPPORT),
        }
    }

    const fn sock_kind(self) -> SockKind {
        match self {
            Self::Stream => SockKind::Stream,
            Self::Seqpacket => SockKind::Seqpacket,
            Self::Dgram => SockKind::Dgram,
        }
    }

    const fn to_raw(self) -> i32 {
        self.sock_kind().to_raw()
    }
}

/// Look up a live `AF_UNIX` socket by path or abstract name. Takes VFS locks
/// (for path resolution) and one level-10c table lock briefly; never holds a
/// socket lock.
fn lookup_unix_target(name: &UnixName, unix_type: UnixType, namespace: u64) -> Result<Arc<UnixSocket>, u32> {
    match *name {
        UnixName::Path(bytes) => {
            let path = bytes.as_bytes();
            let (root, cwd) = process::current_fs_paths();
            let start = lumen_vfs::resolve::LookupStart::Path { root: &root, start: &cwd };
            let resolved = lumen_vfs::resolve_inode_path(
                tables(),
                start,
                path,
                ResolveFlags { follow_final: true, empty_path: false, require_dir: false },
            )
            .map_err(VfsError::to_errno)?;
            // Linux v6.12 `net/unix/af_unix.c` `unix_find_bsd`: non-socket inode -> -ECONNREFUSED.
            if resolved.inode().inode_type() != InodeType::Socket {
                return Err(errno::ECONNREFUSED);
            }
            crate::vfs::cred::access(resolved.inode().as_ref(), lumen_cred::Access::WRITE)
                .map_err(VfsError::to_errno)?;
            let key = (resolved.inode().dev_id(), resolved.inode().ino());
            let weak = UNIX_BOUND
                .lock()
                .get(&key)
                .filter(|entry| entry.inode.lock_id() == resolved.inode().lock_id())
                .map(|entry| entry.socket.clone());
            weak.and_then(|w| w.upgrade()).ok_or(errno::ECONNREFUSED)
        }
        UnixName::Abstract(bytes) => {
            let weak = UNIX_ABSTRACT.lock().get(&AbstractKey(bytes, unix_type.to_raw(), namespace)).cloned();
            weak.and_then(|w| w.upgrade()).ok_or(errno::ECONNREFUSED)
        }
        UnixName::Unnamed => Err(errno::EINVAL),
    }
}

/// Create an `S_IFSOCK` inode on the VFS for `bind(2)` (`mode & !umask`,
/// `-EADDRINUSE` if the name already exists, `-EROFS` on a read-only mount).
fn mknod_unix_path(path: &[u8]) -> Result<Arc<dyn lumen_vfs::VfsInode>, u32> {
    let (root, cwd) = process::current_fs_paths();
    let start = lumen_vfs::resolve::LookupStart::Path { root: &root, start: &cwd };
    let umask = process::current_umask();
    lumen_vfs::mknod_at(tables(), start, path, InodeType::Socket, 0o777, umask, DevId::default()).map_err(|e| match e {
        VfsError::Exist => errno::EADDRINUSE,
        other => other.to_errno(),
    })
}

/// Format `num` (low 20 bits) into 5 lowercase ASCII hex digits.
fn format_autobind_hex(num: u32) -> [u8; 5] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    [
        HEX[((num >> 16) & 0xf) as usize],
        HEX[((num >> 12) & 0xf) as usize],
        HEX[((num >> 8) & 0xf) as usize],
        HEX[((num >> 4) & 0xf) as usize],
        HEX[(num & 0xf) as usize],
    ]
}

// ---------------------------------------------------------------------------
// Stream connection (Lock 0)
// ---------------------------------------------------------------------------

struct StreamDirCharges {
    buf: Charge,
    seg: Charge,
}

struct StreamPairCharged {
    pair: StreamPair<InFlightFile>,
    charges: [StreamDirCharges; 2],
}

impl StreamPairCharged {
    fn try_new(sndbuf_a: usize, sndbuf_b: usize) -> Result<Self, u32> {
        let init_buf_a = sndbuf_a.saturating_sub(lumen_unix::SEGMENT_OVERHEAD).clamp(1, DEFAULT_INITIAL_BUF);
        // StreamPair::try_new allocates both directions using sndbuf_a;
        // setting B's limit below does not resize its initial storage.
        let init_buf_b = init_buf_a;
        let seg_bytes = DEFAULT_SEGMENT_CAPACITY * STREAM_SEG_SLOT_BYTES;
        let charge_a = StreamDirCharges { buf: charge_net_mem(init_buf_a)?, seg: charge_net_mem(seg_bytes)? };
        let charge_b = StreamDirCharges { buf: charge_net_mem(init_buf_b)?, seg: charge_net_mem(seg_bytes)? };

        let mut pair = StreamPair::try_new(sndbuf_a).map_err(sndbuf_error)?;
        if sndbuf_b != sndbuf_a {
            pair.set_sndbuf(End::B, sndbuf_b).map_err(sndbuf_error)?;
        }
        Ok(Self { pair, charges: [charge_a, charge_b] })
    }

    fn grow_buffer(&mut self, end: End, storage: ByteStorage, charge: Charge) -> (ByteStorage, Charge) {
        let before = self.pair.buffer_capacity(end);
        let old_buf = self.pair.grow_buffer(end, storage);
        let charge =
            swap_if_grew(self.pair.buffer_capacity(end) != before, &mut self.charges[end_index(end)].buf, charge);
        (old_buf, charge)
    }

    fn grow_segments(
        &mut self,
        end: End,
        storage: SegmentStorage<InFlightFile>,
        charge: Charge,
    ) -> (SegmentStorage<InFlightFile>, Charge) {
        let before = storage.capacity();
        let old_seg = self.pair.grow_segments(end, storage);
        // `grow_segments` swaps iff new capacity > previous capacity.
        let charge = swap_if_grew(old_seg.capacity() != before, &mut self.charges[end_index(end)].seg, charge);
        (old_seg, charge)
    }

    fn can_send_now(&self, end: End, effective_cred: UnixUcred, has_fds: bool) -> bool {
        self.pair.is_send_shutdown(end) || self.pair.can_admit(end, effective_cred, has_fds)
    }
}

/// Whether `send_space` crossed either stream admission threshold:
/// `0 -> >0` (coalesced same-cred write) or `<= SEGMENT_OVERHEAD -> > SEGMENT_OVERHEAD`
/// (fresh segment for a different cred or with `SCM_RIGHTS` fds).
const fn stream_space_opened(before: usize, after: usize) -> bool {
    (before == 0 && after > 0) || (before <= lumen_unix::SEGMENT_OVERHEAD && after > lumen_unix::SEGMENT_OVERHEAD)
}

impl AsMut<StreamPair<InFlightFile>> for StreamPairCharged {
    fn as_mut(&mut self) -> &mut StreamPair<InFlightFile> {
        &mut self.pair
    }
}

struct UnixConn<P> {
    /// `GcQueue`: UNIX_GC_GATE shared admission + Lock 0 for mutation/copy.
    pair: GcQueue<P>,
    polls: [KernelPollHead; 2],
    peer_creds: [UnixUcred; 2],
    /// The atomic mirrors common.passcred while connected; send needs no peer lock.
    /// B is true until accept: an unaccepted peer always attaches creds.
    /// Accept stores the inherited flag before constructing the new socket's lock.
    passcred: [AtomicBool; 2],
    /// Live bound address of each endpoint (level-10c leaf, updated on late `bind`
    /// so `getpeername` matches Linux v6.12 `net/unix/af_unix.c:1787-1820`).
    names: [SpinLock<UnixName>; 2],
}

const fn end_index(end: End) -> usize {
    match end {
        End::A => 0,
        End::B => 1,
    }
}

impl<P> UnixConn<P> {
    fn send_cred(&self, end: End, current: UnixUcred, explicit: Option<AbiUcred>) -> UnixUcred {
        UnixUcred::for_send(
            current,
            explicit.map(to_unix_cred),
            self.passcred[end_index(end)].load(Ordering::Relaxed),
            self.passcred[end_index(end.peer())].load(Ordering::Relaxed),
        )
    }

    fn poll_for(&self, end: End) -> &KernelPollHead {
        &self.polls[end_index(end)]
    }
    fn peer_cred_for(&self, end: End) -> UnixUcred {
        self.peer_creds[end_index(end)]
    }
    fn peer_name_for(&self, end: End) -> UnixName {
        *self.names[end_index(end.peer())].lock()
    }
    fn set_name_for(&self, end: End, name: UnixName) {
        *self.names[end_index(end)].lock() = name;
    }
}

// ---------------------------------------------------------------------------
// Seqpacket connection (Lock 0)
// ---------------------------------------------------------------------------

struct SeqpacketPairCharged {
    pair: SeqpacketPair<InFlightFile, Charge>,
    slot_charges: [Charge; 2],
}

impl SeqpacketPairCharged {
    fn try_new(sndbuf_a: usize, sndbuf_b: usize) -> Result<Self, u32> {
        let init_slots = (DEFAULT_MAX_DGRAM_QLEN + 1) * DGRAM_SLOT_BYTES;
        let charge_a = charge_net_mem(init_slots)?;
        let charge_b = charge_net_mem(init_slots)?;
        let mut pair = SeqpacketPair::try_new(sndbuf_a).map_err(sndbuf_error)?;
        if sndbuf_b != sndbuf_a {
            pair.set_sndbuf(End::B, sndbuf_b).map_err(sndbuf_error)?;
        }
        Ok(Self { pair, slot_charges: [charge_a, charge_b] })
    }

    fn grow_slots(
        &mut self,
        end: End,
        storage: DgramSlotStorage<InFlightFile, (), Charge>,
        charge: Charge,
    ) -> (DgramSlotStorage<InFlightFile, (), Charge>, Charge) {
        let before = self.pair.slot_capacity(end);
        let old = self.pair.grow_slots(end, storage);
        let charge =
            swap_if_grew(self.pair.slot_capacity(end) != before, &mut self.slot_charges[end_index(end)], charge);
        (old, charge)
    }

    fn can_send_now(&self, end: End) -> bool {
        self.pair.can_admit(end) || self.pair.is_send_shutdown(end) || self.pair.is_closed(end.peer())
    }
}

impl AsMut<SeqpacketPair<InFlightFile, Charge>> for SeqpacketPairCharged {
    fn as_mut(&mut self) -> &mut SeqpacketPair<InFlightFile, Charge> {
        &mut self.pair
    }
}

// ---------------------------------------------------------------------------
// Listener (Lock 0)
// ---------------------------------------------------------------------------

struct ListenerCharged<C> {
    listener: Listener<C>,
    charge: Charge,
}

impl<C> ListenerCharged<C> {
    fn try_new(backlog: i32) -> Result<Self, u32> {
        let clamped = lumen_unix::clamp_backlog(backlog, SOMAXCONN);
        let slots = clamped.checked_add(1).ok_or(errno::ENOMEM)?;
        let charge = charge_net_mem(slots.saturating_mul(LISTENER_SLOT_BYTES))?;
        let listener = Listener::try_new(backlog).map_err(|_| errno::ENOMEM)?;
        Ok(Self { listener, charge })
    }

    fn grow_storage(&mut self, storage: ListenerStorage<C>, charge: Charge) -> (ListenerStorage<C>, Charge) {
        let new_cap = storage.capacity();
        let old = self.listener.grow_storage(storage);
        let charge = swap_if_grew(old.capacity() != new_cap, &mut self.charge, charge);
        (old, charge)
    }
}

struct UnixListener<C> {
    /// `GcQueue`: UNIX_GC_GATE shared admission + Lock 0.
    inner: GcQueue<ListenerCharged<C>>,
    /// Listener's credentials recorded at `listen(2)` time (for clients' `SO_PEERCRED`).
    cred: UnixUcred,
    /// Listener's bound address (copied onto accepted sockets for `getsockname` and clients' `getpeername`).
    local_name: UnixName,
    /// Notified when `accept` frees a backlog slot, `listen` grows backlog, or `close` runs.
    connect_waiter: HeadPollable,
}

impl<C> UnixListener<C> {
    /// Dequeue a connection, releasing Lock 0 before waiting or notifying.
    fn accept(&self, nonblock: bool, mut wait: impl FnMut() -> Result<(), u32>) -> Result<C, u32> {
        loop {
            // A guard in the match scrutinee would live through every arm:
            // `wait` would deadlock when its readiness check retakes `inner`.
            // Linux v6.12 net/unix/af_unix.c:1761-1778 likewise waits without
            // the listener state lock and wakes connecters after dequeueing.
            let outcome = self.inner.lock().listener.accept();
            match outcome {
                AcceptOutcome::Accepted { conn, wake_connecters } => {
                    if wake_connecters {
                        self.connect_waiter.0.notify(PollMask::OUT);
                    }
                    return Ok(conn);
                }
                AcceptOutcome::Closed => return Err(errno::EINVAL),
                AcceptOutcome::WouldBlock => {
                    if nonblock {
                        return Err(errno::EAGAIN);
                    }
                    wait()?;
                }
            }
        }
    }

    fn try_new(backlog: i32, cred: UnixUcred, local_name: UnixName) -> Result<Self, u32> {
        Ok(Self {
            inner: GcQueue::new(ListenerCharged::try_new(backlog)?),
            cred,
            local_name,
            connect_waiter: HeadPollable(KernelPollHead::new()),
        })
    }

    fn update_backlog(&self, backlog: i32) -> Result<(), u32> {
        loop {
            let res = self.inner.lock().listener.listen(backlog, SOMAXCONN);
            match res {
                Ok(wake_connecters) => {
                    if wake_connecters {
                        self.connect_waiter.0.notify(PollMask::OUT);
                    }
                    return Ok(());
                }
                Err(ListenError::Closed) => return Err(errno::EINVAL),
                Err(ListenError::Overflow) => return Err(errno::ENOMEM),
                Err(ListenError::NeedStorage(needed)) => {
                    let charge = charge_net_mem(needed.saturating_mul(LISTENER_SLOT_BYTES))?;
                    let storage = ListenerStorage::try_with_capacity(needed).map_err(|_| errno::ENOMEM)?;
                    let (old, old_charge) = self.inner.lock().grow_storage(storage, charge);
                    drop(old);
                    drop(old_charge);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Datagram queue and sender budget (Lock 0 queue, level-10c SendBudget)
// ---------------------------------------------------------------------------

/// Per-datagram sender handle stored inside `DgramQueue`: holds the sender's
/// `SendBudget` (10c leaf), live bound address (10c leaf, matching Linux v6.12
/// `unix_copy_addr`'s live `smp_load_acquire(&unix_sk(skb->sk)->addr)` that
/// survives `unix_release_sock`), readiness head, and RAII `NET_MEM_CAP` charge
/// for the payload bytes.
struct DgramSender {
    budget: Arc<SpinLock<SendBudget>>,
    bound_name: Arc<SpinLock<UnixName>>,
    poll: KernelPollHead,
    _payload_charge: Charge,
}

impl DgramSender {
    /// Credit `payload_len` back to the sender's `SendBudget` and notify the
    /// sender's `PollHead` if it became able to admit or `POLLOUT`-writable.
    /// Call outside every queue lock!
    fn refund(self, payload_len: usize) {
        let should_notify = {
            let mut b = self.budget.lock();
            let was_blocked = !b.can_admit();
            let became_writable = b.release(payload_len);
            let became_admittable = was_blocked && b.can_admit();
            became_writable || became_admittable
        };
        if should_notify {
            // PollHead ignores EMPTY. A blocking send must retry as soon as
            // admission opens, even before the quarter-rule POLLOUT watermark.
            // Poll/epoll consumers recheck the actual readiness.
            self.poll.notify(PollMask::OUT | PollMask::WRNORM);
        }
        // `_payload_charge` drops here, outside all locks.
    }
}

struct DgramQueueCharged {
    queue: DgramQueue<InFlightFile, (), DgramSender>,
    slot_charge: Charge,
}

impl DgramQueueCharged {
    fn try_new() -> Result<Self, u32> {
        let init_bytes = (DEFAULT_MAX_DGRAM_QLEN + 1) * DGRAM_SLOT_BYTES;
        let slot_charge = charge_net_mem(init_bytes)?;
        let queue = DgramQueue::try_new(DEFAULT_MAX_DGRAM_QLEN).map_err(|_| errno::ENOMEM)?;
        Ok(Self { queue, slot_charge })
    }

    fn grow_slots(
        &mut self,
        storage: DgramSlotStorage<InFlightFile, (), DgramSender>,
        charge: Charge,
    ) -> (DgramSlotStorage<InFlightFile, (), DgramSender>, Charge) {
        let before = self.queue.slot_capacity();
        let old = self.queue.grow_slots(storage);
        let charge = swap_if_grew(self.queue.slot_capacity() != before, &mut self.slot_charge, charge);
        (old, charge)
    }

    fn unregister_inflight(&self) -> Option<unix_gc::OldRegistryStorage> {
        if self.queue.in_flight_fds() > 0 {
            unix_gc::unregister_inflight_with(|unreg| self.queue.for_each_queued_fd(unreg))
        } else {
            None
        }
    }
}

impl AsMut<DgramQueue<InFlightFile, (), DgramSender>> for DgramQueueCharged {
    fn as_mut(&mut self) -> &mut DgramQueue<InFlightFile, (), DgramSender> {
        &mut self.queue
    }
}

struct UnixDgramEndpoint {
    /// `GcQueue`: UNIX_GC_GATE shared admission + Lock 0.
    queue: GcQueue<DgramQueueCharged>,
    /// Sender's `sk_sndbuf` budget (level-10c leaf).
    budget: Arc<SpinLock<SendBudget>>,
    /// Live bound address of this datagram endpoint (level-10c leaf, updated on
    /// `bind`, retained across `release` for in-flight datagrams' `recvfrom`).
    bound_name: Arc<SpinLock<UnixName>>,
    /// Notified when `queue` transitions from full to accepting non-mutual senders
    /// (or closes / shuts down reading).
    write_waiter: HeadPollable,
}

impl UnixDgramEndpoint {
    fn try_new(sndbuf: usize) -> Result<Self, u32> {
        Ok(Self {
            queue: GcQueue::new(DgramQueueCharged::try_new()?),
            budget: Arc::new(SpinLock::new(SendBudget::new(sndbuf))),
            bound_name: Arc::new(SpinLock::new(UnixName::Unnamed)),
            write_waiter: HeadPollable(KernelPollHead::new()),
        })
    }
}

// ---------------------------------------------------------------------------
// UnixSocket state (level-10c leaf)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum ConnPhase<C> {
    Idle,
    Connecting,
    Listening(Arc<UnixListener<C>>),
    Connected { conn: C, end: End },
    Closed,
}

type Phase<P> = ConnPhase<Arc<UnixConn<P>>>;

#[derive(Clone)]
struct DgramPeerHandle {
    id: u64,
    sock: Arc<UnixSocket>,
    /// Relay peer queue-space changes to this sender's stable poll head.
    _wake_guard: Arc<PollGuard>,
}

struct DgramPeerWake {
    poll: KernelPollHead,
    defer: DeferSlot<KernelLocks>,
}

impl PollDeferred for DgramPeerWake {
    fn link(&self) -> &dyn DeferLink {
        &self.defer
    }

    fn run(&self) {
        self.poll.notify(PollMask::OUT | PollMask::WRNORM);
    }
}

struct DgramPeerWaker(Arc<DgramPeerWake>);

impl PollWaker for DgramPeerWaker {
    fn wake(&self, _: PollMask, defer: &mut PollDefer) {
        // Never nest PollHeads. Linux v6.12 net/unix/af_unix.c:510-548,
        // 3297-3301 relays a non-mutual receiver's queue-space wake too.
        defer.push(&self.0);
    }
}

impl PartialEq for DgramPeerHandle {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for DgramPeerHandle {}

struct DgramState {
    peer: DgramPeer<DgramPeerHandle>,
    /// Only socketpair installs credentials (af_unix.c:1725).
    peer_cred: Option<UnixUcred>,
    closed: bool,
}

impl DgramState {
    fn new() -> Self {
        Self { peer: DgramPeer::unconnected(), peer_cred: None, closed: false }
    }
}

#[derive(Clone, Copy)]
enum Bind {
    Unbound,
    Binding,
    Bound(BoundAddr),
    /// Bound table entry already unregistered on `release()`, retaining the
    /// address for a surviving datagram peer's `getpeername` (`af_unix.c:1787-1820`).
    Released(UnixName),
}

impl Bind {
    fn bound(self) -> Option<BoundAddr> {
        match self {
            Self::Bound(bound) => Some(bound),
            _ => None,
        }
    }
    fn name(self) -> UnixName {
        match self {
            Self::Bound(bound) => bound.unix_name(),
            Self::Released(name) => name,
            Self::Unbound | Self::Binding => UnixName::Unnamed,
        }
    }
    fn take(&mut self) -> Option<BoundAddr> {
        match *self {
            Self::Bound(bound) => {
                *self = Self::Released(bound.unix_name());
                Some(bound)
            }
            Self::Released(_) => None,
            Self::Unbound | Self::Binding => {
                *self = Self::Unbound;
                None
            }
        }
    }
}

struct UnixCommon {
    bind: Bind,
    /// Reported `SO_SNDBUF` value (may exceed `2 * MAX_SOCK_BUF` after `SO_SNDBUFFORCE`).
    sndbuf: usize,
    /// Effective send queue limit passed to `lumen-unix` (`<= 2 * MAX_SOCK_BUF`).
    sndbuf_limit: usize,
    rcvbuf: usize,
    rcvtimeo: Timeout,
    sndtimeo: Timeout,
    passcred: bool,
    // C5 (#482): stored-only SOL_SOCKET options per Linux v6.12 `net/core/sock.c`
    // (`sk_setsockopt`/`sk_getsockopt`).
    reuse_addr: bool,
    reuse_port: bool,
    keepalive: bool,
    broadcast: bool,
    linger: LingerState,
    echoed: EchoedSockOpts,
}

impl UnixCommon {
    fn new(bind: Bind, sndbuf: usize) -> Self {
        Self {
            bind,
            sndbuf,
            sndbuf_limit: sndbuf,
            rcvbuf: DEFAULT_SNDBUF,
            rcvtimeo: Timeout::Infinite,
            sndtimeo: Timeout::Infinite,
            passcred: false,
            reuse_addr: false,
            reuse_port: false,
            keepalive: false,
            broadcast: false,
            linger: LingerState::default(),
            echoed: EchoedSockOpts::default(),
        }
    }
}

struct ConnState<P: ConnPair> {
    common: UnixCommon,
    pending_shutdown: PendingShutdown,
    phase: Phase<P>,
}

struct DgramSockState {
    common: UnixCommon,
    dgram: DgramState,
}

/// Typed per-socket transport and level-10c leaf state. Each `UnixSocket` owns
/// exactly one variant for its lifetime, so dispatch is lock-free and exhaustive.
enum UnixTransport {
    Stream(SpinLock<ConnState<StreamPairCharged>>),
    Seqpacket(SpinLock<ConnState<SeqpacketPairCharged>>),
    Dgram { ep: Arc<UnixDgramEndpoint>, state: SpinLock<DgramSockState> },
}

impl UnixTransport {
    const fn unix_type(&self) -> UnixType {
        match self {
            Self::Stream(_) => UnixType::Stream,
            Self::Seqpacket(_) => UnixType::Seqpacket,
            Self::Dgram { .. } => UnixType::Dgram,
        }
    }
}

/// Kernel AF_UNIX socket. Its immutable `unix_type` and typed `transport` own
/// the state and queues valid for that type; common options and binding share
/// the single level-10c leaf lock inside `transport`.
pub struct UnixSocket {
    id: u64,
    namespace: Arc<super::namespace::NetNs>,
    unix_type: UnixType,
    poll: KernelPollHead,
    transport: UnixTransport,
    self_weak: Weak<UnixSocket>,
    /// Opaque `UNIX_INFLIGHT` slot index managed strictly by `unix_gc`.
    gc_slot: unix_gc::GcSlot,
}

/// The common lifecycle of a connected transport. Protocol data I/O stays
/// in the stream/seqpacket routines; C2 shares teardown, GC traversal/purge,
/// and deferred rights disposal.
trait ConnPair: Sized + Send + 'static {
    type Undelivered: Disposable;
    const UNIX_TYPE: UnixType;
    fn try_new(a: usize, b: usize) -> Result<Self, u32>;
    fn transport(state: SpinLock<ConnState<Self>>) -> UnixTransport;
    fn conn_state(transport: &UnixTransport) -> Option<&SpinLock<ConnState<Self>>>;
    fn readiness(&self, end: End) -> Readiness;
    fn shutdown(&mut self, end: End, how: UnixShutdownHow);
    fn apply_pre_connect(&mut self, client_sndbuf: usize, pending: PendingShutdown) -> Result<(), u32>;
    fn sndbuf(&self, end: End) -> usize;
    fn set_sndbuf(&mut self, end: End, size: usize) -> Result<bool, u32>;
    fn take_error(&mut self, end: End) -> bool;
    fn fionread(&self, end: End) -> usize;
    fn tiocoutq(&self, end: End) -> usize;
    fn is_closed(&self, end: End) -> bool;
    fn recv_in_flight_fds(&self, end: End) -> usize;
    fn close_raw(&mut self, end: End, reset: bool) -> (Self::Undelivered, bool);
    fn drain_undelivered_rights(undel: Self::Undelivered, out: &mut Vec<InFlightFile>);
    fn for_each_queued_fd(&self, end: End, f: &mut dyn FnMut(&InFlightFile));
    /// Empty `end`'s receive queue and return `(undelivered, wake_peer)`.
    fn purge_recv_raw(&mut self, end: End) -> (Self::Undelivered, bool);

    fn unregister_recv_inflight(&self, end: End) -> Option<unix_gc::OldRegistryStorage> {
        if self.recv_in_flight_fds(end) > 0 {
            unix_gc::unregister_inflight_with(|unreg| self.for_each_queued_fd(end, unreg))
        } else {
            None
        }
    }

    fn close(&mut self, end: End, reset: bool) -> (Self::Undelivered, bool, Option<unix_gc::OldRegistryStorage>) {
        let old_reg = if !self.is_closed(end) { self.unregister_recv_inflight(end) } else { None };
        let (undel, error) = self.close_raw(end, reset);
        (undel, error, old_reg)
    }

    fn purge_recv(&mut self, end: End) -> (Self::Undelivered, bool, Option<unix_gc::OldRegistryStorage>) {
        let old_reg = self.unregister_recv_inflight(end);
        let (undel, wake_peer) = self.purge_recv_raw(end);
        (undel, wake_peer, old_reg)
    }
}

impl ConnPair for StreamPairCharged {
    type Undelivered = lumen_unix::UndeliveredAncillary<InFlightFile>;
    const UNIX_TYPE: UnixType = UnixType::Stream;
    fn try_new(a: usize, b: usize) -> Result<Self, u32> {
        Self::try_new(a, b)
    }
    fn transport(state: SpinLock<ConnState<Self>>) -> UnixTransport {
        UnixTransport::Stream(state)
    }
    fn conn_state(transport: &UnixTransport) -> Option<&SpinLock<ConnState<Self>>> {
        if let UnixTransport::Stream(st) = transport { Some(st) } else { None }
    }
    fn readiness(&self, end: End) -> Readiness {
        self.pair.readiness(end)
    }
    fn shutdown(&mut self, end: End, how: UnixShutdownHow) {
        self.pair.shutdown(end, how);
    }
    fn apply_pre_connect(&mut self, client_sndbuf: usize, pending: PendingShutdown) -> Result<(), u32> {
        self.pair.apply_pre_connect(client_sndbuf, pending).map_err(sndbuf_error)
    }
    fn sndbuf(&self, end: End) -> usize {
        self.pair.sndbuf(end)
    }
    fn set_sndbuf(&mut self, end: End, size: usize) -> Result<bool, u32> {
        let before = self.pair.send_space(end);
        let wake_pollout = self.pair.set_sndbuf(end, size).map_err(sndbuf_error)?;
        let after = self.pair.send_space(end);
        Ok(wake_pollout || stream_space_opened(before, after))
    }
    fn take_error(&mut self, end: End) -> bool {
        self.pair.take_error(end)
    }
    fn fionread(&self, end: End) -> usize {
        self.pair.readable_bytes(end)
    }
    fn tiocoutq(&self, end: End) -> usize {
        self.pair.outq_len(end)
    }
    fn is_closed(&self, end: End) -> bool {
        self.pair.is_closed(end)
    }
    fn recv_in_flight_fds(&self, end: End) -> usize {
        self.pair.recv_in_flight_fds(end)
    }
    fn close_raw(&mut self, end: End, reset: bool) -> (Self::Undelivered, bool) {
        let undel = if reset { self.pair.close_reset(end) } else { self.pair.close(end) };
        let error = reset || undel.had_unread_bytes();
        (undel, error)
    }
    fn drain_undelivered_rights(mut undel: Self::Undelivered, out: &mut Vec<InFlightFile>) {
        while let Some(fd) = undel.pop_fd() {
            out.push(fd);
        }
        dispose(undel);
    }
    fn for_each_queued_fd(&self, end: End, f: &mut dyn FnMut(&InFlightFile)) {
        self.pair.for_each_queued_fd(end, f);
    }
    fn purge_recv_raw(&mut self, end: End) -> (Self::Undelivered, bool) {
        let peer = end.peer();
        let before_space = self.pair.send_space(peer);
        let was_writable = self.pair.readiness(peer).writable;
        let undel = self.pair.purge_recv(end);
        let after_space = self.pair.send_space(peer);
        let wake_peer =
            (!was_writable && self.pair.readiness(peer).writable) || stream_space_opened(before_space, after_space);
        (undel, wake_peer)
    }
}

impl ConnPair for SeqpacketPairCharged {
    type Undelivered = lumen_unix::DgramUndelivered<InFlightFile, (), Charge>;
    const UNIX_TYPE: UnixType = UnixType::Seqpacket;
    fn try_new(a: usize, b: usize) -> Result<Self, u32> {
        Self::try_new(a, b)
    }
    fn transport(state: SpinLock<ConnState<Self>>) -> UnixTransport {
        UnixTransport::Seqpacket(state)
    }
    fn conn_state(transport: &UnixTransport) -> Option<&SpinLock<ConnState<Self>>> {
        if let UnixTransport::Seqpacket(st) = transport { Some(st) } else { None }
    }
    fn readiness(&self, end: End) -> Readiness {
        self.pair.readiness(end)
    }
    fn shutdown(&mut self, end: End, how: UnixShutdownHow) {
        self.pair.shutdown(end, how);
    }
    fn apply_pre_connect(&mut self, client_sndbuf: usize, pending: PendingShutdown) -> Result<(), u32> {
        self.pair.apply_pre_connect(client_sndbuf, pending).map_err(sndbuf_error)
    }
    fn sndbuf(&self, end: End) -> usize {
        self.pair.sndbuf(end)
    }
    fn set_sndbuf(&mut self, end: End, size: usize) -> Result<bool, u32> {
        let was_blocked = !self.pair.can_admit(end);
        let wake_pollout = self.pair.set_sndbuf(end, size).map_err(sndbuf_error)?;
        Ok(wake_pollout || (was_blocked && self.pair.can_admit(end)))
    }
    fn take_error(&mut self, end: End) -> bool {
        self.pair.take_error(end)
    }
    fn fionread(&self, end: End) -> usize {
        self.pair.fionread(end)
    }
    fn tiocoutq(&self, end: End) -> usize {
        self.pair.outq_len(end)
    }
    fn is_closed(&self, end: End) -> bool {
        self.pair.is_closed(end)
    }
    fn recv_in_flight_fds(&self, end: End) -> usize {
        self.pair.recv_in_flight_fds(end)
    }
    fn close_raw(&mut self, end: End, reset: bool) -> (Self::Undelivered, bool) {
        let undel = if reset { self.pair.close_reset(end) } else { self.pair.close(end) };
        let error = reset || undel.had_dropped();
        (undel, error)
    }
    fn drain_undelivered_rights(mut undel: Self::Undelivered, out: &mut Vec<InFlightFile>) {
        while let Some(mut item) = undel.pop_next() {
            if let Some(mut anc) = item.ancillary.take() {
                out.extend(anc.drain_fds());
            }
            dispose(item);
        }
        dispose(undel);
    }
    fn for_each_queued_fd(&self, end: End, f: &mut dyn FnMut(&InFlightFile)) {
        self.pair.for_each_queued_fd(end, f);
    }
    fn purge_recv_raw(&mut self, end: End) -> (Self::Undelivered, bool) {
        let peer = end.peer();
        let was_blocked = !self.pair.can_admit(peer);
        let undel = self.pair.purge_recv(end);
        let wake_peer = undel.wake_writers() || (was_blocked && self.pair.can_admit(peer));
        (undel, wake_peer)
    }
}

impl<P: ConnPair> UnixConn<P> {
    fn release(&self, end: End, reset: bool) {
        let (undel, error, old_reg) = self.pair.lock().close(end, reset);
        drop(old_reg);
        self.poll_for(end.peer()).notify(if error { PEER_HUP | PollMask::ERR } else { PEER_HUP });
        let mut rights = Vec::new();
        P::drain_undelivered_rights(undel, &mut rights);
        unix_gc::defer_and_drain(rights, true);
    }
}

impl<P: ConnPair> ConnPhase<Arc<UnixConn<P>>> {
    fn release(self) {
        match self {
            Self::Listening(l) => {
                let pending = l.inner.lock().listener.close();
                l.connect_waiter.0.notify(PollMask::OUT | PollMask::HUP);
                for conn in pending {
                    conn.release(End::B, true);
                }
            }
            Self::Connected { conn, end } => conn.release(end, false),
            _ => {}
        }
    }

    fn connected(self) -> Option<(Arc<UnixConn<P>>, End)> {
        if let Self::Connected { conn, end } = self { Some((conn, end)) } else { None }
    }

    fn peer_cred(&self) -> AbiUcred {
        match self {
            Self::Connected { conn, end } => to_abi_cred(conn.peer_cred_for(*end)),
            // unix_listen installs its own credentials (af_unix.c:801).
            Self::Listening(listener) => to_abi_cred(listener.cred),
            _ => invalid_abi_cred(),
        }
    }

    fn poll(&self, pending: PendingShutdown) -> PollMask {
        let rd_hup =
            if pending.is_read() { PollMask::IN | PollMask::RDNORM | PollMask::RDHUP } else { PollMask::EMPTY };
        let hup = if pending.is_both() { PollMask::HUP } else { PollMask::EMPTY };
        match self {
            Self::Idle => PollMask::OUT | PollMask::WRNORM | PollMask::HUP | rd_hup,
            Self::Connecting => PollMask::EMPTY,
            Self::Closed => PollMask::IN | PollMask::RDNORM | PollMask::RDHUP | PollMask::HUP,
            Self::Listening(l) => readiness_to_poll_mask(l.inner.lock().listener.readiness()) | rd_hup | hup,
            Self::Connected { conn, end } => readiness_to_poll_mask(conn.pair.lock().readiness(*end)),
        }
    }
}

/// Map a sender's live [`UnixName`] to `RecvDone::from`, matching Linux v6.12
/// `unix_copy_addr` (`net/unix/af_unix.c:2404-2412`): bound sockets copy their
/// `sockaddr_un` and exact length; unbound sockets (`addr == NULL`) leave
/// `msg_namelen = 0` (`None`), unlike `unix_getname` (`sizeof(short)` = 2).
fn recv_from_name(name: UnixName) -> Option<SockAddr> {
    match name {
        UnixName::Unnamed => None,
        bound => Some(SockAddr::Unix(bound)),
    }
}

/// Extract received ancillary data under Lock 0.
///
/// `on_owned` handles consumed messages and is infallible by type, so a
/// consuming receive or discard can never fail after dequeueing and leak its
/// sender budget or in-flight descriptors. `on_peeked` handles `MSG_PEEK`,
/// where the message stays queued and nothing was dequeued.
fn extract_recv_ancillary<F, R: Default, G>(
    ancillary: Option<RecvAncillary<'_, F>>,
    on_owned: impl FnOnce(Ancillary<F>) -> (R, G),
    on_peeked: impl FnOnce(&Ancillary<F>) -> Result<R, u32>,
) -> Result<(R, Option<G>), u32> {
    match ancillary {
        None => Ok((R::default(), None)),
        Some(RecvAncillary::Owned(anc)) => {
            let (rights, guard) = on_owned(anc);
            Ok((rights, Some(guard)))
        }
        Some(RecvAncillary::Peeked(anc)) => Ok((on_peeked(anc)?, None)),
    }
}

/// Heap-backed state detached under Lock 0 whose `Drop` must run after Lock 0
/// unlocks (`reclaimed` frees payload memory; `guard_drop` frees old
/// `UNIX_INFLIGHT` registry storage).
struct DeferredUnlock<G> {
    reclaimed: Option<DgramPayload>,
    guard_drop: Option<G>,
}

impl<G> DeferredUnlock<G> {
    const fn none() -> Self {
        Self { reclaimed: None, guard_drop: None }
    }

    fn finish(self) {
        dispose(self.reclaimed);
        drop(self.guard_drop);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StreamZero<R = ()> {
    /// A queued head segment was observed (`unix_copy_addr` runs).
    Data { sender: UnixUcred, rights: R },
    /// Queue empty and at EOF or zero-buffer short-circuit (no skb read).
    Eof,
    /// Queue empty and peer may still write.
    WouldBlock,
}

enum StreamStep<R = ()> {
    Copied {
        copied: usize,
        faulted: bool,
        wake_peer: bool,
        sender: UnixUcred,
        rights: R,
    },
    /// Stopped before consuming because the next segment's attached credentials or
    /// `Ucred::ABSENT` changed under `SO_PASSCRED`.
    CredChanged,
    Eof,
}

fn recv_stream_zero_once<F, R: Default, G>(
    pair: &GcQueue<impl AsMut<StreamPair<F>>>,
    end: End,
    peek: bool,
    check_creds: bool,
    on_owned: impl FnOnce(Ancillary<F>) -> (R, G),
    on_peeked: impl FnOnce(&Ancillary<F>) -> Result<R, u32>,
) -> Result<StreamZero<R>, u32> {
    let (done, guard_drop) = {
        let mut g = pair.lock();
        match g.as_mut().recv(end, &mut [], peek, check_creds) {
            StreamRecvOutcome::Data { sender, ancillary, .. } => {
                let (rights, guard_drop) = extract_recv_ancillary(ancillary, on_owned, on_peeked)?;
                Ok((StreamZero::Data { sender, rights }, guard_drop))
            }
            StreamRecvOutcome::ZeroBuffer | StreamRecvOutcome::Eof => Ok((StreamZero::Eof, None)),
            StreamRecvOutcome::Reset => Err(errno::ECONNRESET),
            StreamRecvOutcome::WouldBlock => Ok((StreamZero::WouldBlock, None)),
        }
    }?;
    drop(guard_drop);
    Ok(done)
}

/// Copy up to two contiguous ring-buffer slices (`s1`, then `s2`) into `iov`
/// starting at `offset`, returning `Err((copied, EFAULT))` if any byte fails
/// to copy.
fn copy_ring_slices(iov: &UserIovec<'_>, offset: usize, s1: &[u8], s2: &[u8]) -> Result<(), (usize, u32)> {
    let m1 = iov.copy_to_user_partial(offset, s1);
    if m1 < s1.len() {
        return Err((m1, errno::EFAULT));
    }
    let m2 = iov.copy_to_user_partial(offset + m1, s2);
    if m2 < s2.len() {
        return Err((m1 + m2, errno::EFAULT));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn recv_stream_once<F, R: Default, G>(
    pair: &GcQueue<impl AsMut<StreamPair<F>>>,
    end: End,
    max_len: usize,
    peek: bool,
    stop_when_empty: bool,
    check_creds: bool,
    expected_sender: Option<UnixUcred>,
    copy_out: impl FnMut(usize, &[u8], &[u8]) -> Result<(), (usize, u32)>,
    on_owned: impl FnOnce(Ancillary<F>) -> (R, G),
    on_peeked: impl FnOnce(&Ancillary<F>) -> Result<R, u32>,
) -> Result<StreamStep<R>, u32> {
    let step = {
        let mut g = pair.lock();
        let p = g.as_mut();
        // Linux v6.12 net/unix/af_unix.c:2819-2828 returns a
        // completed short read before sock_error consumes a reset.
        // Leave it pending for the next recv (including MSG_PEEK).
        if stop_when_empty && p.readable_bytes(end) == 0 {
            return Ok(StreamStep::Eof);
        }
        if check_creds && expected_sender.is_some_and(|exp| p.peek_sender(end).is_some_and(|s| s != exp)) {
            return Ok(StreamStep::CredChanged);
        }
        let peer = end.peer();
        let before_space = p.send_space(peer);
        match p.recv_with(end, max_len, peek, check_creds, copy_out) {
            Ok(StreamRecvOutcome::Data { bytes, sender, ancillary, wake_writer, faulted }) => {
                let (rights, guard_drop) = extract_recv_ancillary(ancillary, on_owned, on_peeked)?;
                let unblocked = stream_space_opened(before_space, p.send_space(peer));
                Ok((
                    StreamStep::Copied { copied: bytes, faulted, wake_peer: wake_writer || unblocked, sender, rights },
                    guard_drop,
                ))
            }
            Ok(StreamRecvOutcome::Eof | StreamRecvOutcome::ZeroBuffer) => Ok((StreamStep::Eof, None)),
            Ok(StreamRecvOutcome::Reset) => Err(errno::ECONNRESET),
            Ok(StreamRecvOutcome::WouldBlock) => Err(errno::EAGAIN),
            Err(e) => Err(e),
        }
    };
    match step {
        Ok((done, guard_drop)) => {
            drop(guard_drop);
            Ok(done)
        }
        Err(e) => Err(e),
    }
}

struct SeqpacketDequeue<S, R> {
    copied: usize,
    full_len: usize,
    truncated: bool,
    cred: UnixUcred,
    sender: Option<S>,
    rights: R,
    wake_writer: bool,
    unblocked: bool,
}

/// State extracted from a datagram or seqpacket message discarded on a
/// non-peek user-copy fault, to be refunded, woken, and drained after Lock 0.
#[must_use = "discarded message holds sender budget and rights that must be refunded and drained"]
struct DiscardedMsg<S, R> {
    full_len: usize,
    sender: S,
    rights: R,
    wake: bool,
}

/// Error from one lock-scoped datagram or seqpacket receive step.
enum OnceErr<S, R> {
    /// Queue error (`EAGAIN`, `ECONNRESET`, or `MSG_PEEK` rights clone failure).
    Errno(u32),
    /// User-buffer copy failed; `discarded: None` means `MSG_PEEK` (message
    /// still queued), `Some` means it was dequeued and must be cleaned up.
    CopyFault { err: u32, discarded: Option<DiscardedMsg<S, R>> },
}

/// Detach ancillary rights and payload from a dequeued message discarded on a
/// non-peek copy fault (infallible by type, so no sender budget or fd can leak).
fn discard_faulted_msg<F, A, S, R: Default, G>(
    err: u32,
    mut dgram: Datagram<F, A, S>,
    wake: bool,
    on_owned: impl FnOnce(Ancillary<F>) -> (R, G),
) -> (OnceErr<S, R>, DeferredUnlock<G>) {
    let full_len = dgram.len();
    let (rights, guard_drop) = match dgram.ancillary.take() {
        Some(anc) => {
            let (r, g) = on_owned(anc);
            (r, Some(g))
        }
        None => (R::default(), None),
    };
    (
        OnceErr::CopyFault { err, discarded: Some(DiscardedMsg { full_len, sender: dgram.sender, rights, wake }) },
        DeferredUnlock { reclaimed: Some(dgram.payload), guard_drop },
    )
}

#[allow(clippy::too_many_arguments)]
fn recv_seqpacket_once<F, S, R: Default, G>(
    pair: &GcQueue<impl AsMut<SeqpacketPair<F, S>>>,
    end: End,
    max_len: usize,
    peek: bool,
    copy: impl FnOnce(&[u8]) -> Result<(), u32>,
    on_owned: impl FnOnce(Ancillary<F>) -> (R, G),
    on_peeked: impl FnOnce(&Ancillary<F>) -> Result<R, u32>,
) -> Result<Option<SeqpacketDequeue<S, R>>, OnceErr<S, R>> {
    let step = {
        let mut g = pair.lock();
        let p = g.as_mut();
        let was_blocked = !p.can_admit(end.peer());
        match p.recv_with(end, max_len, peek, copy) {
            Ok(SeqpacketRecvOutcome::Data {
                copied,
                full_len,
                truncated,
                cred,
                sender,
                ancillary,
                wake_writer,
                reclaimed,
            }) => {
                let owned_sender = sender.into_owned();
                match extract_recv_ancillary(ancillary, on_owned, on_peeked) {
                    Ok((rights, guard_drop)) => {
                        let unblocked = !peek && was_blocked && p.can_admit(end.peer());
                        Ok(Some((
                            SeqpacketDequeue {
                                copied,
                                full_len,
                                truncated,
                                cred,
                                sender: owned_sender,
                                rights,
                                wake_writer,
                                unblocked,
                            },
                            DeferredUnlock { reclaimed, guard_drop },
                        )))
                    }
                    Err(e) => {
                        debug_assert!(
                            reclaimed.is_none() && owned_sender.is_none(),
                            "owned ancillary extraction is infallible"
                        );
                        Err((OnceErr::Errno(e), DeferredUnlock { reclaimed, guard_drop: None }))
                    }
                }
            }
            Ok(SeqpacketRecvOutcome::Reset) => Err((OnceErr::Errno(errno::ECONNRESET), DeferredUnlock::none())),
            Ok(SeqpacketRecvOutcome::Eof) => Ok(None),
            Ok(SeqpacketRecvOutcome::WouldBlock) => Err((OnceErr::Errno(errno::EAGAIN), DeferredUnlock::none())),
            Err(SeqpacketCopyFault::Peeked(err)) => {
                Err((OnceErr::CopyFault { err, discarded: None }, DeferredUnlock::none()))
            }
            Err(SeqpacketCopyFault::Consumed { error, discarded, wake_writer }) => {
                let wake = wake_writer || (was_blocked && p.can_admit(end.peer()));
                Err(discard_faulted_msg(error, discarded, wake, on_owned))
            }
        }
    };
    match step {
        Ok(Some((done, deferred))) => {
            deferred.finish();
            Ok(Some(done))
        }
        Ok(None) => Ok(None),
        Err((err, deferred)) => {
            deferred.finish();
            Err(err)
        }
    }
}

struct DgramDequeue<S, R> {
    copied: usize,
    full_len: usize,
    truncated: bool,
    from: Option<SockAddr>,
    cred: UnixUcred,
    sender: Option<S>,
    rights: R,
    wake_writers: bool,
}

#[allow(clippy::too_many_arguments)]
fn recv_dgram_once<F, A, S, R: Default, G>(
    queue: &GcQueue<impl AsMut<DgramQueue<F, A, S>>>,
    max_len: usize,
    peek: bool,
    nonblock: bool,
    sender_from: impl FnOnce(&S) -> Option<SockAddr>,
    copy: impl FnOnce(&[u8]) -> Result<(), u32>,
    on_owned: impl FnOnce(Ancillary<F>) -> (R, G),
    on_peeked: impl FnOnce(&Ancillary<F>) -> Result<R, u32>,
) -> Result<Option<DgramDequeue<S, R>>, OnceErr<S, R>> {
    let step = {
        let mut g = queue.lock();
        match g.as_mut().recv_with(max_len, peek, copy) {
            Ok(DgramRecvOutcome::Data {
                copied,
                full_len,
                truncated,
                sender,
                cred,
                ancillary,
                wake_writers,
                reclaimed,
                ..
            }) => {
                // Read the sender's live bound address under Lock 0 (Lock 0 ->
                // level-10c leaf), matching `unix_copy_addr(msg, skb->sk)`
                // (Linux v6.12 net/unix/af_unix.c:2404-2412,2466-2471).
                let from = sender_from(sender.as_ref());
                let owned_sender = sender.into_owned();
                match extract_recv_ancillary(ancillary, on_owned, on_peeked) {
                    Ok((rights, guard_drop)) => Ok(Some((
                        DgramDequeue {
                            copied,
                            full_len,
                            truncated,
                            from,
                            cred,
                            sender: owned_sender,
                            rights,
                            wake_writers,
                        },
                        DeferredUnlock { reclaimed, guard_drop },
                    ))),
                    Err(e) => {
                        debug_assert!(
                            reclaimed.is_none() && owned_sender.is_none(),
                            "owned ancillary extraction is infallible"
                        );
                        Err((OnceErr::Errno(e), DeferredUnlock { reclaimed, guard_drop: None }))
                    }
                }
            }
            Ok(DgramRecvOutcome::Reset) => Err((OnceErr::Errno(errno::ECONNRESET), DeferredUnlock::none())),
            // Linux v6.12 `unix_dgram_recvmsg`: empty + SHUT_RD returns 0 blocking, -EAGAIN nonblocking.
            Ok(DgramRecvOutcome::Eof) => {
                if nonblock {
                    Err((OnceErr::Errno(errno::EAGAIN), DeferredUnlock::none()))
                } else {
                    Ok(None)
                }
            }
            Ok(DgramRecvOutcome::WouldBlock) => Err((OnceErr::Errno(errno::EAGAIN), DeferredUnlock::none())),
            Err(DgramCopyFault::Peeked(err)) => {
                Err((OnceErr::CopyFault { err, discarded: None }, DeferredUnlock::none()))
            }
            Err(DgramCopyFault::Consumed { error, discarded, wake_writers }) => {
                Err(discard_faulted_msg(error, discarded, wake_writers, on_owned))
            }
        }
    };
    match step {
        Ok(Some((done, deferred))) => {
            deferred.finish();
            Ok(Some(done))
        }
        Ok(None) => Ok(None),
        Err((err, deferred)) => {
            deferred.finish();
            Err(err)
        }
    }
}

impl UnixSocket {
    fn build(transport: UnixTransport, poll: KernelPollHead) -> Arc<Self> {
        Self::build_in(transport, poll, super::namespace::current())
    }
    fn build_in(transport: UnixTransport, poll: KernelPollHead, namespace: Arc<super::namespace::NetNs>) -> Arc<Self> {
        let unix_type = transport.unix_type();
        Arc::new_cyclic(|weak| Self {
            id: NEXT_UNIX_ID.fetch_add(1, Ordering::Relaxed),
            namespace,
            unix_type,
            poll,
            transport,
            self_weak: Weak::clone(weak),
            gc_slot: unix_gc::GcSlot::new(),
        })
    }

    pub(super) fn gc_slot(&self) -> &unix_gc::GcSlot {
        &self.gc_slot
    }

    /// Clone a listener's pending connections into `conns`, pre-allocating
    /// outside the listener's Lock 0 so no allocation happens under Lock 0.
    fn snapshot_listener_conns_into<P: ConnPair>(
        held: &GcHeld<'_>,
        l: &UnixListener<Arc<UnixConn<P>>>,
        conns: &mut Vec<Arc<UnixConn<P>>>,
    ) {
        loop {
            conns.clear();
            let need = l.inner.gc_lock(held).listener.pending_len();
            if need == 0 {
                return;
            }
            if conns.capacity() < need {
                conns.reserve(need);
            }
            let g = l.inner.gc_lock(held);
            if g.listener.pending_len() <= conns.capacity() {
                conns.extend(g.listener.pending().cloned());
                return;
            }
        }
    }

    fn snapshot_listener_conns<P: ConnPair>(
        held: &GcHeld<'_>,
        l: &UnixListener<Arc<UnixConn<P>>>,
    ) -> Vec<Arc<UnixConn<P>>> {
        let mut conns = Vec::new();
        Self::snapshot_listener_conns_into(held, l, &mut conns);
        conns
    }

    /// Test seam exercising [`Self::snapshot_listener_conns_into`] with a
    /// caller-supplied initial capacity.
    #[cfg(feature = "ktest")]
    pub(super) fn ktest_snapshot_listener_with_cap(
        &self,
        held: &GcHeld<'_>,
        initial_cap: usize,
    ) -> Option<(usize, usize)> {
        let UnixTransport::Stream(st) = &self.transport else {
            return None;
        };
        let ConnPhase::Listening(l) = Self::phase_of(st) else {
            return None;
        };
        let mut conns = Vec::with_capacity(initial_cap);
        Self::snapshot_listener_conns_into(held, &l, &mut conns);
        Some((conns.len(), conns.capacity()))
    }

    fn gc_walk_pair<P: ConnPair>(held: &GcHeld<'_>, state: &SpinLock<ConnState<P>>, f: &mut dyn FnMut(&InFlightFile)) {
        match Self::phase_of(state) {
            ConnPhase::Connected { conn, end } => conn.pair.gc_lock(held).for_each_queued_fd(end, f),
            ConnPhase::Listening(l) => {
                let conns = Self::snapshot_listener_conns(held, &l);
                for conn in &conns {
                    conn.pair.gc_lock(held).for_each_queued_fd(End::B, f);
                }
            }
            _ => {}
        }
    }

    fn purge_conn_end<P: ConnPair>(held: &GcHeld<'_>, conn: &UnixConn<P>, end: End, batch: &mut PurgeBatch) {
        let (undel, wake_peer, old_reg) = conn.pair.gc_lock(held).purge_recv(end);
        drop(old_reg);
        if wake_peer {
            // Linux v6.12 net/unix/af_unix.c:1872-1885 (`unix_destruct_scm` ->
            // `sock_wfree` -> `unix_write_space` at 559) wakes peer writers
            // when purged skbs free send space.
            batch.wakes.push((conn.poll_for(end.peer()).clone(), PollMask::OUT | PollMask::WRNORM));
        }
        P::drain_undelivered_rights(undel, &mut batch.rights);
    }

    fn gc_purge_pair<P: ConnPair>(held: &GcHeld<'_>, state: &SpinLock<ConnState<P>>, batch: &mut PurgeBatch) {
        match Self::phase_of(state) {
            ConnPhase::Connected { conn, end } => Self::purge_conn_end(held, &conn, end, batch),
            ConnPhase::Listening(l) => {
                let conns = Self::snapshot_listener_conns(held, &l);
                for conn in &conns {
                    Self::purge_conn_end(held, conn, End::B, batch);
                }
            }
            _ => {}
        }
    }

    /// Visit every in-flight `SCM_RIGHTS` file reference queued in this
    /// socket's receive queue (or in a listener's pending connections' server
    /// receive queues), taking one Lock 0 at a time (for `unix_gc`).
    pub(super) fn gc_for_each_queued_fd(&self, held: &GcHeld<'_>, mut f: impl FnMut(&InFlightFile)) {
        match &self.transport {
            UnixTransport::Stream(st) => Self::gc_walk_pair(held, st, &mut f),
            UnixTransport::Seqpacket(st) => Self::gc_walk_pair(held, st, &mut f),
            UnixTransport::Dgram { ep, .. } => ep.queue.gc_lock(held).queue.for_each_queued_fd(f),
        }
    }

    /// Empty this socket's receive queue(s) without altering shutdown, close,
    /// or reset state, unregistering drained fds from `UNIX_INFLIGHT` under
    /// Lock 0 and collecting detached rights/refunds into `batch` to be
    /// applied and dropped after `UNIX_GC` is released.
    pub(super) fn gc_purge(&self, held: &GcHeld<'_>, batch: &mut PurgeBatch) {
        match &self.transport {
            UnixTransport::Stream(st) => Self::gc_purge_pair(held, st, batch),
            UnixTransport::Seqpacket(st) => Self::gc_purge_pair(held, st, batch),
            UnixTransport::Dgram { ep, .. } => {
                let (mut purged, old_reg) = {
                    let mut g = ep.queue.gc_lock(held);
                    let old_reg = g.unregister_inflight();
                    (g.queue.purge(), old_reg)
                };
                drop(old_reg);
                if purged.wake_writers() {
                    batch.wakes.push((ep.write_waiter.0.clone(), PollMask::OUT));
                }
                while let Some(mut item) = purged.pop_next() {
                    let len = item.len();
                    if let Some(mut anc) = item.ancillary.take() {
                        batch.rights.extend(anc.drain_fds());
                    }
                    batch.dgram_refunds.push((item.sender, len));
                    dispose((item.payload, item.ancillary));
                }
                dispose(purged);
            }
        }
    }

    /// Autobind an unbound socket when `SO_PASSCRED` is set (Linux v6.12
    /// `net/unix/af_unix.c`: `unix_dgram_connect` 1434-1438,
    /// `unix_stream_connect` 1555-1559, `unix_dgram_sendmsg` 2006-2010, and
    /// `unix_seqpacket_sendmsg` handing off to `unix_dgram_sendmsg` at 2390).
    fn autobind_if_passcred(&self) -> Result<(), u32> {
        let need = self.with_common_mut(|common, closed| {
            if common.passcred && matches!(common.bind, Bind::Unbound) && !closed {
                common.bind = Bind::Binding;
                true
            } else {
                false
            }
        });
        if need {
            self.finish_bind(self.bind_autobind())?;
        }
        Ok(())
    }

    fn new_unbound(kind: SockKind) -> Result<Arc<Self>, u32> {
        let common = UnixCommon::new(Bind::Unbound, DEFAULT_SNDBUF);
        let transport = match UnixType::from_sock_kind(kind)? {
            UnixType::Stream => UnixTransport::Stream(SpinLock::new(ConnState {
                common,
                pending_shutdown: PendingShutdown::default(),
                phase: ConnPhase::Idle,
            })),
            UnixType::Seqpacket => UnixTransport::Seqpacket(SpinLock::new(ConnState {
                common,
                pending_shutdown: PendingShutdown::default(),
                phase: ConnPhase::Idle,
            })),
            UnixType::Dgram => UnixTransport::Dgram {
                ep: Arc::new(UnixDgramEndpoint::try_new(DEFAULT_SNDBUF)?),
                state: SpinLock::new(DgramSockState { common, dgram: DgramState::new() }),
            },
        };
        Ok(Self::build(transport, KernelPollHead::new()))
    }

    /// Build the accepted server-side socket for `conn`, inheriting the
    /// listener's `SO_PASSCRED` flag as Linux v6.12 `unix_accept`
    /// (`net/unix/af_unix.c:1782`) does via `unix_sock_inherit_flags`
    /// (`net/unix/af_unix.c:1735-1744`).
    fn new_accepted<P: ConnPair>(
        conn: Arc<UnixConn<P>>,
        local_name: UnixName,
        sndbuf: usize,
        passcred: bool,
        namespace: Arc<super::namespace::NetNs>,
    ) -> Arc<Self> {
        let poll = conn.poll_for(End::B).clone();
        let bind =
            if local_name == UnixName::Unnamed { Bind::Unbound } else { Bind::Bound(BoundAddr::Inherited(local_name)) };
        let mut common = UnixCommon::new(bind, sndbuf);
        common.passcred = passcred;
        conn.passcred[end_index(End::B)].store(passcred, Ordering::Relaxed);
        let transport = P::transport(SpinLock::new(ConnState {
            common,
            pending_shutdown: PendingShutdown::default(),
            phase: ConnPhase::Connected { conn, end: End::B },
        }));
        Self::build_in(transport, poll, namespace)
    }

    fn new_pair(kind: SockKind) -> Result<(Arc<Self>, Arc<Self>), u32> {
        match UnixType::from_sock_kind(kind)? {
            UnixType::Stream => Self::pair_sockets::<StreamPairCharged>(),
            UnixType::Seqpacket => Self::pair_sockets::<SeqpacketPairCharged>(),
            UnixType::Dgram => {
                let ep_a = Arc::new(UnixDgramEndpoint::try_new(DEFAULT_SNDBUF)?);
                let ep_b = Arc::new(UnixDgramEndpoint::try_new(DEFAULT_SNDBUF)?);
                let a = Self::build(
                    UnixTransport::Dgram {
                        ep: ep_a.clone(),
                        state: SpinLock::new(DgramSockState {
                            common: UnixCommon::new(Bind::Unbound, DEFAULT_SNDBUF),
                            dgram: DgramState::new(),
                        }),
                    },
                    KernelPollHead::new(),
                );
                let b = Self::build(
                    UnixTransport::Dgram {
                        ep: ep_b.clone(),
                        state: SpinLock::new(DgramSockState {
                            common: UnixCommon::new(Bind::Unbound, DEFAULT_SNDBUF),
                            dgram: DgramState::new(),
                        }),
                    },
                    KernelPollHead::new(),
                );
                let cred = current_peercred();
                for (sock, peer, peer_ep) in [(&a, &b, &ep_b), (&b, &a, &ep_a)] {
                    let handle = sock.dgram_peer_handle(peer_ep, peer);
                    if let UnixTransport::Dgram { state, .. } = &sock.transport {
                        let mut st = state.lock();
                        st.dgram.peer.connect(handle);
                        st.dgram.peer_cred = Some(cred);
                    }
                }
                Ok((a, b))
            }
        }
    }

    fn with_common<R>(&self, f: impl FnOnce(&UnixCommon, bool) -> R) -> R {
        match &self.transport {
            UnixTransport::Stream(st) => {
                let st = st.lock();
                f(&st.common, matches!(st.phase, ConnPhase::Closed))
            }
            UnixTransport::Seqpacket(st) => {
                let st = st.lock();
                f(&st.common, matches!(st.phase, ConnPhase::Closed))
            }
            UnixTransport::Dgram { state, .. } => {
                let st = state.lock();
                f(&st.common, st.dgram.closed)
            }
        }
    }

    fn with_common_mut<R>(&self, f: impl FnOnce(&mut UnixCommon, bool) -> R) -> R {
        match &self.transport {
            UnixTransport::Stream(st) => {
                let mut st = st.lock();
                let closed = matches!(st.phase, ConnPhase::Closed);
                f(&mut st.common, closed)
            }
            UnixTransport::Seqpacket(st) => {
                let mut st = st.lock();
                let closed = matches!(st.phase, ConnPhase::Closed);
                f(&mut st.common, closed)
            }
            UnixTransport::Dgram { state, .. } => {
                let mut st = state.lock();
                let closed = st.dgram.closed;
                f(&mut st.common, closed)
            }
        }
    }

    fn dgram_peer_handle(&self, target_ep: &UnixDgramEndpoint, target: &Arc<Self>) -> DgramPeerHandle {
        let relay = Arc::new(DgramPeerWake { poll: self.poll.clone(), defer: DeferSlot::new() });
        let guard = target_ep.write_waiter.0.subscribe(Arc::new(DgramPeerWaker(relay)));
        DgramPeerHandle { id: target.id, sock: target.clone(), _wake_guard: Arc::new(guard) }
    }

    fn bound_unix_name(&self) -> UnixName {
        self.with_common(|c, _| c.bind.name())
    }

    fn dgram_connected_peer_id(&self) -> Option<u64> {
        match &self.transport {
            UnixTransport::Dgram { state, .. } => state.lock().dgram.peer.peer().map(|p| p.id),
            _ => None,
        }
    }

    fn dgram_may_accept_from(&self, sender_id: u64) -> (bool, bool) {
        match &self.transport {
            UnixTransport::Dgram { state, .. } => {
                let st = state.lock();
                (
                    st.dgram.peer.peer().is_none_or(|p| p.id == sender_id),
                    self.id == sender_id || st.dgram.peer.peer().is_some_and(|p| p.id == sender_id),
                )
            }
            _ => (false, false),
        }
    }

    /// Reconnect/AF_UNSPEC cleanup, distinct from close:
    /// Linux v6.12 `net/unix/af_unix.c:623-642` (`unix_dgram_disconnected`).
    fn dgram_disconnected(&self, ep: &UnixDgramEndpoint, old_peer: &Arc<UnixSocket>) {
        let (purged, old_reg) = {
            let mut g = ep.queue.lock();
            let old_reg = g.unregister_inflight();
            (g.queue.purge(), old_reg)
        };
        drop(old_reg);
        if purged.wake_writers() {
            ep.write_waiter.0.notify(PollMask::OUT);
        }
        let had_dropped = purged.had_dropped();
        drain_undelivered(purged);
        if had_dropped
            && old_peer.dgram_connected_peer_id() == Some(self.id)
            && let UnixTransport::Dgram { ep: peer_ep, .. } = &old_peer.transport
        {
            peer_ep.queue.lock().queue.set_reset();
            old_peer.poll.notify(PollMask::ERR);
        }
    }

    fn finish_bind(&self, result: Result<BoundAddr, u32>) -> Result<(), u32> {
        enum Publish {
            None,
            Closed(BoundAddr),
            Stream(Arc<UnixConn<StreamPairCharged>>, End, UnixName),
            Seqpacket(Arc<UnixConn<SeqpacketPairCharged>>, End, UnixName),
            Dgram(Arc<UnixDgramEndpoint>, UnixName),
        }

        let action = match &self.transport {
            UnixTransport::Stream(st) => {
                let mut st = st.lock();
                st.common.bind = Bind::Unbound;
                let bound = result?;
                if matches!(st.phase, ConnPhase::Closed) {
                    Publish::Closed(bound)
                } else {
                    st.common.bind = Bind::Bound(bound);
                    if let ConnPhase::Connected { conn, end } = &st.phase {
                        Publish::Stream(conn.clone(), *end, bound.unix_name())
                    } else {
                        Publish::None
                    }
                }
            }
            UnixTransport::Seqpacket(st) => {
                let mut st = st.lock();
                st.common.bind = Bind::Unbound;
                let bound = result?;
                if matches!(st.phase, ConnPhase::Closed) {
                    Publish::Closed(bound)
                } else {
                    st.common.bind = Bind::Bound(bound);
                    if let ConnPhase::Connected { conn, end } = &st.phase {
                        Publish::Seqpacket(conn.clone(), *end, bound.unix_name())
                    } else {
                        Publish::None
                    }
                }
            }
            UnixTransport::Dgram { ep, state } => {
                let mut st = state.lock();
                st.common.bind = Bind::Unbound;
                let bound = result?;
                if st.dgram.closed {
                    Publish::Closed(bound)
                } else {
                    st.common.bind = Bind::Bound(bound);
                    Publish::Dgram(ep.clone(), bound.unix_name())
                }
            }
        };
        match action {
            Publish::None => Ok(()),
            Publish::Closed(bound) => {
                unregister_bound(bound, &self.self_weak);
                Err(errno::EINVAL)
            }
            // Publish late bind outside the socket state lock so peer `getpeername`
            // and `recvfrom` see it live without nesting level-10c locks
            // (af_unix.c:1787-1820,2402-2410).
            Publish::Stream(conn, end, name) => {
                conn.set_name_for(end, name);
                Ok(())
            }
            Publish::Seqpacket(conn, end, name) => {
                conn.set_name_for(end, name);
                Ok(())
            }
            Publish::Dgram(ep, name) => {
                *ep.bound_name.lock() = name;
                Ok(())
            }
        }
    }

    fn bind_autobind(&self) -> Result<BoundAddr, u32> {
        let kind = self.unix_type.to_raw();
        // unix_autobind drops the hash lock between attempts (af_unix.c:1225-1244).
        for _ in 0..(1u32 << 20) {
            let num = AUTOBIND_NEXT.fetch_add(1, Ordering::Relaxed) & 0xF_FFFF;
            let UnixName::Abstract(bytes) =
                UnixName::abstract_name(&format_autobind_hex(num)).expect("5 hex bytes fit")
            else {
                unreachable!()
            };
            let key = AbstractKey(bytes, kind, self.namespace.id());
            let mut map = UNIX_ABSTRACT.lock();
            if map.get(&key).is_none_or(|w| w.strong_count() == 0) {
                map.insert(key, Weak::clone(&self.self_weak));
                return Ok(BoundAddr::Abstract(key));
            }
        }
        Err(errno::ENOSPC)
    }

    fn bind_abstract(&self, bytes: UnixBytes) -> Result<BoundAddr, u32> {
        // unix_abstract_hash includes the socket type (af_unix.c:221-230).
        let key = AbstractKey(bytes, self.unix_type.to_raw(), self.namespace.id());
        let mut map = UNIX_ABSTRACT.lock();
        if map.get(&key).is_some_and(|w| w.strong_count() > 0) {
            return Err(errno::EADDRINUSE);
        }
        map.insert(key, Weak::clone(&self.self_weak));
        Ok(BoundAddr::Abstract(key))
    }

    fn bind_path(&self, bytes: UnixBytes) -> Result<BoundAddr, u32> {
        let inode = mknod_unix_path(bytes.as_bytes())?;
        let key = (inode.dev_id(), inode.ino());
        let old = {
            let mut map = UNIX_BOUND.lock();
            let replace = map
                .get(&key)
                .is_none_or(|entry| entry.socket.strong_count() == 0 || entry.inode.lock_id() != inode.lock_id());
            debug_assert!(replace, "live binding for the same VFS inode");
            if !replace {
                return Err(errno::EADDRINUSE);
            }
            map.insert(key, BoundSocket { socket: Weak::clone(&self.self_weak), inode })
        };
        drop(old); // final inode drop can take VFS locks
        Ok(BoundAddr::Path { name: bytes, key })
    }

    fn connect_pair<P: ConnPair>(
        &self,
        state: &SpinLock<ConnState<P>>,
        target_name: &UnixName,
        nonblock: bool,
    ) -> Result<(), u32> {
        let sndtimeo = {
            let mut st = state.lock();
            match st.phase {
                ConnPhase::Idle => st.phase = ConnPhase::Connecting,
                ConnPhase::Connecting => return Err(errno::EALREADY),
                ConnPhase::Connected { .. } => return Err(errno::EISCONN),
                _ => return Err(errno::EINVAL),
            }
            st.common.sndtimeo
        };
        let deadline = timeout_to_deadline(sndtimeo);
        let result = (|| {
            // Linux v6.12 net/unix/af_unix.c:1555-1559: autobind if SO_PASSCRED.
            self.autobind_if_passcred()?;
            // Linux v6.12 net/unix/af_unix.c:1581,1614 restarts `unix_find_other`
            // after `unix_wait_for_peer`, never carrying a stale listener across a wait.
            let mut pending: Option<Arc<UnixConn<P>>> = None;
            let mut pending_target_id: u64 = 0;
            loop {
                let target = lookup_unix_target(target_name, P::UNIX_TYPE, self.namespace.id())?;
                let Some(target_state) = P::conn_state(&target.transport) else {
                    return Err(errno::EPROTOTYPE);
                };
                let listener = {
                    let st = target_state.lock();
                    match &st.phase {
                        ConnPhase::Listening(l) => l.clone(),
                        _ => return Err(errno::ECONNREFUSED),
                    }
                };
                let conn = match pending.take() {
                    Some(c) if pending_target_id == target.id => c,
                    _ => {
                        let cur_client_sndbuf = state.lock().common.sndbuf_limit;
                        // Linux v6.12 `unix_stream_connect` creates `newsk` via
                        // `unix_create1` with the default `sk_sndbuf` (the
                        // listener's `SO_SNDBUF` is not inherited).
                        let charged = P::try_new(cur_client_sndbuf, DEFAULT_SNDBUF)?;
                        Arc::new(UnixConn {
                            pair: GcQueue::new(charged),
                            polls: [self.poll.clone(), KernelPollHead::new()],
                            peer_creds: [listener.cred, current_peercred()],
                            passcred: [AtomicBool::new(false), AtomicBool::new(true)],
                            names: [SpinLock::new(UnixName::Unnamed), SpinLock::new(listener.local_name)],
                        })
                    }
                };
                // Lock order: Lock 0 (`listener.inner`) -> one level-10c leaf at
                // a time (`target_state`, then client `state`). `Arc::get_mut`
                // updates the unshared pair without extra locks so state (pending
                // shutdown, client SO_SNDBUF, bound name; credentials were set
                // when `conn` was built) is complete before `conn` is enqueued,
                // so any acceptor sees it (Linux v6.12 `unix_stream_connect`).
                let mut had_pending_shutdown = false;
                let connect_res = {
                    let mut g = listener.inner.lock();
                    // af_unix.c:1604-1607: a receive-shut listener refuses.
                    if target_state.lock().pending_shutdown.is_read() {
                        Err((errno::ECONNREFUSED, conn))
                    } else {
                        g.listener.connect_with(conn, |conn| {
                            let mut st = state.lock();
                            if !matches!(st.phase, ConnPhase::Connecting) {
                                // Client was released concurrently while Connecting.
                                return Err(errno::EINVAL);
                            }
                            let conn_mut = Arc::get_mut(conn).expect("unshared pending connection");
                            conn_mut.pair.get_mut().apply_pre_connect(st.common.sndbuf_limit, st.pending_shutdown)?;
                            conn_mut.passcred[end_index(End::A)].store(st.common.passcred, Ordering::Relaxed);
                            had_pending_shutdown = st.pending_shutdown.is_any();
                            *conn_mut.names[end_index(End::A)].get_mut() = st.common.bind.name();
                            st.phase = ConnPhase::Connected { conn: Arc::clone(conn), end: End::A };
                            Ok(())
                        })
                    }
                };
                // Any returned `conn` drops here, outside `listener.inner` and `state`.
                match connect_res {
                    Ok(ConnectOutcome::Queued) => {
                        target.poll.notify(PollMask::IN | PollMask::RDNORM);
                        self.poll.notify(if had_pending_shutdown {
                            PEER_HUP
                        } else {
                            PollMask::OUT | PollMask::WRNORM
                        });
                        return Ok(());
                    }
                    Ok(ConnectOutcome::Refused(_)) => return Err(errno::ECONNREFUSED),
                    Ok(ConnectOutcome::WouldBlock(returned)) => {
                        pending = Some(returned);
                        pending_target_id = target.id;
                        if nonblock {
                            return Err(errno::EAGAIN);
                        }
                        block_on(&listener.connect_waiter, deadline, || {
                            let ready = {
                                let g = listener.inner.lock();
                                !g.listener.is_full() || g.listener.is_closed()
                            };
                            ready || target_state.lock().pending_shutdown.is_read()
                        })?;
                    }
                    Err((err, _)) => return Err(err),
                }
            }
        })();
        result.inspect_err(|_| {
            let mut st = state.lock();
            if matches!(st.phase, ConnPhase::Connecting) {
                st.phase = ConnPhase::Idle;
            }
        })
    }

    fn connect_dgram(
        &self,
        ep: &UnixDgramEndpoint,
        state: &SpinLock<DgramSockState>,
        target_name: &UnixName,
    ) -> Result<(), u32> {
        // Linux v6.12 net/unix/af_unix.c:1434-1438: autobind if SO_PASSCRED.
        self.autobind_if_passcred()?;
        let target = lookup_unix_target(target_name, UnixType::Dgram, self.namespace.id())?;
        let UnixTransport::Dgram { ep: target_ep, .. } = &target.transport else {
            return Err(errno::EPROTOTYPE);
        };
        if target_ep.queue.lock().queue.is_closed() {
            return Err(errno::ECONNREFUSED);
        }
        if !target.dgram_may_accept_from(self.id).0 {
            return Err(errno::EPERM);
        }
        let handle = self.dgram_peer_handle(target_ep, &target);
        let old_peer = {
            let mut st = state.lock();
            if st.dgram.closed {
                return Err(errno::EINVAL);
            }
            // unix_dgram_connect does not install credentials;
            // only listen/stream connect/socketpair do (af_unix.c:801,1652,1683,1725).
            st.dgram.peer.connect(handle)
        };
        if let Some(old) = old_peer
            && old.id != target.id
        {
            self.dgram_disconnected(ep, &old.sock);
        }
        // Wake senders blocked on this socket's receive queue: connecting may
        // reject non-peer senders (-EPERM) or make the new peer mutual.
        ep.write_waiter.0.notify(PollMask::OUT);
        self.poll.notify(PollMask::OUT | PollMask::WRNORM);
        Ok(())
    }

    fn listen_pair<P: ConnPair>(&self, state: &SpinLock<ConnState<P>>, backlog: i32) -> Result<(), u32> {
        let name = {
            let st = state.lock();
            match &st.phase {
                ConnPhase::Listening(listener) => {
                    let listener = listener.clone();
                    drop(st);
                    return listener.update_backlog(backlog);
                }
                ConnPhase::Idle => st.common.bind.bound().ok_or(errno::EINVAL)?.unix_name(),
                _ => return Err(errno::EINVAL),
            }
        };
        let listener = Arc::new(UnixListener::try_new(backlog, current_peercred(), name)?);
        let mut st = state.lock();
        match &mut st.phase {
            phase @ ConnPhase::Idle => {
                *phase = ConnPhase::Listening(listener);
                Ok(())
            }
            ConnPhase::Listening(existing) => {
                let existing = existing.clone();
                drop(st);
                existing.update_backlog(backlog)
            }
            _ => Err(errno::EINVAL),
        }
    }

    fn accept_pair<P: ConnPair>(
        &self,
        state: &SpinLock<ConnState<P>>,
        nonblock: bool,
    ) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
        let (listener, deadline) = {
            let st = state.lock();
            let ConnPhase::Listening(listener) = &st.phase else {
                return Err(errno::EINVAL);
            };
            (listener.clone(), timeout_to_deadline(st.common.rcvtimeo))
        };
        let conn = listener.accept(nonblock, || self.wait_for_accept(state, &listener, deadline))?;
        let peer_name = conn.peer_name_for(End::B);
        let sndbuf = conn.pair.lock().sndbuf(End::B);
        // Linux v6.12 `unix_accept` (net/unix/af_unix.c:1782) calls
        // `unix_sock_inherit_flags` (af_unix.c:1735-1744) after dequeuing the
        // connection, copying `SOCK_PASSCRED` live from the listener.
        let passcred = state.lock().common.passcred;
        Ok((
            Self::new_accepted(conn, listener.local_name, sndbuf, passcred, self.namespace.clone()),
            Some(SockAddr::Unix(peer_name)),
        ))
    }

    fn wait_for_accept<P: ConnPair>(
        &self,
        state: &SpinLock<ConnState<P>>,
        listener: &UnixListener<Arc<UnixConn<P>>>,
        deadline: Option<u64>,
    ) -> Result<(), u32> {
        let waiter = HeadPollable(self.poll.clone());
        block_on(&waiter, deadline, || {
            let readable = listener.inner.lock().listener.readable();
            readable || state.lock().pending_shutdown.is_read()
        })?;
        let shutdown = state.lock().pending_shutdown.is_read();
        if shutdown && !listener.inner.lock().listener.readable() {
            // Linux v6.12 net/core/datagram.c:104-106,294-305;
            // net/unix/af_unix.c:1767-1771 maps the empty shutdown result.
            return Err(errno::EINVAL);
        }
        Ok(())
    }

    fn poll_pair<P: ConnPair>(&self, state: &SpinLock<ConnState<P>>) -> PollMask {
        let (phase, pending) = {
            let st = state.lock();
            (st.phase.clone(), st.pending_shutdown)
        };
        phase.poll(pending)
    }

    fn shutdown_pair<P: ConnPair>(&self, state: &SpinLock<ConnState<P>>, how: UnixShutdownHow) {
        enum Target<P: ConnPair> {
            None,
            Connected(Arc<UnixConn<P>>, End),
            Listening(Arc<UnixListener<Arc<UnixConn<P>>>>),
        }
        let target = {
            let mut st = state.lock();
            // Linux v6.12 net/unix/af_unix.c:3031-3075 ORs sk_shutdown in any state.
            st.pending_shutdown.record(how);
            match &st.phase {
                ConnPhase::Connected { conn, end } => Target::Connected(conn.clone(), *end),
                ConnPhase::Listening(l) => Target::Listening(l.clone()),
                _ => Target::None,
            }
        };
        match target {
            Target::Connected(conn, end) => {
                conn.pair.lock().shutdown(end, how);
                conn.poll_for(end.peer()).notify(PEER_HUP);
            }
            Target::Listening(l) => {
                // Read shutdown makes a listener refuse connects (af_unix.c:1604-1607);
                // wake connecters sleeping on a full backlog.
                if matches!(how, UnixShutdownHow::Read | UnixShutdownHow::Both) {
                    l.connect_waiter.0.notify(PollMask::OUT | PollMask::HUP);
                }
            }
            Target::None => {}
        }
        self.poll.notify(PEER_HUP);
    }

    fn phase_of<P: ConnPair>(state: &SpinLock<ConnState<P>>) -> Phase<P> {
        state.lock().phase.clone()
    }

    fn set_pair_sndbuf<P: ConnPair>(
        &self,
        state: &SpinLock<ConnState<P>>,
        reported: usize,
        limit: usize,
    ) -> Result<bool, u32> {
        let connected = {
            let mut st = state.lock();
            if let ConnPhase::Connected { conn, end } = &st.phase {
                Some((conn.clone(), *end))
            } else {
                // Atomically update before `connect_pair` can read `common.sndbuf_limit`
                // under `state.lock()` during `Connecting -> Connected`.
                st.common.sndbuf = reported;
                st.common.sndbuf_limit = limit;
                return Ok(false);
            }
        };
        let (conn, end) = connected.expect("connected branch returned early");
        let mut pair = conn.pair.lock();
        let wake = pair.set_sndbuf(end, limit)?;
        // Publish the option only after the transport accepted it. Lock 0
        // precedes the level-10c options lock; neither guard crosses notify.
        let mut st = state.lock();
        st.common.sndbuf = reported;
        st.common.sndbuf_limit = limit;
        Ok(wake)
    }

    fn pair_error<P: ConnPair>(state: &SpinLock<ConnState<P>>) -> bool {
        Self::phase_of(state).connected().is_some_and(|(conn, end)| conn.pair.lock().take_error(end))
    }

    fn pair_fionread<P: ConnPair>(state: &SpinLock<ConnState<P>>) -> Result<usize, u32> {
        match Self::phase_of(state) {
            // Linux v6.12 net/unix/af_unix.c:3085-3086.
            ConnPhase::Listening(_) => Err(errno::EINVAL),
            ConnPhase::Connected { conn, end } => Ok(conn.pair.lock().fionread(end)),
            _ => Ok(0),
        }
    }

    fn pair_tiocoutq<P: ConnPair>(state: &SpinLock<ConnState<P>>) -> usize {
        // Linux v6.12 net/unix/af_unix.c `unix_ioctl` SIOCOUTQ returns
        // `sk_wmem_alloc_get(sk)` for every state (0 when unbound, listening,
        // or after the peer closes and purges its receive queue).
        match Self::phase_of(state) {
            ConnPhase::Connected { conn, end } => conn.pair.lock().tiocoutq(end),
            _ => 0,
        }
    }

    fn release_pair<P: ConnPair>(&self, state: &SpinLock<ConnState<P>>) {
        let (bound, phase) = {
            let mut st = state.lock();
            (st.common.bind.take(), core::mem::replace(&mut st.phase, ConnPhase::Closed))
        };
        if let Some(bound) = bound {
            unregister_bound(bound, &self.self_weak);
        }
        phase.release();
    }

    fn set_pair_passcred<P: ConnPair>(state: &SpinLock<ConnState<P>>, enabled: bool) {
        let mut st = state.lock();
        st.common.passcred = enabled;
        if let ConnPhase::Connected { conn, end } = &st.phase {
            conn.passcred[end_index(*end)].store(enabled, Ordering::Relaxed);
        }
    }

    fn pair_sockets<P: ConnPair>() -> Result<(Arc<Self>, Arc<Self>), u32> {
        let cred = current_peercred();
        let polls = [KernelPollHead::new(), KernelPollHead::new()];
        let conn = Arc::new(UnixConn {
            pair: GcQueue::new(P::try_new(DEFAULT_SNDBUF, DEFAULT_SNDBUF)?),
            polls: polls.clone(),
            peer_creds: [cred, cred],
            passcred: [AtomicBool::new(false), AtomicBool::new(false)],
            names: [SpinLock::new(UnixName::Unnamed), SpinLock::new(UnixName::Unnamed)],
        });
        let a = Self::build(
            P::transport(SpinLock::new(ConnState {
                common: UnixCommon::new(Bind::Unbound, DEFAULT_SNDBUF),
                pending_shutdown: PendingShutdown::default(),
                phase: ConnPhase::Connected { conn: conn.clone(), end: End::A },
            })),
            polls[0].clone(),
        );
        let b = Self::build(
            P::transport(SpinLock::new(ConnState {
                common: UnixCommon::new(Bind::Unbound, DEFAULT_SNDBUF),
                pending_shutdown: PendingShutdown::default(),
                phase: ConnPhase::Connected { conn, end: End::B },
            })),
            polls[1].clone(),
        );
        Ok((a, b))
    }

    fn send_stream(&self, state: &SpinLock<ConnState<StreamPairCharged>>, io: &mut SendIo<'_>) -> Result<usize, u32> {
        let (conn, end, sndtimeo) = {
            let st = state.lock();
            match &st.phase {
                ConnPhase::Connected { conn, end } => {
                    if io.named {
                        return Err(errno::EISCONN);
                    }
                    (conn.clone(), *end, st.common.sndtimeo)
                }
                _ => {
                    // Peer lookup precedes SHUT_WR and SIGPIPE in Linux
                    // v6.12 net/unix/af_unix.c:2268-2277, including listeners.
                    return Err(if io.named { errno::EOPNOTSUPP } else { errno::ENOTCONN });
                }
            }
        };

        let current = current_ucred();
        let rights = core::mem::take(&mut io.rights);
        let mut anc = if rights.is_empty() { None } else { Some(Ancillary::from_fds(rights)) };
        let res = (|| {
            if io.iov.is_empty() {
                let cred = conn.send_cred(end, current, io.creds);
                let outcome = conn.pair.lock().pair.send(end, &[], cred, anc.take());
                return match outcome {
                    StreamSendOutcome::Sent(_) => Ok(0),
                    StreamSendOutcome::BrokenPipe(ret) => {
                        anc = ret;
                        epipe(0, io.flags)
                    }
                    StreamSendOutcome::EmptyWithAncillary(ret) => {
                        anc = Some(ret);
                        Ok(0)
                    }
                    StreamSendOutcome::WouldBlock(ret)
                    | StreamSendOutcome::NeedBuffer(ret)
                    | StreamSendOutcome::NeedSegment(ret) => {
                        anc = ret;
                        Ok(0)
                    }
                };
            }

            let deadline = timeout_to_deadline(sndtimeo);
            let waiter = HeadPollable(self.poll.clone());
            let mut total = 0usize;
            let mut kbuf = [0u8; 4096];

            while total < io.iov.total_len() {
                if total == 0 && conn.pair.lock().pair.is_send_shutdown(end) {
                    return epipe(0, io.flags);
                }
                let want = (io.iov.total_len() - total).min(kbuf.len());
                let copied = io.iov.copy_from_user(total, &mut kbuf[..want]);
                let n_copied = match copied {
                    Ok(n) => n,
                    Err(e) => return partial(total, e),
                };
                let mut off = 0usize;
                while off < n_copied {
                    let slice = &kbuf[off..n_copied];
                    // Linux maybe_add_creds runs per skb, including after a wait.
                    let cred = conn.send_cred(end, current, io.creds);
                    reserve_for_fds(anc.as_ref().map_or(&[][..], |a| a.fds.as_slice()));
                    let reg_send = {
                        let mut g = conn.pair.lock();
                        send_with_inflight(
                            anc.take(),
                            |a| a.as_ref().map_or(&[][..], |a| a.fds.as_slice()),
                            |a| g.pair.send(end, slice, cred, a),
                            |outcome| match outcome {
                                StreamSendOutcome::Sent(_) => None,
                                StreamSendOutcome::NeedBuffer(ret)
                                | StreamSendOutcome::NeedSegment(ret)
                                | StreamSendOutcome::WouldBlock(ret)
                                | StreamSendOutcome::BrokenPipe(ret) => ret.as_ref().map(|a| a.fds.as_slice()),
                                StreamSendOutcome::EmptyWithAncillary(ret) => Some(ret.fds.as_slice()),
                            },
                        )
                    };
                    let outcome = match reg_send {
                        RegisteredSend::NeedGcCap(ret_anc, need) => {
                            anc = ret_anc;
                            unix_gc::grow_inflight(need);
                            continue;
                        }
                        RegisteredSend::Done(outcome, old_reg) => {
                            drop(old_reg);
                            outcome
                        }
                    };
                    match outcome {
                        StreamSendOutcome::Sent(n) => {
                            off += n;
                            total += n;
                            conn.poll_for(end.peer()).notify(PollMask::IN | PollMask::RDNORM);
                        }
                        StreamSendOutcome::NeedBuffer(ret_anc) => {
                            anc = ret_anc;
                            let next_cap = conn.pair.lock().pair.next_buffer_capacity(end, slice.len());
                            let charge = match charge_net_mem(next_cap) {
                                Ok(c) => c,
                                Err(e) => return partial(total, e),
                            };
                            let storage = match ByteStorage::try_with_capacity(next_cap) {
                                Ok(s) => s,
                                Err(_) => return partial(total, errno::ENOMEM),
                            };
                            let (old_buf, old_charge) = conn.pair.lock().grow_buffer(end, storage, charge);
                            drop(old_buf);
                            drop(old_charge);
                        }
                        StreamSendOutcome::NeedSegment(ret_anc) => {
                            anc = ret_anc;
                            let next_cap = conn.pair.lock().pair.next_segment_capacity(end);
                            let charge = match charge_net_mem(next_cap.saturating_mul(STREAM_SEG_SLOT_BYTES)) {
                                Ok(c) => c,
                                Err(e) => return partial(total, e),
                            };
                            let storage = match SegmentStorage::try_with_capacity(next_cap) {
                                Ok(s) => s,
                                Err(_) => return partial(total, errno::ENOMEM),
                            };
                            let (old_seg, old_charge) = conn.pair.lock().grow_segments(end, storage, charge);
                            drop(old_seg);
                            drop(old_charge);
                        }
                        StreamSendOutcome::WouldBlock(ret_anc) => {
                            anc = ret_anc;
                            if io.nonblock {
                                return partial(total, errno::EAGAIN);
                            }
                            let has_fds = anc.as_ref().is_some_and(Ancillary::has_fds);
                            if let Err(e) = block_on(&waiter, deadline, || {
                                let cred = conn.send_cred(end, current, io.creds);
                                conn.pair.lock().can_send_now(end, cred, has_fds)
                            }) {
                                return partial(total, e);
                            }
                        }
                        StreamSendOutcome::BrokenPipe(ret_anc) => {
                            anc = ret_anc;
                            return epipe(total, io.flags);
                        }
                        StreamSendOutcome::EmptyWithAncillary(ret_anc) => {
                            anc = Some(ret_anc);
                            break;
                        }
                    }
                }
            }
            Ok(total)
        })();
        // Return any unqueued rights to `io.rights` so the handler drops them
        // outside every lock (ARCHITECTURE section 8).
        if let Some(a) = anc
            && !a.fds.is_empty()
        {
            io.rights = a.fds;
        }
        res
    }

    fn recv_stream(
        &self,
        state: &SpinLock<ConnState<StreamPairCharged>>,
        io: &mut RecvIo<'_>,
    ) -> Result<RecvDone, u32> {
        let (conn, end, rcvtimeo) = {
            let st = state.lock();
            match &st.phase {
                ConnPhase::Connected { conn, end } => (Arc::clone(conn), *end, st.common.rcvtimeo),
                // Linux v6.12 `unix_stream_read_generic`: unconnected stream recv -> -EINVAL.
                _ => return Err(errno::EINVAL),
            }
        };

        let peek = io.flags & MSG_PEEK != 0;
        let waitall = io.flags & MSG_WAITALL != 0 && !peek && !io.nonblock;
        let deadline = timeout_to_deadline(rcvtimeo);
        let waiter = HeadPollable(self.poll.clone());

        // Linux v6.12 af_unix.c:2787 zeroes scm; include/net/scm.h:160-178
        // emits it whenever PASSCRED is set, even if no skb was read.
        let report_creds = |sender: Option<UnixUcred>| {
            state.lock().common.passcred.then(|| to_abi_cred(sender.unwrap_or(UnixUcred::ZEROED)))
        };
        let eof = || {
            let mut done = RecvDone::bytes(0);
            done.creds = report_creds(None);
            done
        };

        // Zero-length `recv`/`recvfrom`/`recvmsg`: target 1 (reset, EOF, EAGAIN, or 0 bytes).
        if io.iov.is_empty() {
            loop {
                let passcred = state.lock().common.passcred;
                match recv_stream_zero_once(
                    &conn.pair,
                    end,
                    peek,
                    passcred,
                    take_inflight_rights,
                    peek_inflight_rights,
                )? {
                    StreamZero::Data { sender, rights } => {
                        let from = recv_from_name(conn.peer_name_for(end));
                        let creds = report_creds(passcred.then_some(sender));
                        return Ok(RecvDone { datagram: None, bytes: 0, msg_flags: 0, from, rights, creds });
                    }
                    StreamZero::Eof => return Ok(eof()),
                    StreamZero::WouldBlock => {}
                }
                if io.nonblock {
                    return Err(errno::EAGAIN);
                }
                block_on(&waiter, deadline, || {
                    let g = conn.pair.lock();
                    g.pair.readable(end) || g.pair.err(end)
                })?;
            }
        }

        // `MSG_PEEK` copies segment by segment directly from the ring without consuming.
        if peek {
            let want = io.iov.total_len();
            loop {
                let passcred = state.lock().common.passcred;
                match recv_stream_once(
                    &conn.pair,
                    end,
                    want,
                    true,
                    false,
                    passcred,
                    None,
                    |off, s1, s2| copy_ring_slices(&io.iov, off, s1, s2),
                    take_inflight_rights,
                    peek_inflight_rights,
                ) {
                    Ok(StreamStep::Copied { copied, sender, rights, .. }) => {
                        let from = recv_from_name(conn.peer_name_for(end));
                        let creds = report_creds(passcred.then_some(sender));
                        return Ok(RecvDone { datagram: None, bytes: copied, msg_flags: 0, from, rights, creds });
                    }
                    Ok(StreamStep::Eof) => return Ok(eof()),
                    Ok(StreamStep::CredChanged) => unreachable!("no expected_sender on peek"),
                    Err(errno::EAGAIN) => {
                        if io.nonblock {
                            return Err(errno::EAGAIN);
                        }
                        block_on(&waiter, deadline, || {
                            let g = conn.pair.lock();
                            g.pair.readable(end) || g.pair.err(end)
                        })?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        // Consuming stream receive: copy segment by segment via `recv_with` under Lock 0.
        let target_len = io.iov.total_len();
        let mut total = 0usize;
        let mut from: Option<SockAddr> = None;
        let mut first_sender: Option<UnixUcred> = None;
        let mut check_creds = false;
        let mut rights: Vec<InFlightFile> = Vec::new();

        let finish = |total: usize, err: Option<u32>, from, rights, first_sender: Option<UnixUcred>| {
            let bytes = match err {
                Some(e) => partial(total, e)?,
                None => total,
            };
            let creds = report_creds(first_sender);
            Ok(RecvDone { datagram: None, bytes, msg_flags: 0, from, rights, creds })
        };

        while total < target_len {
            let passcred = state.lock().common.passcred;
            let step = recv_stream_once(
                &conn.pair,
                end,
                target_len - total,
                false,
                total > 0 && !waitall,
                check_creds || passcred,
                first_sender,
                |off, s1, s2| copy_ring_slices(&io.iov, total + off, s1, s2),
                take_inflight_rights,
                |_| unreachable!("consuming stream recv never peeks"),
            );

            match step {
                Ok(StreamStep::Copied { copied, faulted, wake_peer, sender, rights: step_rights }) => {
                    if total == 0 {
                        // Linux v6.12 net/unix/af_unix.c:2880-2890 (`unix_stream_read_generic`):
                        // copy the sender's address once, on the first skb read.
                        from = recv_from_name(conn.peer_name_for(end));
                    }
                    if passcred && !check_creds {
                        // Linux v6.12 net/unix/af_unix.c:2868-2877:
                        // The first skb seen with PASSCRED establishes the latch,
                        // even if earlier bytes were copied without credentials.
                        check_creds = true;
                        first_sender = Some(sender);
                    }
                    if wake_peer {
                        conn.poll_for(end.peer()).notify(PollMask::OUT | PollMask::WRNORM);
                    }
                    total += copied;
                    if !step_rights.is_empty() {
                        // Linux v6.12 `unix_stream_read_generic`: `if (scm.fp) break;`
                        rights = step_rights;
                        break;
                    }
                    if faulted || !waitall {
                        break;
                    }
                }
                Ok(StreamStep::CredChanged | StreamStep::Eof) => break,
                Err(errno::EAGAIN) => {
                    if total > 0 && !waitall {
                        break;
                    }
                    if io.nonblock {
                        return finish(total, Some(errno::EAGAIN), from, rights, first_sender);
                    }
                    if let Err(e) = block_on(&waiter, deadline, || {
                        let g = conn.pair.lock();
                        g.pair.readable(end) || g.pair.err(end)
                    }) {
                        return finish(total, Some(e), from, rights, first_sender);
                    }
                }
                Err(e) => return finish(total, Some(e), from, rights, first_sender),
            }
        }

        finish(total, None, from, rights, first_sender)
    }

    fn send_seqpacket(
        &self,
        state: &SpinLock<ConnState<SeqpacketPairCharged>>,
        io: &mut SendIo<'_>,
    ) -> Result<usize, u32> {
        let (conn, end, sndtimeo) = {
            let st = state.lock();
            match &st.phase {
                ConnPhase::Connected { conn, end } => (Arc::clone(conn), *end, st.common.sndtimeo),
                // Linux v6.12 `unix_seqpacket_sendmsg`: not TCP_ESTABLISHED -> -ENOTCONN.
                _ => return Err(errno::ENOTCONN),
            }
        };
        // Linux v6.12 net/unix/af_unix.c:2380-2382: sock_error first.
        if conn.pair.lock().pair.take_error(end) {
            return Err(errno::ECONNRESET);
        }
        // Linux v6.12 `unix_seqpacket_sendmsg` (af_unix.c:2390) -> `unix_dgram_sendmsg`
        // (af_unix.c:2006-2010): autobind if SO_PASSCRED is enabled on an unbound socket.
        self.autobind_if_passcred()?;

        let len = io.iov.total_len();
        // Pre-check `-EMSGSIZE` before allocating payload.
        if len > conn.pair.lock().pair.max_msg_len(end) {
            return Err(errno::EMSGSIZE);
        }

        let payload_charge = charge_net_mem(len)?;
        let mut payload = DgramPayload::try_with_capacity(len).map_err(|_| errno::ENOMEM)?;
        if len > 0 {
            payload.as_vec_mut().resize(len, 0);
            if let Err(e) = io.iov.copy_from_user(0, payload.as_vec_mut()) {
                dispose(payload);
                return Err(e);
            }
        }
        let current = current_ucred();
        let rights = core::mem::take(&mut io.rights);
        let anc = if rights.is_empty() { None } else { Some(Ancillary::from_fds(rights)) };
        // Credentials are set at queue time below.
        let mut dgram = Some(Datagram::new(payload, None, payload_charge, UnixUcred::ABSENT, anc));

        let res = (|| {
            let deadline = timeout_to_deadline(sndtimeo);
            let waiter = HeadPollable(self.poll.clone());
            loop {
                // Linux v6.12 net/core/sock.c:2790 (`sock_alloc_send_pskb`)
                // consumes a reset that arrived while waiting for send budget.
                if conn.pair.lock().pair.take_error(end) {
                    return Err(errno::ECONNRESET);
                }
                reserve_for_fds(
                    dgram.as_ref().and_then(|d| d.ancillary.as_ref()).map_or(&[][..], |a| a.fds.as_slice()),
                );
                let reg_send = {
                    let mut g = conn.pair.lock();
                    send_with_inflight(
                        dgram.take().expect("dgram present"),
                        |d| d.ancillary.as_ref().map_or(&[][..], |a| a.fds.as_slice()),
                        |mut d| {
                            d.cred = conn.send_cred(end, current, io.creds);
                            g.pair.send(end, d)
                        },
                        dgram_send_returned_fds,
                    )
                };
                let outcome = match reg_send {
                    RegisteredSend::NeedGcCap(d, need) => {
                        dgram = Some(d);
                        unix_gc::grow_inflight(need);
                        continue;
                    }
                    RegisteredSend::Done(outcome, old_reg) => {
                        drop(old_reg);
                        outcome
                    }
                };
                match outcome {
                    DgramSendOutcome::Sent(n) => {
                        conn.poll_for(end.peer()).notify(PollMask::IN | PollMask::RDNORM);
                        return Ok(n);
                    }
                    DgramSendOutcome::MessageTooLong(d) => {
                        dgram = Some(d);
                        return Err(errno::EMSGSIZE);
                    }
                    // Linux v6.12 `unix_seqpacket_sendmsg` delegates to `unix_dgram_sendmsg`:
                    // both BrokenPipe and PeerClosed map to `-EPIPE` with NO `SIGPIPE`.
                    DgramSendOutcome::BrokenPipe(d) | DgramSendOutcome::PeerClosed(d) => {
                        dgram = Some(d);
                        return Err(errno::EPIPE);
                    }
                    DgramSendOutcome::NeedSlot(d) => {
                        dgram = Some(d);
                        let next_cap = conn.pair.lock().pair.next_slot_capacity(end);
                        let charge = charge_net_mem(next_cap.saturating_mul(DGRAM_SLOT_BYTES))?;
                        let storage = DgramSlotStorage::try_with_capacity(next_cap).map_err(|_| errno::ENOMEM)?;
                        let (old, old_charge) = conn.pair.lock().grow_slots(end, storage, charge);
                        drop(old);
                        drop(old_charge);
                    }
                    DgramSendOutcome::WouldBlock(d) => {
                        dgram = Some(d);
                        if io.nonblock {
                            return Err(errno::EAGAIN);
                        }
                        block_on(&waiter, deadline, || conn.pair.lock().can_send_now(end))?;
                    }
                }
            }
        })();
        if let Some(mut d) = dgram {
            if let Some(a) = d.ancillary.take()
                && !a.fds.is_empty()
            {
                io.rights = a.fds;
            }
            dispose(d);
        }
        res
    }

    fn recv_seqpacket(
        &self,
        state: &SpinLock<ConnState<SeqpacketPairCharged>>,
        io: &mut RecvIo<'_>,
    ) -> Result<RecvDone, u32> {
        let (conn, end, rcvtimeo) = {
            let st = state.lock();
            match &st.phase {
                ConnPhase::Connected { conn, end } => (Arc::clone(conn), *end, st.common.rcvtimeo),
                // Linux v6.12 `unix_seqpacket_recvmsg`: not TCP_ESTABLISHED -> -ENOTCONN.
                _ => return Err(errno::ENOTCONN),
            }
        };

        let peek = io.flags & MSG_PEEK != 0;
        let deadline = timeout_to_deadline(rcvtimeo);
        let waiter = HeadPollable(self.poll.clone());
        let max_len = io.iov.total_len();

        loop {
            match recv_seqpacket_once(
                &conn.pair,
                end,
                max_len,
                peek,
                |slice| {
                    io.iov.copy_to_user(0, slice)?;
                    Ok(())
                },
                take_inflight_rights,
                peek_inflight_rights,
            ) {
                Ok(Some(done)) => {
                    // Release the payload memory `Charge` before waking a blocked writer.
                    drop(done.sender);
                    if done.wake_writer || done.unblocked {
                        conn.poll_for(end.peer()).notify(PollMask::OUT | PollMask::WRNORM);
                    }
                    let bytes = if io.flags & MSG_TRUNC != 0 { done.full_len } else { done.copied };
                    let msg_flags = if done.truncated { MSG_TRUNC } else { 0 };
                    // Linux v6.12 net/unix/af_unix.c:2555-2580 -> __unix_dgram_recvmsg
                    // (`unix_copy_addr(msg, skb->sk)`): report peer's live bound name,
                    // or `None` (`msg_namelen = 0`) if the peer is unbound.
                    let from = recv_from_name(conn.peer_name_for(end));
                    let creds = state.lock().common.passcred.then(|| to_abi_cred(done.cred));
                    return Ok(RecvDone { datagram: None, bytes, msg_flags, from, rights: done.rights, creds });
                }
                Ok(None) => return Ok(RecvDone::bytes(0)),
                Err(OnceErr::Errno(errno::EAGAIN)) => {
                    if io.nonblock {
                        return Err(errno::EAGAIN);
                    }
                    block_on(&waiter, deadline, || {
                        let g = conn.pair.lock();
                        g.pair.readable(end) || g.pair.err(end)
                    })?;
                }
                Err(OnceErr::Errno(e)) => return Err(e),
                Err(OnceErr::CopyFault { err, discarded }) => {
                    if let Some(disc) = discarded {
                        // Release the payload memory `Charge` before waking a blocked writer.
                        drop(disc.sender);
                        if disc.wake {
                            conn.poll_for(end.peer()).notify(PollMask::OUT | PollMask::WRNORM);
                        }
                        unix_gc::defer_and_drain(disc.rights, true);
                    }
                    return Err(err);
                }
            }
        }
    }

    fn send_dgram(
        &self,
        ep: &Arc<UnixDgramEndpoint>,
        state: &SpinLock<DgramSockState>,
        io: &mut SendIo<'_>,
    ) -> Result<usize, u32> {
        // Linux v6.12 net/unix/af_unix.c:2006-2010: autobind if SO_PASSCRED.
        self.autobind_if_passcred()?;
        let dest_name = match &io.to {
            Some(SockAddr::Unix(name)) => Some(*name),
            Some(_) => return Err(errno::EINVAL),
            None => None,
        };
        let len = io.iov.total_len();
        let deadline = timeout_to_deadline(state.lock().common.sndtimeo);
        let self_waiter = HeadPollable(self.poll.clone());

        // Stage 1: Linux v6.12 net/unix/af_unix.c:2015-2026 checks `EMSGSIZE`,
        // then `sock_alloc_send_pskb` (`net/core/sock.c:2777-2818`) consumes
        // `sock_error(sk)`, checks `SEND_SHUTDOWN`, and waits for sender budget
        // admission BEFORE resolving `other` (`unix_peer_get` / `unix_find_other`,
        // af_unix.c:2047) or copying the payload (`memcpy_from_msg`, af_unix.c:2036).
        loop {
            if len > ep.budget.lock().max_msg_len() {
                return Err(errno::EMSGSIZE);
            }
            if ep.queue.lock().queue.take_error() {
                return Err(errno::ECONNRESET);
            }
            if ep.queue.lock().queue.send_shutdown() {
                return Err(errno::EPIPE);
            }
            if ep.budget.lock().can_admit() {
                break;
            }
            if io.nonblock {
                return Err(errno::EAGAIN);
            }
            block_on(&self_waiter, deadline, || {
                // End level-10c guard before taking Lock 0.
                let can_admit = ep.budget.lock().can_admit();
                let (shutdown, err) = {
                    let q = ep.queue.lock();
                    (q.queue.send_shutdown(), q.queue.err())
                };
                can_admit || shutdown || err
            })?;
        }

        // Stage 2: allocate payload and copy from user after budget admission.
        let payload_charge = charge_net_mem(len)?;
        let mut payload = DgramPayload::try_with_capacity(len).map_err(|_| errno::ENOMEM)?;
        if len > 0 {
            payload.as_vec_mut().resize(len, 0);
            if let Err(e) = io.iov.copy_from_user(0, payload.as_vec_mut()) {
                dispose(payload);
                return Err(e);
            }
        }
        let current = current_ucred();
        let rights = core::mem::take(&mut io.rights);
        let anc = if rights.is_empty() { None } else { Some(Ancillary::from_fds(rights)) };
        let sender_handle = DgramSender {
            budget: Arc::clone(&ep.budget),
            bound_name: Arc::clone(&ep.bound_name),
            poll: self.poll.clone(),
            _payload_charge: payload_charge,
        };
        // Credentials are set at queue time below.
        let mut dgram = Some(Datagram::new(payload, None, sender_handle, UnixUcred::ABSENT, anc));

        // Stage 3 (`restart:`, af_unix.c:2046): resolve destination fresh on
        // every attempt, never carrying a stale target across any wait.
        let res = (|| {
            let mut prev_named_target: Option<Arc<UnixSocket>> = None;
            loop {
                if ep.queue.lock().queue.take_error() {
                    return Err(errno::ECONNRESET);
                }
                if ep.queue.lock().queue.send_shutdown() {
                    return Err(errno::EPIPE);
                }
                let connected_peer = state.lock().dgram.peer.peer().cloned();
                let target = match dest_name {
                    Some(name) => match lookup_unix_target(&name, UnixType::Dgram, self.namespace.id()) {
                        Ok(t) => t,
                        Err(e) => {
                            // If a named target we waited on closed without being
                            // rebound, still honor `unix_peer(sk) == other`
                            // disconnect (af_unix.c:2116-2142).
                            if let Some(prev) = prev_named_target.take()
                                && let UnixTransport::Dgram { ep: prev_ep, .. } = &prev.transport
                                && prev_ep.queue.lock().queue.is_closed()
                            {
                                let detached = {
                                    let mut st = state.lock();
                                    if st.dgram.peer.peer().is_some_and(|p| p.id == prev.id) {
                                        st.dgram.peer.disconnect()
                                    } else {
                                        None
                                    }
                                };
                                if let Some(old) = detached {
                                    self.dgram_disconnected(ep, &old.sock);
                                }
                                return Err(errno::ECONNREFUSED);
                            }
                            return Err(e);
                        }
                    },
                    None => match connected_peer {
                        Some(p) => p.sock,
                        None => return Err(errno::ENOTCONN),
                    },
                };
                let UnixTransport::Dgram { ep: target_ep, .. } = &target.transport else {
                    return Err(errno::EPROTOTYPE);
                };

                reserve_for_fds(
                    dgram.as_ref().and_then(|d| d.ancillary.as_ref()).map_or(&[][..], |a| a.fds.as_slice()),
                );

                // Lock order: target's Lock 0 queue -> one level-10c leaf at a time
                // (`target.state`, `self.state`, `UNIX_INFLIGHT`, `ep.budget`, `UNIX_INFLIGHT` on
                // rollback — never two level-10c leaves simultaneously).
                // Linux v6.12 `unix_may_send` (`net/unix/af_unix.c:2070-2072`):
                // refuse with `-EPERM` when the receiver is connected to someone
                // else, before queuing or touching the sender's budget.
                let reg_send = {
                    let mut q = target_ep.queue.lock();
                    let (allowed, peer_is_sender) = target.dgram_may_accept_from(self.id);
                    if !allowed {
                        return Err(errno::EPERM);
                    }
                    send_with_inflight(
                        dgram.take().expect("dgram present"),
                        |d| d.ancillary.as_ref().map_or(&[][..], |a| a.fds.as_slice()),
                        |mut d| {
                            d.cred = UnixUcred::for_send(
                                current,
                                io.creds.map(to_unix_cred),
                                self.with_common(|c, _| c.passcred),
                                target.with_common(|c, _| c.passcred),
                            );
                            let mut b = ep.budget.lock();
                            q.queue.send_charged(&mut b, d, peer_is_sender)
                        },
                        dgram_send_returned_fds,
                    )
                };
                let outcome = match reg_send {
                    RegisteredSend::NeedGcCap(d, need) => {
                        dgram = Some(d);
                        unix_gc::grow_inflight(need);
                        continue;
                    }
                    RegisteredSend::Done(outcome, old_reg) => {
                        drop(old_reg);
                        outcome
                    }
                };
                match outcome {
                    DgramSendOutcome::Sent(n) => {
                        target.poll.notify(PollMask::IN | PollMask::RDNORM);
                        return Ok(n);
                    }
                    DgramSendOutcome::MessageTooLong(d) => {
                        dgram = Some(d);
                        return Err(errno::EMSGSIZE);
                    }
                    DgramSendOutcome::BrokenPipe(d) => {
                        dgram = Some(d);
                        return Err(errno::EPIPE);
                    }
                    DgramSendOutcome::PeerClosed(d) => {
                        dgram = Some(d);
                        // Linux v6.12 net/unix/af_unix.c:2116-2142 disconnects
                        // whenever `unix_peer(sk) == other`, however `other` was found.
                        let detached = {
                            let mut st = state.lock();
                            if st.dgram.peer.peer().is_some_and(|p| p.id == target.id) {
                                st.dgram.peer.disconnect()
                            } else {
                                None
                            }
                        };
                        if let Some(old) = detached {
                            self.dgram_disconnected(ep, &old.sock);
                        }
                        return Err(errno::ECONNREFUSED);
                    }
                    DgramSendOutcome::NeedSlot(d) => {
                        dgram = Some(d);
                        let next_cap = target_ep.queue.lock().queue.next_slot_capacity();
                        let charge = charge_net_mem(next_cap.saturating_mul(DGRAM_SLOT_BYTES))?;
                        let storage = DgramSlotStorage::try_with_capacity(next_cap).map_err(|_| errno::ENOMEM)?;
                        let (old, old_charge) = target_ep.queue.lock().grow_slots(storage, charge);
                        drop(old);
                        drop(old_charge);
                    }
                    DgramSendOutcome::WouldBlock(d) => {
                        dgram = Some(d);
                        if io.nonblock {
                            return Err(errno::EAGAIN);
                        }
                        if dest_name.is_some() {
                            prev_named_target = Some(target.clone());
                        }
                        // If a concurrent sender filled our budget after Stage 1,
                        // wait on our own budget; otherwise wait on both sender
                        // (SHUT_WR/reset/reconnect/disconnect/budget) and target
                        // (queue space/SHUT_RD/close/peer change), then restart
                        // and re-resolve the destination at the top of the loop.
                        let budget_blocked = !ep.budget.lock().can_admit();
                        if budget_blocked {
                            block_on(&self_waiter, deadline, || {
                                let can_admit = ep.budget.lock().can_admit();
                                let (shutdown, err) = {
                                    let q = ep.queue.lock();
                                    (q.queue.send_shutdown(), q.queue.err())
                                };
                                can_admit || shutdown || err
                            })?;
                        } else {
                            let waiter = DualHeadPollable::new(&self.poll, &target_ep.write_waiter.0);
                            block_on(&waiter, deadline, || {
                                // End each level-10c guard before taking Lock 0.
                                let (shutdown, err) = {
                                    let q = ep.queue.lock();
                                    (q.queue.send_shutdown(), q.queue.err())
                                };
                                if shutdown || err {
                                    return true;
                                }
                                // For unnamed sends, wake immediately if reconnected or disconnected.
                                if dest_name.is_none()
                                    && state.lock().dgram.peer.peer().map(|p| p.id) != Some(target.id)
                                {
                                    return true;
                                }
                                let (allowed, mutual) = target.dgram_may_accept_from(self.id);
                                if !allowed {
                                    return true;
                                }
                                let can_admit = ep.budget.lock().can_admit();
                                can_admit && target_ep.queue.lock().queue.accepts(mutual)
                            })?;
                        }
                    }
                }
            }
        })();
        if let Some(mut d) = dgram {
            if let Some(a) = d.ancillary.take()
                && !a.fds.is_empty()
            {
                io.rights = a.fds;
            }
            dispose(d);
        }
        res
    }

    fn recv_dgram(
        &self,
        ep: &UnixDgramEndpoint,
        state: &SpinLock<DgramSockState>,
        io: &mut RecvIo<'_>,
    ) -> Result<RecvDone, u32> {
        let peek = io.flags & MSG_PEEK != 0;
        let rcvtimeo = state.lock().common.rcvtimeo;
        let deadline = timeout_to_deadline(rcvtimeo);
        let waiter = HeadPollable(self.poll.clone());
        let max_len = io.iov.total_len();

        loop {
            match recv_dgram_once(
                &ep.queue,
                max_len,
                peek,
                io.nonblock,
                |s| recv_from_name(*s.bound_name.lock()),
                |slice| {
                    io.iov.copy_to_user(0, slice)?;
                    Ok(())
                },
                take_inflight_rights,
                peek_inflight_rights,
            ) {
                Ok(Some(done)) => {
                    if let Some(sender) = done.sender {
                        sender.refund(done.full_len);
                    }
                    if done.wake_writers {
                        ep.write_waiter.0.notify(PollMask::OUT);
                    }
                    let bytes = if io.flags & MSG_TRUNC != 0 { done.full_len } else { done.copied };
                    let msg_flags = if done.truncated { MSG_TRUNC } else { 0 };
                    let creds = state.lock().common.passcred.then(|| to_abi_cred(done.cred));
                    return Ok(RecvDone {
                        datagram: None,
                        bytes,
                        msg_flags,
                        from: done.from,
                        rights: done.rights,
                        creds,
                    });
                }
                Ok(None) => return Ok(RecvDone::bytes(0)),
                Err(OnceErr::Errno(errno::EAGAIN)) => {
                    if io.nonblock {
                        return Err(errno::EAGAIN);
                    }
                    block_on(&waiter, deadline, || {
                        let g = ep.queue.lock();
                        g.queue.readable() || g.queue.err()
                    })?;
                }
                Err(OnceErr::Errno(e)) => return Err(e),
                Err(OnceErr::CopyFault { err, discarded }) => {
                    if let Some(disc) = discarded {
                        disc.sender.refund(disc.full_len);
                        if disc.wake {
                            ep.write_waiter.0.notify(PollMask::OUT);
                        }
                        unix_gc::defer_and_drain(disc.rights, true);
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Probes Lock 0 directly, bypassing gate admission.
    #[cfg(feature = "ktest")]
    fn lock_free(&self) -> bool {
        match &self.transport {
            UnixTransport::Stream(st) => match Self::phase_of(st) {
                ConnPhase::Connected { conn, .. } => conn.pair.lock0_is_free(),
                ConnPhase::Listening(l) => l.inner.lock0_is_free(),
                _ => true,
            },
            UnixTransport::Seqpacket(st) => match Self::phase_of(st) {
                ConnPhase::Connected { conn, .. } => conn.pair.lock0_is_free(),
                ConnPhase::Listening(l) => l.inner.lock0_is_free(),
                _ => true,
            },
            UnixTransport::Dgram { ep, .. } => ep.queue.lock0_is_free(),
        }
    }
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        let bound = match &mut self.transport {
            UnixTransport::Stream(st) => st.get_mut().common.bind.take(),
            UnixTransport::Seqpacket(st) => st.get_mut().common.bind.take(),
            UnixTransport::Dgram { state, .. } => state.get_mut().common.bind.take(),
        };
        if let Some(bound) = bound {
            unregister_bound(bound, &self.self_weak);
        }
    }
}

impl Pollable for UnixSocket {
    fn poll(&self, _mode: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        let guard = waker.map(|w| self.poll.subscribe(w.clone()));
        let mask = match &self.transport {
            UnixTransport::Stream(st) => self.poll_pair(st),
            UnixTransport::Seqpacket(st) => self.poll_pair(st),
            UnixTransport::Dgram { ep, state } => {
                let peer = state.lock().dgram.peer.peer().cloned();
                let (readable, rdhup, hup, err) = {
                    let q = ep.queue.lock();
                    (q.queue.readable(), q.queue.rdhup(), q.queue.hup(), q.queue.err())
                };
                let budget_writable = ep.budget.lock().writable();
                let peer_accepts = peer.is_none_or(|p| {
                    let (allowed, mutual) = p.sock.dgram_may_accept_from(self.id);
                    let UnixTransport::Dgram { ep: peer_ep, .. } = &p.sock.transport else {
                        return true;
                    };
                    !allowed || mutual || peer_ep.queue.lock().queue.accepts(false)
                });
                readiness_to_poll_mask(Readiness {
                    readable,
                    writable: budget_writable && peer_accepts,
                    rdhup,
                    hup,
                    err,
                })
            }
        };
        (mask, guard)
    }
}

impl SockOps for UnixSocket {
    fn net_namespace(&self) -> Arc<super::namespace::NetNs> {
        self.namespace.clone()
    }
    fn family(&self) -> Family {
        Family::Unix
    }
    fn kind(&self) -> SockKind {
        self.unix_type.sock_kind()
    }

    fn bind(&self, addr: &SockAddr) -> Result<(), u32> {
        let SockAddr::Unix(name) = *addr else {
            return Err(errno::EINVAL);
        };
        self.with_common_mut(|common, closed| {
            if !matches!(common.bind, Bind::Unbound) || closed {
                return Err(errno::EINVAL);
            }
            common.bind = Bind::Binding;
            Ok(())
        })?;
        self.finish_bind(match name {
            UnixName::Unnamed => self.bind_autobind(),
            UnixName::Abstract(bytes) => self.bind_abstract(bytes),
            UnixName::Path(bytes) => self.bind_path(bytes),
        })
    }

    fn listen(&self, backlog: i32) -> Result<(), u32> {
        match &self.transport {
            UnixTransport::Stream(st) => self.listen_pair(st, backlog),
            UnixTransport::Seqpacket(st) => self.listen_pair(st, backlog),
            UnixTransport::Dgram { .. } => Err(errno::EOPNOTSUPP),
        }
    }

    fn accept(&self, nonblock: bool) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
        match &self.transport {
            UnixTransport::Stream(st) => self.accept_pair(st, nonblock),
            UnixTransport::Seqpacket(st) => self.accept_pair(st, nonblock),
            // Linux unix_dgram_ops uses sock_no_accept (af_unix.c:918).
            UnixTransport::Dgram { .. } => Err(errno::EOPNOTSUPP),
        }
    }

    fn connect(&self, addr: &SockAddr, nonblock: bool) -> Result<(), u32> {
        let SockAddr::Unix(name) = addr else {
            return Err(errno::EINVAL);
        };
        match &self.transport {
            UnixTransport::Stream(st) => self.connect_pair(st, name, nonblock),
            UnixTransport::Seqpacket(st) => self.connect_pair(st, name, nonblock),
            UnixTransport::Dgram { ep, state } => self.connect_dgram(ep, state, name),
        }
    }

    fn disconnect(&self) -> Result<(), u32> {
        let UnixTransport::Dgram { ep, state } = &self.transport else {
            return Err(errno::EINVAL);
        };
        let old = state.lock().dgram.peer.disconnect();
        if let Some(old) = old {
            self.dgram_disconnected(ep, &old.sock);
            ep.write_waiter.0.notify(PollMask::OUT);
        }
        self.poll.notify(PollMask::OUT | PollMask::WRNORM);
        Ok(())
    }

    fn send(&self, io: &mut SendIo<'_>) -> Result<usize, u32> {
        match &self.transport {
            UnixTransport::Stream(st) => self.send_stream(st, io),
            UnixTransport::Seqpacket(st) => self.send_seqpacket(st, io),
            UnixTransport::Dgram { ep, state } => self.send_dgram(ep, state, io),
        }
    }

    fn recv(&self, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        match &self.transport {
            UnixTransport::Stream(st) => self.recv_stream(st, io),
            UnixTransport::Seqpacket(st) => self.recv_seqpacket(st, io),
            UnixTransport::Dgram { ep, state } => self.recv_dgram(ep, state, io),
        }
    }

    fn shutdown(&self, how: ShutdownHow) -> Result<(), u32> {
        let how = to_unix_shutdown(how);
        match &self.transport {
            UnixTransport::Stream(st) => self.shutdown_pair(st, how),
            UnixTransport::Seqpacket(st) => self.shutdown_pair(st, how),
            UnixTransport::Dgram { ep, .. } => {
                let wake = ep.queue.lock().queue.shutdown(how);
                if wake || matches!(how, UnixShutdownHow::Read | UnixShutdownHow::Both) {
                    ep.write_waiter.0.notify(PollMask::OUT | PollMask::HUP);
                }
                self.poll.notify(PEER_HUP);
            }
        }
        Ok(())
    }

    fn local_name(&self) -> Result<SockAddr, u32> {
        Ok(SockAddr::Unix(self.bound_unix_name()))
    }

    fn peer_name(&self) -> Result<SockAddr, u32> {
        let peer = match &self.transport {
            UnixTransport::Stream(st) => Self::phase_of(st).connected().map(|(c, e)| c.peer_name_for(e)),
            UnixTransport::Seqpacket(st) => Self::phase_of(st).connected().map(|(c, e)| c.peer_name_for(e)),
            UnixTransport::Dgram { state, .. } => {
                let peer = state.lock().dgram.peer.peer().map(|p| p.sock.clone());
                peer.map(|p| p.bound_unix_name())
            }
        };
        peer.map(SockAddr::Unix).ok_or(errno::ENOTCONN)
    }

    fn set_opt(&self, opt: SockOpt, val: &OptVal) -> Result<(), u32> {
        match (opt, *val) {
            (SockOpt::SndBuf | SockOpt::SndBufForce, OptVal::Int(v)) => {
                let sz = super::sock::sock_buf_size(opt, v)?;
                let reported = sz.reported as usize;
                let wake = match &self.transport {
                    UnixTransport::Stream(st) => self.set_pair_sndbuf(st, reported, sz.limit)?,
                    UnixTransport::Seqpacket(st) => self.set_pair_sndbuf(st, reported, sz.limit)?,
                    UnixTransport::Dgram { ep, state } => {
                        let wake = {
                            let mut b = ep.budget.lock();
                            let was_blocked = !b.can_admit();
                            let wake_pollout = b.set_limit(sz.limit);
                            wake_pollout || (was_blocked && b.can_admit())
                        };
                        let mut st = state.lock();
                        st.common.sndbuf = reported;
                        st.common.sndbuf_limit = sz.limit;
                        wake
                    }
                };
                if wake {
                    self.poll.notify(PollMask::OUT | PollMask::WRNORM);
                }
                Ok(())
            }
            (SockOpt::RcvBuf | SockOpt::RcvBufForce, OptVal::Int(v)) => {
                let sz = super::sock::sock_buf_size(opt, v)?;
                self.with_common_mut(|c, _| c.rcvbuf = sz.reported as usize);
                Ok(())
            }
            (SockOpt::RcvTimeo, OptVal::Timeout(t)) => {
                self.with_common_mut(|c, _| c.rcvtimeo = t);
                Ok(())
            }
            (SockOpt::SndTimeo, OptVal::Timeout(t)) => {
                self.with_common_mut(|c, _| c.sndtimeo = t);
                Ok(())
            }
            (SockOpt::PassCred, OptVal::Int(v)) => {
                match &self.transport {
                    UnixTransport::Stream(st) => Self::set_pair_passcred(st, v != 0),
                    UnixTransport::Seqpacket(st) => Self::set_pair_passcred(st, v != 0),
                    UnixTransport::Dgram { state, .. } => state.lock().common.passcred = v != 0,
                }
                Ok(())
            }
            // C5 (#482): remaining SOL_SOCKET options per Linux v6.12 `net/core/sock.c`
            // (`sk_setsockopt`); stored and reported, no transport effect on AF_UNIX.
            (SockOpt::ReuseAddr, OptVal::Int(v)) => {
                self.with_common_mut(|c, _| c.reuse_addr = v != 0);
                Ok(())
            }
            (SockOpt::ReusePort, OptVal::Int(v)) => {
                self.with_common_mut(|c, _| c.reuse_port = v != 0);
                Ok(())
            }
            (SockOpt::KeepAlive, OptVal::Int(v)) => {
                self.with_common_mut(|c, _| c.keepalive = v != 0);
                Ok(())
            }
            (SockOpt::Broadcast, OptVal::Int(v)) => {
                self.with_common_mut(|c, _| c.broadcast = v != 0);
                Ok(())
            }
            (SockOpt::Linger, OptVal::Linger(l)) => {
                self.with_common_mut(|c, _| c.linger.apply(l));
                Ok(())
            }
            _ => {
                super::sock::check_debug_cap(opt, val)?;
                match self.with_common_mut(|c, _| c.echoed.set(opt, val, None)) {
                    Some(res) => res.map_err(|e| e.to_errno()),
                    None => Err(errno::ENOPROTOOPT),
                }
            }
        }
    }

    fn get_opt(&self, opt: SockOpt) -> Result<OptVal, u32> {
        match opt {
            SockOpt::PeerCred => {
                let cred = match &self.transport {
                    UnixTransport::Stream(st) => st.lock().phase.peer_cred(),
                    UnixTransport::Seqpacket(st) => st.lock().phase.peer_cred(),
                    UnixTransport::Dgram { state, .. } => {
                        state.lock().dgram.peer_cred.map_or_else(invalid_abi_cred, to_abi_cred)
                    }
                };
                Ok(OptVal::Ucred(cred))
            }
            SockOpt::PassCred => Ok(OptVal::Int(i32::from(self.with_common(|c, _| c.passcred)))),
            // Linux v6.12 `net/core/sock.c` (`sk_getsockopt`): `SO_*BUFFORCE` are set-only (-ENOPROTOOPT).
            SockOpt::SndBuf => Ok(OptVal::Int(self.with_common(|c, _| c.sndbuf as i32))),
            SockOpt::RcvBuf => Ok(OptVal::Int(self.with_common(|c, _| c.rcvbuf as i32))),
            SockOpt::RcvTimeo => Ok(OptVal::Timeout(self.with_common(|c, _| c.rcvtimeo))),
            SockOpt::SndTimeo => Ok(OptVal::Timeout(self.with_common(|c, _| c.sndtimeo))),
            SockOpt::Type => Ok(OptVal::Int(self.unix_type.to_raw())),
            SockOpt::Domain => Ok(OptVal::Int(i32::from(AF_UNIX))),
            SockOpt::Protocol => Ok(OptVal::Int(0)),
            SockOpt::AcceptConn => {
                let listening = match &self.transport {
                    UnixTransport::Stream(st) => matches!(st.lock().phase, ConnPhase::Listening(_)),
                    UnixTransport::Seqpacket(st) => matches!(st.lock().phase, ConnPhase::Listening(_)),
                    UnixTransport::Dgram { .. } => false,
                };
                Ok(OptVal::Int(i32::from(listening)))
            }
            SockOpt::Error => {
                let reset = match &self.transport {
                    UnixTransport::Stream(st) => Self::pair_error(st),
                    UnixTransport::Seqpacket(st) => Self::pair_error(st),
                    UnixTransport::Dgram { ep, .. } => ep.queue.lock().queue.take_error(),
                };
                Ok(OptVal::Int(if reset { errno::ECONNRESET as i32 } else { 0 }))
            }
            // C5 (#482): remaining SOL_SOCKET options per Linux v6.12 `net/core/sock.c` (`sk_getsockopt`).
            SockOpt::ReuseAddr => Ok(OptVal::Int(i32::from(self.with_common(|c, _| c.reuse_addr)))),
            SockOpt::ReusePort => Ok(OptVal::Int(i32::from(self.with_common(|c, _| c.reuse_port)))),
            SockOpt::KeepAlive => Ok(OptVal::Int(i32::from(self.with_common(|c, _| c.keepalive)))),
            SockOpt::Broadcast => Ok(OptVal::Int(i32::from(self.with_common(|c, _| c.broadcast)))),
            SockOpt::Linger => Ok(OptVal::Linger(self.with_common(|c, _| c.linger.to_linger()))),
            _ => self.with_common(|c, _| c.echoed.get(opt)).ok_or(errno::ENOPROTOOPT),
        }
    }

    fn fionread(&self) -> Result<usize, u32> {
        match &self.transport {
            UnixTransport::Stream(st) => Self::pair_fionread(st),
            UnixTransport::Seqpacket(st) => Self::pair_fionread(st),
            UnixTransport::Dgram { ep, .. } => Ok(ep.queue.lock().queue.fionread()),
        }
    }

    fn tiocoutq(&self) -> Result<usize, u32> {
        Ok(match &self.transport {
            UnixTransport::Stream(st) => Self::pair_tiocoutq(st),
            UnixTransport::Seqpacket(st) => Self::pair_tiocoutq(st),
            UnixTransport::Dgram { ep, .. } => ep.budget.lock().outq_len(),
        })
    }

    fn release(&self) {
        match &self.transport {
            UnixTransport::Stream(st) => self.release_pair(st),
            UnixTransport::Seqpacket(st) => self.release_pair(st),
            UnixTransport::Dgram { ep, state } => {
                let (bound, old_state) = {
                    let mut st = state.lock();
                    let bound = st.common.bind.take();
                    let old = core::mem::replace(&mut st.dgram, DgramState { closed: true, ..DgramState::new() });
                    (bound, old)
                };
                if let Some(bound) = bound {
                    unregister_bound(bound, &self.self_weak);
                }
                if !old_state.closed {
                    let (undel, old_reg) = {
                        let mut g = ep.queue.lock();
                        let old_reg = if !g.queue.is_closed() { g.unregister_inflight() } else { None };
                        (g.queue.close(), old_reg)
                    };
                    drop(old_reg);
                    ep.write_waiter.0.notify(PollMask::OUT | PollMask::HUP);
                    // unix_release_sock sets sk_err only for STREAM/SEQPACKET
                    // (Linux v6.12 net/unix/af_unix.c:702-709). No peer reset here.
                    drain_undelivered(undel);
                }
                dispose(old_state);
            }
        }
        self.poll.notify(PEER_HUP);
    }

    fn as_unix(&self) -> Option<&UnixSocket> {
        Some(self)
    }
}

/// Construct an unbound AF_UNIX socket.
pub fn create_socket(kind: SockKind, _protocol: i32) -> Result<Arc<dyn SockOps>, u32> {
    Ok(UnixSocket::new_unbound(kind)?)
}

/// Construct a connected AF_UNIX socket pair.
pub fn create_socketpair(kind: SockKind, _protocol: i32) -> Result<SockPair, u32> {
    let (a, b) = UnixSocket::new_pair(kind)?;
    Ok((a, b))
}

crate::ktest!(
    fn writer_refunds_wake_before_pollout_watermark() {
        ktests::writer_refunds_wake_before_pollout_watermark()
    }
);
crate::ktest!(
    fn datagram_poll_relays_peer_queue_space_and_shutdown() {
        ktests::datagram_poll_relays_peer_queue_space_and_shutdown()
    }
);
crate::ktest!(
    fn accept_releases_listener_before_wait_and_notify() {
        ktests::accept_releases_listener_before_wait_and_notify()
    }
);
crate::ktest!(
    fn blocking_accept_wakes_on_connect() {
        ktests::blocking_accept_wakes_on_connect()
    }
);
crate::ktest!(
    fn path_bind_makes_a_socket_inode_on_tmpfs_and_ext4() {
        ktests::path_bind_makes_a_socket_inode_on_tmpfs_and_ext4()
    }
);
crate::ktest!(
    fn unlinked_ext4_socket_does_not_capture_reused_inode() {
        ktests::unlinked_ext4_socket_does_not_capture_reused_inode()
    }
);
crate::ktest!(
    fn unlink_while_bound_keeps_the_socket_and_frees_the_name() {
        ktests::unlink_while_bound_keeps_the_socket_and_frees_the_name()
    }
);
crate::ktest!(
    fn blocked_readers_observe_send_shutdown_and_close() {
        ktests::blocked_readers_observe_send_shutdown_and_close()
    }
);
crate::ktest!(
    fn seqpacket_blocked_connect_wakes_on_accept() {
        ktests::seqpacket_blocked_connect_wakes_on_accept()
    }
);
crate::ktest!(
    fn release_frees_abstract_name_while_socket_is_referenced() {
        ktests::release_frees_abstract_name_while_socket_is_referenced()
    }
);
crate::ktest!(
    fn datagram_budget_wait_observes_shutdown_and_peer_change() {
        ktests::datagram_budget_wait_observes_shutdown_and_peer_change()
    }
);
crate::ktest!(
    fn unix_credentials_abstract_types_and_error_ordering() {
        ktests::unix_credentials_abstract_types_and_error_ordering()
    }
);
crate::ktest!(
    fn af_unix_charges_the_shared_network_budget() {
        ktests::af_unix_charges_the_shared_network_budget()
    }
);
crate::ktest!(
    fn stream_initial_charges_and_sndbuf_errors_preserve_state() {
        ktests::stream_initial_charges_and_sndbuf_errors_preserve_state()
    }
);
crate::ktest!(
    fn dispose_runs_after_queue_unlock() {
        ktests::dispose_runs_after_queue_unlock()
    }
);
crate::ktest!(
    fn dgram_explicit_dead_peer_disconnects_and_error_order() {
        ktests::dgram_explicit_dead_peer_disconnects_and_error_order()
    }
);
crate::ktest!(
    fn state_changes_wake_blocked_unix_waiters() {
        ktests::state_changes_wake_blocked_unix_waiters()
    }
);
crate::ktest!(
    fn dgram_reset_on_send_and_live_peer_names() {
        ktests::dgram_reset_on_send_and_live_peer_names()
    }
);
crate::ktest!(
    fn dgram_send_waits_for_budget_before_resolving_peer() {
        ktests::dgram_send_waits_for_budget_before_resolving_peer()
    }
);
crate::ktest!(
    fn sndbuf_set_while_connecting_applies_to_the_pair() {
        ktests::sndbuf_set_while_connecting_applies_to_the_pair()
    }
);
crate::ktest!(
    fn wait_loop_rechecks_peer_bind_and_seqpacket_reset() {
        ktests::wait_loop_rechecks_peer_bind_and_seqpacket_reset()
    }
);
crate::ktest!(
    fn connected_receives_report_the_sender_address() {
        ktests::connected_receives_report_the_sender_address()
    }
);
crate::ktest!(
    fn unix_c5_options_roundtrip() {
        ktests::unix_c5_options_roundtrip()
    }
);
crate::ktest!(
    fn pre_connect_shutdown_applies_before_accept() {
        ktests::pre_connect_shutdown_applies_before_accept()
    }
);
crate::ktest!(
    fn release_while_connecting_aborts_without_enqueue() {
        ktests::release_while_connecting_aborts_without_enqueue()
    }
);
crate::ktest!(
    fn unix_tiocoutq_stream_dgram_and_seqpacket() {
        ktests::unix_tiocoutq_stream_dgram_and_seqpacket()
    }
);
crate::ktest!(
    fn scm_rights_recv_efault_matches_linux_and_leaks_no_fds() {
        ktests::scm_rights_recv_efault_matches_linux_and_leaks_no_fds()
    }
);
crate::ktest!(
    fn scm_rights_peek_efault_no_control_preserves_message_and_fd() {
        ktests::scm_rights_peek_efault_no_control_preserves_message_and_fd()
    }
);

#[cfg(feature = "ktest")]
mod ktests {
    use super::*;
    use core::mem::offset_of;

    use lumen_sockabi::abi::SOCKADDR_UN_LEN;

    use crate::linux::{general, ioctl, net};
    use crate::net::sock::ktest_support::{get_msghdr, neg, put_msghdr, read_fd_pair, syscall};
    use crate::user::{copy_from_user, copy_to_user};
    use crate::vfs::page_cache::ktest_files::Ext4Volume;
    use crate::{kassert, kassert_eq};

    #[derive(Default)]
    struct WakeCount(core::sync::atomic::AtomicUsize);

    impl PollWaker for WakeCount {
        fn wake(&self, _: PollMask, _: &mut PollDefer) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn test_send_to(
        sock: &dyn SockOps,
        base: u64,
        len: usize,
        to: Option<SockAddr>,
        nonblock: bool,
    ) -> Result<usize, u32> {
        use crate::net::sock::{UserIovec, UserSpan};
        sock.send(&mut SendIo {
            under_pipe_lock: false,
            iov: UserIovec::new(&[UserSpan { base, len }]),
            named: to.is_some(),
            to,
            rights: Vec::new(),
            creds: None,
            flags: MSG_NOSIGNAL,
            nonblock,
        })
    }

    fn test_send(sock: &dyn SockOps, base: u64, len: usize, nonblock: bool) -> Result<usize, u32> {
        test_send_to(sock, base, len, None, nonblock)
    }

    fn test_recv(sock: &dyn SockOps, base: u64, len: usize) -> Result<usize, u32> {
        use crate::net::sock::{UserIovec, UserSpan};
        sock.recv(&mut RecvIo { iov: UserIovec::new(&[UserSpan { base, len }]), flags: 0, nonblock: true })
            .map(|done| done.bytes)
    }

    pub(super) fn writer_refunds_wake_before_pollout_watermark() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for kind in [SockKind::Stream, SockKind::Dgram, SockKind::Seqpacket] {
                let (sender, receiver) = create_socketpair(kind, 0).map_err(|_| "pair")?;
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                let (len, reads) = if kind == SockKind::Stream { (4544, 128) } else { (2300, 2300) };
                kassert_eq!(test_send(&*sender, base, len, true), Ok(len));
                if kind != SockKind::Stream {
                    kassert_eq!(test_send(&*sender, base, len, true), Ok(len));
                }
                kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::EAGAIN));
                let counter = Arc::new(WakeCount::default());
                let waker: Arc<dyn PollWaker> = counter.clone();
                let (mask, guard) = sender.poll(AccessMode::ReadWrite, Some(&waker));
                kassert!(!mask.contains(PollMask::OUT));
                let sending = sender.clone();
                let writer = process::spawn_test_thread(move |_| test_send(&*sending, base, 1, false))?;
                kassert!(writer.settle());
                kassert_eq!(test_recv(&*receiver, base + 8192, reads), Ok(reads));
                // Admission has opened, but more than sndbuf/4 is still
                // charged: EMPTY notify would lose this blocking wake.
                kassert!(counter.0.load(Ordering::SeqCst) > 0);
                kassert!(!sender.poll(AccessMode::ReadWrite, None).0.contains(PollMask::OUT));
                kassert_eq!(writer.join()?, Ok(1));
                drop(guard);
                sender.release();
                receiver.release();
            }
            Ok(())
        })?
    }

    pub(super) fn datagram_poll_relays_peer_queue_space_and_shutdown() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for close_peer in [false, true] {
                let receiver = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "receiver")?;
                let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
                let addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-poll").unwrap());
                receiver.bind(&addr).map_err(|_| "bind")?;
                sender.connect(&addr, true).map_err(|_| "connect")?;
                let counter = Arc::new(WakeCount::default());
                let waker: Arc<dyn PollWaker> = counter.clone();
                let (mask, guard) = sender.poll(AccessMode::ReadWrite, Some(&waker));
                kassert!(mask.contains(PollMask::OUT));
                for _ in 0..=DEFAULT_MAX_DGRAM_QLEN {
                    kassert_eq!(test_send(&*sender, base, 1, true), Ok(1));
                }
                kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::EAGAIN));
                kassert!(!sender.poll(AccessMode::ReadWrite, None).0.contains(PollMask::OUT));
                counter.0.store(0, Ordering::SeqCst);
                kassert_eq!(test_recv(&*receiver, base + 8192, 1), Ok(1));
                kassert!(counter.0.load(Ordering::SeqCst) > 0);
                kassert!(sender.poll(AccessMode::ReadWrite, None).0.contains(PollMask::OUT));
                kassert_eq!(test_send(&*sender, base, 1, true), Ok(1));
                counter.0.store(0, Ordering::SeqCst);
                if close_peer {
                    receiver.release();
                } else {
                    receiver.shutdown(ShutdownHow::Read).map_err(|_| "shutdown")?;
                }
                kassert!(counter.0.load(Ordering::SeqCst) > 0);
                kassert!(sender.poll(AccessMode::ReadWrite, None).0.contains(PollMask::OUT));
                kassert_eq!(
                    test_send(&*sender, base, 1, true),
                    Err(if close_peer { errno::ECONNREFUSED } else { errno::EPIPE })
                );
                sender.disconnect().map_err(|_| "disconnect")?;
                let UnixTransport::Dgram { ep, .. } = &receiver.transport else {
                    return Err("dgram");
                };
                kassert_eq!(ep.write_waiter.0.subscriber_count(), 0);
                drop(guard);
                sender.release();
                receiver.release();
            }
            Ok(())
        })?
    }

    pub(super) fn accept_releases_listener_before_wait_and_notify() -> crate::ktest::TestResult {
        use core::sync::atomic::AtomicBool;
        use lumen_vfs::PollDefer;

        // The notification probe checks Lock 0 directly, without gate admission.
        struct Probe {
            listener: Arc<UnixListener<usize>>,
            notified_unlocked: AtomicBool,
        }
        impl PollWaker for Probe {
            fn wake(&self, ready: PollMask, _: &mut PollDefer) {
                self.notified_unlocked
                    .store(ready.contains(PollMask::OUT) && self.listener.inner.lock0_is_free(), Ordering::SeqCst);
            }
        }

        let listener =
            Arc::new(UnixListener::try_new(0, UnixUcred::new(1, 0, 0), UnixName::Unnamed).map_err(|_| "listener")?);
        let probe = Arc::new(Probe { listener: listener.clone(), notified_unlocked: AtomicBool::new(false) });
        let _guard = listener.connect_waiter.0.subscribe(probe.clone());
        kassert_eq!(listener.accept(true, || panic!("nonblocking accept waited")), Err(errno::EAGAIN));

        // This is the same wait boundary used by both stream and seqpacket.
        // try_lock turns a retained match-scrutinee guard into a failure,
        // rather than hanging the VM in block_on's readiness callback.
        let accepted = listener.accept(false, || {
            let mut g = listener.inner.try_lock().ok_or(errno::EDEADLK)?;
            if matches!(g.listener.connect(478), ConnectOutcome::Queued) { Ok(()) } else { Err(errno::EINVAL) }
        });
        kassert_eq!(accepted, Ok(478));
        kassert!(probe.notified_unlocked.load(Ordering::SeqCst));
        kassert_eq!(listener.accept(false, || Err(errno::EINTR)), Err(errno::EINTR));
        let pending = listener.inner.lock().listener.close();
        drop(pending);
        kassert_eq!(listener.accept(false, || panic!("closed listener waited")), Err(errno::EINVAL));
        Ok(())
    }

    pub(super) fn blocking_accept_wakes_on_connect() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            for kind in [SockKind::Stream, SockKind::Seqpacket] {
                let server = UnixSocket::new_unbound(kind).map_err(|_| "server")?;
                let addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-blocked-accept").unwrap());
                server.bind(&addr).map_err(|_| "bind")?;
                server.listen(0).map_err(|_| "listen")?;
                kassert_eq!(server.fionread(), Err(errno::EINVAL));
                kassert_eq!(server.accept(true).err(), Some(errno::EAGAIN));
                let accepting = server.clone();
                let thread = process::spawn_test_thread(move |_| accepting.accept(false))?;
                kassert!(thread.settle());
                kassert!(server.lock_free());
                // A socket wait has subscribed; a recursive SleepMutex
                // wait (the original bug) has not.
                kassert_eq!(server.poll.subscriber_count(), 1);
                let client = UnixSocket::new_unbound(kind).map_err(|_| "client")?;
                client.connect(&addr, true).map_err(|_| "connect")?;
                kassert!(!thread.settle());
                let (accepted, _) = thread.join()?.map_err(|_| "accept")?;
                kassert_eq!(accepted.kind(), kind);
                kassert_eq!(server.poll.subscriber_count(), 0);
                accepted.release();
                client.release();

                let accepting = server.clone();
                let thread = process::spawn_test_thread(move |_| accepting.accept(false))?;
                kassert!(thread.settle());
                kassert!(server.lock_free());
                kassert_eq!(server.poll.subscriber_count(), 1);
                server.shutdown(ShutdownHow::Read).map_err(|_| "shutdown listener")?;
                kassert!(!thread.settle());
                kassert_eq!(thread.join()?.err(), Some(errno::EINVAL));
                // Linux's nonblocking path does not enter the shutdown wait.
                kassert_eq!(server.accept(true).err(), Some(errno::EAGAIN));
                let refused = UnixSocket::new_unbound(kind).map_err(|_| "refused client")?;
                kassert_eq!(refused.connect(&addr, true), Err(errno::ECONNREFUSED));
                refused.release();
                server.release();
            }
            Ok(())
        })?
    }

    fn encode_unix_path(path: &[u8]) -> Result<([u8; SOCKADDR_UN_LEN + 1], usize), &'static str> {
        let sa = SockAddr::Unix(UnixName::path(path).map_err(|_| "unix path")?);
        let mut buf = [0u8; SOCKADDR_UN_LEN + 1];
        let len = sa.encode(&mut buf);
        Ok((buf, len))
    }

    fn check_path_bind_at(base: u64, sock_path: &[u8], link_path: &[u8]) -> Result<(), &'static str> {
        let addr_va = base;
        let path_va = base + 256;
        let link_va = base + 512;
        let stat_va = base + 768;
        let io_va = base + 1024;

        let (raw_addr, addr_len) = encode_unix_path(sock_path)?;
        let (raw_link_addr, link_addr_len) = encode_unix_path(link_path)?;
        let mut c_sock = Vec::with_capacity(sock_path.len() + 1);
        c_sock.extend_from_slice(sock_path);
        c_sock.push(0);
        let mut c_link = Vec::with_capacity(link_path.len() + 1);
        c_link.extend_from_slice(link_path);
        c_link.push(0);

        copy_to_user(path_va, &c_sock).map_err(|_| "copy sock path")?;
        copy_to_user(link_va, &c_link).map_err(|_| "copy link path")?;

        let srv = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
        kassert!((srv as i64) >= 3);
        copy_to_user(addr_va, &raw_addr[..addr_len]).map_err(|_| "copy sockaddr")?;
        kassert_eq!(syscall(general::__NR_bind, [srv, addr_va, addr_len as u64, 0, 0, 0]), 0);
        kassert_eq!(syscall(general::__NR_listen, [srv, 4, 0, 0, 0, 0]), 0);

        // stat reports S_IFSOCK.
        kassert_eq!(syscall(general::__NR_newfstatat, [general::AT_FDCWD as u64, path_va, stat_va, 0, 0, 0]), 0);
        let mut raw_stat = [0u8; size_of::<general::stat>()];
        copy_from_user(&mut raw_stat, stat_va).map_err(|_| "read stat")?;
        let st_mode = u32::from_le_bytes(
            raw_stat[offset_of!(general::stat, st_mode)..offset_of!(general::stat, st_mode) + 4].try_into().unwrap(),
        );
        kassert_eq!(st_mode & general::S_IFMT, general::S_IFSOCK);

        // A second bind on the same path fails with -EADDRINUSE.
        let dup = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
        kassert!((dup as i64) >= 3);
        kassert_eq!(syscall(general::__NR_bind, [dup, addr_va, addr_len as u64, 0, 0, 0]), neg(errno::EADDRINUSE));
        kassert_eq!(syscall(general::__NR_close, [dup, 0, 0, 0, 0, 0]), 0);

        // open on the socket node returns -ENXIO; O_PATH succeeds.
        kassert_eq!(
            syscall(general::__NR_openat, [general::AT_FDCWD as u64, path_va, u64::from(general::O_RDONLY), 0, 0, 0]),
            neg(errno::ENXIO)
        );
        let opath =
            syscall(general::__NR_openat, [general::AT_FDCWD as u64, path_va, u64::from(general::O_PATH), 0, 0, 0]);
        kassert!((opath as i64) >= 3);
        kassert_eq!(syscall(general::__NR_close, [opath, 0, 0, 0, 0, 0]), 0);

        // Hard link reaches the same socket via (DevId, Ino).
        kassert_eq!(
            syscall(general::__NR_linkat, [general::AT_FDCWD as u64, path_va, general::AT_FDCWD as u64, link_va, 0, 0],),
            0
        );
        let cli = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
        kassert!((cli as i64) >= 3);
        copy_to_user(addr_va, &raw_link_addr[..link_addr_len]).map_err(|_| "copy link sockaddr")?;
        kassert_eq!(syscall(general::__NR_connect, [cli, addr_va, link_addr_len as u64, 0, 0, 0]), 0);

        let acc = syscall(general::__NR_accept4, [srv, 0, 0, 0, 0, 0]);
        kassert!((acc as i64) >= 3);
        copy_to_user(io_va, b"hardlink-ok").map_err(|_| "copy msg")?;
        kassert_eq!(syscall(general::__NR_write, [cli, io_va, 11, 0, 0, 0]), 11);
        let mut got = [0u8; 16];
        kassert_eq!(syscall(general::__NR_read, [acc, io_va + 64, 16, 0, 0, 0]), 11);
        copy_from_user(&mut got[..11], io_va + 64).map_err(|_| "read msg")?;
        kassert_eq!(&got[..11], b"hardlink-ok");

        kassert_eq!(syscall(general::__NR_close, [acc, 0, 0, 0, 0, 0]), 0);
        kassert_eq!(syscall(general::__NR_close, [cli, 0, 0, 0, 0, 0]), 0);
        kassert_eq!(syscall(general::__NR_close, [srv, 0, 0, 0, 0, 0]), 0);

        // After closing the server, connecting to the stale socket node returns -ECONNREFUSED.
        let stale = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
        kassert!((stale as i64) >= 3);
        kassert_eq!(
            syscall(general::__NR_connect, [stale, addr_va, link_addr_len as u64, 0, 0, 0]),
            neg(errno::ECONNREFUSED)
        );
        kassert_eq!(syscall(general::__NR_close, [stale, 0, 0, 0, 0, 0]), 0);

        kassert_eq!(syscall(general::__NR_unlinkat, [general::AT_FDCWD as u64, link_va, 0, 0, 0, 0]), 0);
        kassert_eq!(syscall(general::__NR_unlinkat, [general::AT_FDCWD as u64, path_va, 0, 0, 0, 0]), 0);
        Ok(())
    }

    pub(super) fn path_bind_makes_a_socket_inode_on_tmpfs_and_ext4() -> crate::ktest::TestResult {
        // 1. Bind, stat S_IFSOCK, EADDRINUSE, hard-link connect, and open -ENXIO on tmpfs.
        process::in_test_process(|_pid| {
            check_path_bind_at(process::KTEST_USER_VA, b"/tmp/unix-ktest-tmp.sock", b"/tmp/unix-ktest-tmp-hl.sock")
        })??;

        // 2. Mount a scratch ext4 volume at `/tmp/unix-ktest-ext4` and run the same checks.
        let vol = Ext4Volume::new(478)?;
        let mnt = "/tmp/unix-ktest-ext4";
        let mp = lumen_vfs::mkdir_at(tables(), None, mnt.as_bytes(), 0o755, 0).map_err(|_| "mkdir ext4 mnt")?;
        let (mp_dev, mp_ino) = (mp.dev_id(), mp.ino());
        tables().mount(mp, mnt, vol.fs()).map_err(|_| "mount ext4")?;
        let res = process::in_test_process(|_pid| {
            check_path_bind_at(
                process::KTEST_USER_VA,
                b"/tmp/unix-ktest-ext4/s.sock",
                b"/tmp/unix-ktest-ext4/s-hl.sock",
            )
        });
        let umounted = tables().umount(mp_dev, mp_ino);
        let removed = lumen_vfs::unlink_at(tables(), None, mnt.as_bytes(), true);
        res??;
        umounted.map_err(|_| "umount ext4")?;
        removed.map_err(|_| "rmdir ext4 mnt")?;
        Ok(())
    }

    pub(super) fn unlinked_ext4_socket_does_not_capture_reused_inode() -> crate::ktest::TestResult {
        let vol = Ext4Volume::new(480)?;
        let mnt = "/tmp/unix-reused-ext4";
        let mp = lumen_vfs::mkdir_at(tables(), None, mnt.as_bytes(), 0o755, 0).map_err(|_| "mkdir")?;
        let key = (mp.dev_id(), mp.ino());
        tables().mount(mp, mnt, vol.fs()).map_err(|_| "mount")?;
        let result = process::in_test_process(|_| {
            let path = b"/tmp/unix-reused-ext4/sock";
            let addr = SockAddr::Unix(UnixName::path(path).unwrap());
            let old = UnixSocket::new_unbound(SockKind::Stream).map_err(|_| "old socket")?;
            old.bind(&addr).map_err(|_| "bind")?;
            old.listen(1).map_err(|_| "listen")?;
            let original = match old.with_common(|c, _| c.bind.bound()) {
                Some(BoundAddr::Path { key, .. }) => key,
                _ => return Err("path binding missing"),
            };
            lumen_vfs::unlink_at(tables(), None, path, false).map_err(|_| "unlink")?;
            let node = mknod_unix_path(path).map_err(|_| "stale socket node")?;
            // Positive control: the scratch allocator actually reused the
            // disk inode number, while this is a distinct VFS inode.
            kassert_eq!((node.dev_id(), node.ino()), original);
            let client = UnixSocket::new_unbound(SockKind::Stream).map_err(|_| "client")?;
            kassert_eq!(client.connect(&addr, true), Err(errno::ECONNREFUSED));
            old.release();
            client.release();
            drop(node);
            lumen_vfs::unlink_at(tables(), None, path, false).map_err(|_| "remove stale")?;
            Ok(())
        });
        let unmounted = tables().umount(key.0, key.1);
        let removed = lumen_vfs::unlink_at(tables(), None, mnt.as_bytes(), true);
        result??;
        unmounted.map_err(|_| "umount")?;
        removed.map_err(|_| "rmdir")?;
        Ok(())
    }

    pub(super) fn unlink_while_bound_keeps_the_socket_and_frees_the_name() -> crate::ktest::TestResult {
        process::in_test_process(|_pid| {
            let base = process::KTEST_USER_VA;
            let addr_va = base;
            let path_va = base + 256;
            let io_va = base + 512;
            let sock_path = b"/tmp/unix-unlink-ktest.sock";
            let (raw_addr, addr_len) = encode_unix_path(sock_path)?;
            let mut c_path = Vec::with_capacity(sock_path.len() + 1);
            c_path.extend_from_slice(sock_path);
            c_path.push(0);
            copy_to_user(addr_va, &raw_addr[..addr_len]).map_err(|_| "copy addr")?;
            copy_to_user(path_va, &c_path).map_err(|_| "copy path")?;

            // First listener binds, accepts one client, then the path is unlinked.
            let s1 = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((s1 as i64) >= 3);
            kassert_eq!(syscall(general::__NR_bind, [s1, addr_va, addr_len as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [s1, 4, 0, 0, 0, 0]), 0);

            let c1 = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((c1 as i64) >= 3);
            kassert_eq!(syscall(general::__NR_connect, [c1, addr_va, addr_len as u64, 0, 0, 0]), 0);
            let a1 = syscall(general::__NR_accept4, [s1, 0, 0, 0, 0, 0]);
            kassert!((a1 as i64) >= 3);

            // Unlink while s1 is still bound and c1/a1 are connected.
            kassert_eq!(syscall(general::__NR_unlinkat, [general::AT_FDCWD as u64, path_va, 0, 0, 0, 0]), 0);

            // Existing connection keeps working after unlink.
            copy_to_user(io_va, b"still-live").map_err(|_| "copy live")?;
            kassert_eq!(syscall(general::__NR_write, [c1, io_va, 10, 0, 0, 0]), 10);
            let mut got = [0u8; 16];
            kassert_eq!(syscall(general::__NR_read, [a1, io_va + 64, 16, 0, 0, 0]), 10);
            copy_from_user(&mut got[..10], io_va + 64).map_err(|_| "read live")?;
            kassert_eq!(&got[..10], b"still-live");

            // The freed path can immediately be bound by a second listener.
            let s2 = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((s2 as i64) >= 3);
            kassert_eq!(syscall(general::__NR_bind, [s2, addr_va, addr_len as u64, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [s2, 4, 0, 0, 0, 0]), 0);

            let c2 = syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!((c2 as i64) >= 3);
            kassert_eq!(syscall(general::__NR_connect, [c2, addr_va, addr_len as u64, 0, 0, 0]), 0);
            let a2 = syscall(general::__NR_accept4, [s2, 0, 0, 0, 0, 0]);
            kassert!((a2 as i64) >= 3);

            copy_to_user(io_va, b"new-server").map_err(|_| "copy new")?;
            kassert_eq!(syscall(general::__NR_write, [c2, io_va, 10, 0, 0, 0]), 10);
            kassert_eq!(syscall(general::__NR_read, [a2, io_va + 64, 16, 0, 0, 0]), 10);
            copy_from_user(&mut got[..10], io_va + 64).map_err(|_| "read new")?;
            kassert_eq!(&got[..10], b"new-server");

            for fd in [a2, c2, s2, a1, c1, s1] {
                kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
            }
            kassert_eq!(syscall(general::__NR_unlinkat, [general::AT_FDCWD as u64, path_va, 0, 0, 0, 0]), 0);
            Ok(())
        })??;
        Ok(())
    }

    pub(super) fn blocked_readers_observe_send_shutdown_and_close() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for kind in [SockKind::Stream, SockKind::Seqpacket, SockKind::Dgram] {
                for event in 0..3 {
                    let (sender, receiver) = UnixSocket::new_pair(kind).map_err(|_| "pair")?;
                    let reading = receiver.clone();
                    let reader = process::spawn_test_thread(move |_| {
                        use crate::net::sock::{UserIovec, UserSpan};
                        reading
                            .recv(&mut RecvIo {
                                iov: UserIovec::new(&[UserSpan { base: base + 8192, len: 16 }]),
                                flags: 0,
                                nonblock: false,
                            })
                            .map(|r| r.bytes)
                    })?;
                    kassert!(reader.settle());
                    kassert!(receiver.lock_free());
                    match event {
                        0 => {
                            copy_to_user(base, b"wake").map_err(|_| "payload")?;
                            kassert_eq!(test_send(&*sender, base, 4, true), Ok(4));
                        }
                        1 => sender.shutdown(ShutdownHow::Write).map_err(|_| "shutdown")?,
                        _ => sender.release(),
                    }
                    if kind == SockKind::Dgram && event != 0 {
                        // Datagram peers receive no EOF on close/SHUT_WR:
                        // af_unix.c:702-709,3053-3074 restrict propagation to
                        // STREAM/SEQPACKET. A local SHUT_RD is the wake control.
                        kassert_eq!(test_recv(&*receiver, base + 12288, 16), Err(errno::EAGAIN));
                        kassert!(reader.settle());
                        kassert!(receiver.lock_free());
                        receiver.shutdown(ShutdownHow::Read).map_err(|_| "local shutdown")?;
                    }
                    kassert!(!reader.settle());
                    kassert_eq!(reader.join()?, Ok(if event == 0 { 4 } else { 0 }));
                    if event == 0 {
                        let mut got = [0; 4];
                        copy_from_user(&mut got, base + 8192).map_err(|_| "read payload")?;
                        kassert_eq!(&got, b"wake");
                    }
                    sender.release();
                    receiver.release();
                }
            }
            Ok(())
        })?
    }

    pub(super) fn seqpacket_blocked_connect_wakes_on_accept() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let server = UnixSocket::new_unbound(SockKind::Seqpacket).map_err(|_| "server")?;
            let addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-seq-backlog").unwrap());
            server.bind(&addr).map_err(|_| "bind")?;
            server.listen(0).map_err(|_| "listen")?;
            let first = UnixSocket::new_unbound(SockKind::Seqpacket).map_err(|_| "first")?;
            first.connect(&addr, true).map_err(|_| "fill backlog")?;
            let second = UnixSocket::new_unbound(SockKind::Seqpacket).map_err(|_| "second")?;
            kassert_eq!(second.connect(&addr, true), Err(errno::EAGAIN));
            let connecting = second.clone();
            let thread = process::spawn_test_thread(move |_| connecting.connect(&addr, false))?;
            kassert!(thread.settle());
            let UnixTransport::Seqpacket(st) = &server.transport else {
                return Err("seqpacket");
            };
            let ConnPhase::Listening(listener) = st.lock().phase.clone() else {
                return Err("listener");
            };
            kassert!(listener.inner.lock0_is_free());
            kassert_eq!(listener.connect_waiter.0.subscriber_count(), 1);
            let (a, _) = server.accept(true).map_err(|_| "first accept")?;
            kassert!(!thread.settle());
            kassert_eq!(thread.join()?, Ok(()));
            let (b, _) = server.accept(true).map_err(|_| "second accept")?;
            kassert_eq!(test_send(&*second, process::KTEST_USER_VA, 7, true), Ok(7));
            kassert_eq!(test_recv(&*b, process::KTEST_USER_VA + 8192, 16), Ok(7));
            a.release();
            b.release();
            first.release();
            second.release();
            server.release();
            Ok(())
        })?
    }

    pub(super) fn release_frees_abstract_name_while_socket_is_referenced() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            for kind in [SockKind::Stream, SockKind::Seqpacket, SockKind::Dgram] {
                let addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-released-name").unwrap());
                let old = UnixSocket::new_unbound(kind).map_err(|_| "old")?;
                old.bind(&addr).map_err(|_| "bind old")?;
                if kind != SockKind::Dgram {
                    old.listen(1).map_err(|_| "listen")?;
                }
                old.release();
                kassert!(Arc::strong_count(&old) > 0);
                let client = UnixSocket::new_unbound(kind).map_err(|_| "client")?;
                kassert_eq!(client.connect(&addr, true), Err(errno::ECONNREFUSED));
                let new = UnixSocket::new_unbound(kind).map_err(|_| "new")?;
                new.bind(&addr).map_err(|_| "rebind")?;
                // Releasing the retained old object cannot remove the new entry.
                old.release();
                if kind != SockKind::Dgram {
                    new.listen(1).map_err(|_| "listen new")?;
                }
                kassert_eq!(client.connect(&addr, true), Ok(()));
                if kind != SockKind::Dgram {
                    new.accept(true).map_err(|_| "accept")?.0.release();
                }
                client.release();
                new.release();
            }
            Ok(())
        })?
    }

    pub(super) fn datagram_budget_wait_observes_shutdown_and_peer_change() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for shut_write in [true, false] {
                let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
                let receiver = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "receiver")?;
                let other = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "other")?;
                let addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-revalidate").unwrap());
                let other_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-other").unwrap());
                receiver.bind(&addr).map_err(|_| "bind")?;
                other.bind(&other_addr).map_err(|_| "bind other")?;
                sender.connect(&addr, true).map_err(|_| "connect")?;
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                kassert_eq!(test_send(&*sender, base, 2300, true), Ok(2300));
                kassert_eq!(test_send(&*sender, base, 2300, true), Ok(2300));
                kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::EAGAIN));
                let sending = sender.clone();
                let thread = process::spawn_test_thread(move |_| test_send(&*sending, base, 1, false))?;
                kassert!(thread.settle());
                if shut_write {
                    sender.shutdown(ShutdownHow::Write).map_err(|_| "shutdown")?;
                } else {
                    receiver.connect(&other_addr, true).map_err(|_| "connect other")?;
                    // Release sender budget only after changing unix_may_send.
                    kassert_eq!(test_recv(&*receiver, base + 8192, 2300), Ok(2300));
                }
                kassert!(!thread.settle());
                kassert_eq!(thread.join()?, Err(if shut_write { errno::EPIPE } else { errno::EPERM }));
                sender.release();
                receiver.release();
                other.release();
            }
            Ok(())
        })?
    }

    pub(super) fn unix_credentials_abstract_types_and_error_ordering() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-type-namespace").unwrap());
            let stream = UnixSocket::new_unbound(SockKind::Stream).map_err(|_| "stream")?;
            stream.bind(&addr).map_err(|_| "bind stream")?;
            stream.listen(1).map_err(|_| "listen")?;
            kassert_eq!(stream.get_opt(SockOpt::PeerCred), Ok(OptVal::Ucred(to_abi_cred(current_ucred()))));
            let dgram = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "dgram")?;
            kassert_eq!(dgram.connect(&addr, true), Err(errno::ECONNREFUSED));
            dgram.bind(&addr).map_err(|_| "same bytes different type")?;
            kassert_eq!(dgram.accept(true).err(), Some(errno::EOPNOTSUPP));
            let client = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "client")?;
            client.connect(&addr, true).map_err(|_| "dgram connect")?;
            kassert_eq!(client.get_opt(SockOpt::PeerCred), Ok(OptVal::Ucred(invalid_abi_cred())));
            client.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
            client.shutdown(ShutdownHow::Write).map_err(|_| "shutdown")?;
            kassert_eq!(test_send(&*client, process::KTEST_USER_VA, 4577, true), Err(errno::EMSGSIZE));
            kassert_eq!(test_send(&*client, process::KTEST_USER_VA, 1, true), Err(errno::EPIPE));
            stream.release();
            client.release();
            dgram.release();

            let (a, b) = create_socketpair(SockKind::Seqpacket, 0).map_err(|_| "seq pair")?;
            kassert_eq!(test_send(&*a, process::KTEST_USER_VA, 1, true), Ok(1));
            b.release();
            kassert_eq!(test_send(&*a, process::KTEST_USER_VA, 1, true), Err(errno::ECONNRESET));
            kassert_eq!(test_send(&*a, process::KTEST_USER_VA, 1, true), Err(errno::EPIPE));
            a.release();
            Ok(())
        })?
    }

    pub(super) fn af_unix_charges_the_shared_network_budget() -> crate::ktest::TestResult {
        use crate::shell::{Captured, Ctx};
        process::in_test_process(|_| {
            let budget = crate::net::socket_budget().ok_or("budget initialized before stack")?;
            let net = crate::net::stack::NetStack::get();
            kassert!(core::ptr::eq(budget, net.budget()));
            let before = budget.used();
            let pair = create_socketpair(SockKind::Stream, 0).map_err(|_| "pair")?;
            kassert!(budget.used() > before);
            let mut out = Captured::default();
            let history = lumen_shell::History::new(1);
            crate::net::stack::command(net, &mut Ctx::new(&mut out, false, &history));
            kassert!(out.text.contains(&alloc::format!("socket memory {}/{}", budget.used(), budget.limit())));
            pair.0.release();
            pair.1.release();
            drop(pair);
            kassert_eq!(budget.used(), before);
            let full = budget.try_charge(budget.limit() - budget.used()).map_err(|_| "fill shared cap")?;
            kassert_eq!(charge_net_mem(1).err(), Some(errno::ENOBUFS));
            drop(full);
            kassert_eq!(budget.used(), before);
            Ok(())
        })?
    }

    pub(super) fn stream_initial_charges_and_sndbuf_errors_preserve_state() -> crate::ktest::TestResult {
        let pair = StreamPairCharged::try_new(80, DEFAULT_SNDBUF).map_err(|_| "unequal buffers")?;
        for end in [End::A, End::B] {
            kassert_eq!(pair.charges[end_index(end)].buf.bytes(), pair.pair.buffer_capacity(end));
        }
        drop(pair);
        process::in_test_process(|_| {
            // Exercise the real option update helper with a rejected transport limit.
            let a = UnixSocket::new_unbound(SockKind::Stream).map_err(|_| "socket")?;
            let conn = Arc::new(UnixConn {
                pair: GcQueue::new(StreamPairCharged::try_new(DEFAULT_SNDBUF, DEFAULT_SNDBUF).map_err(|_| "pair")?),
                polls: [a.poll.clone(), KernelPollHead::new()],
                peer_creds: [current_ucred(); 2],
                passcred: [AtomicBool::new(false), AtomicBool::new(false)],
                names: [SpinLock::new(UnixName::Unnamed), SpinLock::new(UnixName::Unnamed)],
            });
            let UnixTransport::Stream(st) = &a.transport else {
                return Err("stream");
            };
            st.lock().phase = ConnPhase::Connected { conn: conn.clone(), end: End::A };
            kassert_eq!(a.set_pair_sndbuf(st, 1, 1), Err(errno::EINVAL));
            kassert_eq!(a.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(DEFAULT_SNDBUF as i32)));
            kassert_eq!(conn.pair.lock().pair.sndbuf(End::A), DEFAULT_SNDBUF);
            a.release();
            Ok(())
        })?
    }

    pub(super) fn dispose_runs_after_queue_unlock() -> crate::ktest::TestResult {
        use core::sync::atomic::AtomicUsize;

        struct Direct<T>(T);
        impl<T> AsMut<T> for Direct<T> {
            fn as_mut(&mut self) -> &mut T {
                &mut self.0
            }
        }

        trait TryLockable: Send + Sync {
            fn is_unlocked(&self) -> bool;
        }
        impl<T: Send> TryLockable for GcQueue<T> {
            fn is_unlocked(&self) -> bool {
                self.lock0_is_free()
            }
        }

        // Proves a disposed ancillary value drops after the queue SleepMutex
        // is released by try-locking the queue from inside Drop.
        struct DropProbe {
            lock: Weak<dyn TryLockable>,
            total: Arc<AtomicUsize>,
            unlocked: Arc<AtomicUsize>,
        }

        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.total.fetch_add(1, Ordering::SeqCst);
                if self.lock.upgrade().is_some_and(|m| m.is_unlocked()) {
                    self.unlocked.fetch_add(1, Ordering::SeqCst);
                }
            }
        }

        let cred = UnixUcred::new(1, 0, 0);

        // Positive control: dropping a probe while its lock is held is caught.
        let ctrl_lock = Arc::new(GcQueue::new(0usize));
        let ctrl_try: Arc<dyn TryLockable> = ctrl_lock.clone();
        let ctrl_total = Arc::new(AtomicUsize::new(0));
        let ctrl_unlocked = Arc::new(AtomicUsize::new(0));
        {
            let _held = ctrl_lock.lock();
            drop(DropProbe {
                lock: Arc::downgrade(&ctrl_try),
                total: ctrl_total.clone(),
                unlocked: ctrl_unlocked.clone(),
            });
        }
        kassert_eq!(ctrl_total.load(Ordering::SeqCst), 1);
        kassert_eq!(ctrl_unlocked.load(Ordering::SeqCst), 0);

        // 1. Datagram receive (`recv_dgram_once`), both normal and non-peek copy fault.
        let dgram_q: Arc<GcQueue<Direct<DgramQueue<DropProbe, UnixName, ()>>>> =
            Arc::new(GcQueue::new(Direct(DgramQueue::try_new(DEFAULT_MAX_DGRAM_QLEN).map_err(|_| "dgram")?)));
        let dgram_try: Arc<dyn TryLockable> = dgram_q.clone();
        let total = Arc::new(AtomicUsize::new(0));
        let unlocked = Arc::new(AtomicUsize::new(0));
        let probe = DropProbe { lock: Arc::downgrade(&dgram_try), total: total.clone(), unlocked: unlocked.clone() };
        let payload = DgramPayload::try_from_slice(b"dg").map_err(|_| "payload")?;
        let dgram = Datagram::new(payload, None, (), cred, Some(Ancillary::from_fds(alloc::vec![probe])));
        let mut budget = SendBudget::new(DEFAULT_SNDBUF);
        let outcome = dgram_q.lock().0.send_charged(&mut budget, dgram, false);
        kassert!(matches!(outcome, DgramSendOutcome::Sent(2)));
        let mut got = [0u8; 4];
        let done = recv_dgram_once(
            &dgram_q,
            4,
            false,
            true,
            |_| None,
            |s| {
                got[..s.len()].copy_from_slice(s);
                Ok(())
            },
            |anc| ((), anc),
            |_| unreachable!("test does not peek"),
        )
        .map_err(|_| "recv_dgram_once")?
        .ok_or("expected datagram")?;
        kassert_eq!(done.copied, 2);
        kassert_eq!(&got[..2], b"dg");
        kassert_eq!(total.load(Ordering::SeqCst), 1);
        kassert_eq!(unlocked.load(Ordering::SeqCst), 1);

        let fault_probe =
            DropProbe { lock: Arc::downgrade(&dgram_try), total: total.clone(), unlocked: unlocked.clone() };
        let payload = DgramPayload::try_from_slice(b"df").map_err(|_| "payload")?;
        let dgram = Datagram::new(payload, None, (), cred, Some(Ancillary::from_fds(alloc::vec![fault_probe])));
        kassert!(matches!(dgram_q.lock().0.send_charged(&mut budget, dgram, false), DgramSendOutcome::Sent(2)));
        let fault_res = recv_dgram_once(
            &dgram_q,
            4,
            false,
            true,
            |_| None,
            |_| Err(errno::EFAULT),
            |anc| ((), anc),
            |_| unreachable!("test does not peek"),
        );
        kassert!(matches!(fault_res, Err(OnceErr::CopyFault { err, discarded: Some(_) }) if err == errno::EFAULT));
        kassert_eq!(total.load(Ordering::SeqCst), 2);
        kassert_eq!(unlocked.load(Ordering::SeqCst), 2);

        // 2. Seqpacket receive (`recv_seqpacket_once`), both normal and non-peek copy fault.
        let seq_p: Arc<GcQueue<Direct<SeqpacketPair<DropProbe, ()>>>> =
            Arc::new(GcQueue::new(Direct(SeqpacketPair::try_new(DEFAULT_SNDBUF).map_err(|_| "seq")?)));
        let seq_try: Arc<dyn TryLockable> = seq_p.clone();
        let total = Arc::new(AtomicUsize::new(0));
        let unlocked = Arc::new(AtomicUsize::new(0));
        let probe = DropProbe { lock: Arc::downgrade(&seq_try), total: total.clone(), unlocked: unlocked.clone() };
        let payload = DgramPayload::try_from_slice(b"sq").map_err(|_| "payload")?;
        let dgram = Datagram::new(payload, None, (), cred, Some(Ancillary::from_fds(alloc::vec![probe])));
        let outcome = seq_p.lock().0.send(End::A, dgram);
        kassert!(matches!(outcome, DgramSendOutcome::Sent(2)));
        let done = recv_seqpacket_once(
            &seq_p,
            End::B,
            4,
            false,
            |s| {
                got[..s.len()].copy_from_slice(s);
                Ok(())
            },
            |anc| ((), anc),
            |_| unreachable!("test does not peek"),
        )
        .map_err(|_| "recv_seqpacket_once")?
        .ok_or("expected record")?;
        kassert_eq!(done.copied, 2);
        kassert_eq!(&got[..2], b"sq");
        kassert_eq!(total.load(Ordering::SeqCst), 1);
        kassert_eq!(unlocked.load(Ordering::SeqCst), 1);

        let fault_probe =
            DropProbe { lock: Arc::downgrade(&seq_try), total: total.clone(), unlocked: unlocked.clone() };
        let payload = DgramPayload::try_from_slice(b"sf").map_err(|_| "payload")?;
        let dgram = Datagram::new(payload, None, (), cred, Some(Ancillary::from_fds(alloc::vec![fault_probe])));
        kassert!(matches!(seq_p.lock().0.send(End::A, dgram), DgramSendOutcome::Sent(2)));
        let fault_res = recv_seqpacket_once(
            &seq_p,
            End::B,
            4,
            false,
            |_| Err(errno::EFAULT),
            |anc| ((), anc),
            |_| unreachable!("test does not peek"),
        );
        kassert!(matches!(fault_res, Err(OnceErr::CopyFault { err, discarded: Some(_) }) if err == errno::EFAULT));
        kassert_eq!(total.load(Ordering::SeqCst), 2);
        kassert_eq!(unlocked.load(Ordering::SeqCst), 2);

        // 3. Stream consuming receive (`recv_stream_once`) and zero-length receive (`recv_stream_zero_once`).
        let stream_p: Arc<GcQueue<Direct<StreamPair<DropProbe>>>> =
            Arc::new(GcQueue::new(Direct(StreamPair::try_new(DEFAULT_SNDBUF).map_err(|_| "stream")?)));
        let stream_try: Arc<dyn TryLockable> = stream_p.clone();
        let total = Arc::new(AtomicUsize::new(0));
        let unlocked = Arc::new(AtomicUsize::new(0));
        let probe1 = DropProbe { lock: Arc::downgrade(&stream_try), total: total.clone(), unlocked: unlocked.clone() };
        let probe2 = DropProbe { lock: Arc::downgrade(&stream_try), total: total.clone(), unlocked: unlocked.clone() };
        kassert!(matches!(
            stream_p.lock().0.send(End::A, b"hi", cred, Some(Ancillary::from_fds(alloc::vec![probe1]))),
            StreamSendOutcome::Sent(2)
        ));
        let step = recv_stream_once(
            &stream_p,
            End::B,
            8,
            false,
            false,
            false,
            None,
            |off, s1, s2| {
                got[off..off + s1.len()].copy_from_slice(s1);
                got[off + s1.len()..off + s1.len() + s2.len()].copy_from_slice(s2);
                Ok(())
            },
            |anc| ((), anc),
            |_| unreachable!("test does not peek"),
        )
        .map_err(|_| "recv_stream_once")?;
        kassert!(matches!(step, StreamStep::Copied { copied: 2, .. }));
        kassert_eq!(&got[..2], b"hi");
        kassert_eq!(total.load(Ordering::SeqCst), 1);
        kassert_eq!(unlocked.load(Ordering::SeqCst), 1);

        kassert!(matches!(
            stream_p.lock().0.send(End::A, b"z", cred, Some(Ancillary::from_fds(alloc::vec![probe2]))),
            StreamSendOutcome::Sent(1)
        ));
        kassert!(matches!(
            recv_stream_zero_once(
                &stream_p,
                End::B,
                false,
                false,
                |anc| ((), anc),
                |_| unreachable!("test does not peek"),
            ),
            Ok(StreamZero::Data { .. })
        ));
        kassert_eq!(total.load(Ordering::SeqCst), 2);
        kassert_eq!(unlocked.load(Ordering::SeqCst), 2);
        Ok(())
    }

    pub(super) fn dgram_explicit_dead_peer_disconnects_and_error_order() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let missing_path = SockAddr::Unix(UnixName::path(b"/tmp/ktest-dgram-missing.sock").unwrap());
            let missing_abs = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-missing-abs").unwrap());

            // Item 3: EMSGSIZE and SEND_SHUTDOWN precede unix_find_other (af_unix.c:2015,2047).
            let d = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "dgram")?;
            d.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
            kassert_eq!(test_send_to(&*d, base, 4577, Some(missing_path), true), Err(errno::EMSGSIZE));
            kassert_eq!(test_send_to(&*d, base, 4577, Some(missing_abs), true), Err(errno::EMSGSIZE));
            kassert_eq!(test_send_to(&*d, base, 1, Some(missing_path), true), Err(errno::ENOENT));
            kassert_eq!(test_send_to(&*d, base, 1, Some(missing_abs), true), Err(errno::ECONNREFUSED));
            d.shutdown(ShutdownHow::Write).map_err(|_| "shutdown")?;
            kassert_eq!(test_send_to(&*d, base, 4577, Some(missing_path), true), Err(errno::EMSGSIZE));
            kassert_eq!(test_send_to(&*d, base, 1, Some(missing_path), true), Err(errno::EPIPE));
            kassert_eq!(test_send_to(&*d, base, 1, Some(missing_abs), true), Err(errno::EPIPE));
            d.release();

            // Item 4: explicit sendto(peer_addr) hitting PeerClosed disconnects
            // the connected peer (af_unix.c:2116-2142), so the next send() is ENOTCONN.
            let peer = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "peer")?;
            let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
            let peer_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-explicit-dead").unwrap());
            peer.bind(&peer_addr).map_err(|_| "bind peer")?;
            sender.connect(&peer_addr, true).map_err(|_| "connect peer")?;
            for _ in 0..=DEFAULT_MAX_DGRAM_QLEN {
                kassert_eq!(test_send_to(&*sender, base, 1, Some(peer_addr), true), Ok(1));
            }
            let sending = sender.clone();
            let thread = process::spawn_test_thread(move |_| test_send_to(&*sending, base, 1, Some(peer_addr), false))?;
            kassert!(thread.settle());
            kassert!(peer.lock_free());
            peer.release();
            kassert!(!thread.settle());
            kassert_eq!(thread.join()?, Err(errno::ECONNREFUSED));
            kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::ENOTCONN));

            // Positive control: explicit sendto to a different dead target leaves
            // the connection to a live peer intact.
            let live = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "live")?;
            let other_dead = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "other dead")?;
            let live_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-live-peer").unwrap());
            let dead_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dgram-other-dead").unwrap());
            live.bind(&live_addr).map_err(|_| "bind live")?;
            other_dead.bind(&dead_addr).map_err(|_| "bind dead")?;
            sender.connect(&live_addr, true).map_err(|_| "connect live")?;
            for _ in 0..=DEFAULT_MAX_DGRAM_QLEN {
                kassert_eq!(test_send_to(&*sender, base, 1, Some(dead_addr), true), Ok(1));
            }
            let sending = sender.clone();
            let thread = process::spawn_test_thread(move |_| test_send_to(&*sending, base, 1, Some(dead_addr), false))?;
            kassert!(thread.settle());
            kassert!(other_dead.lock_free());
            other_dead.release();
            kassert!(!thread.settle());
            kassert_eq!(thread.join()?, Err(errno::ECONNREFUSED));
            kassert_eq!(test_send(&*sender, base, 1, true), Ok(1));
            sender.release();
            live.release();
            Ok(())
        })?
    }

    pub(super) fn state_changes_wake_blocked_unix_waiters() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;

            // A1: Listener SHUT_RD wakes blocked connecters for stream and seqpacket.
            for (kind, name) in [
                (SockKind::Stream, b"ktest-wake-ls-s".as_slice()),
                (SockKind::Seqpacket, b"ktest-wake-ls-q".as_slice()),
            ] {
                let server = UnixSocket::new_unbound(kind).map_err(|_| "server")?;
                let addr = SockAddr::Unix(UnixName::abstract_name(name).unwrap());
                server.bind(&addr).map_err(|_| "bind")?;
                server.listen(0).map_err(|_| "listen")?;
                let first = UnixSocket::new_unbound(kind).map_err(|_| "first")?;
                first.connect(&addr, true).map_err(|_| "fill")?;
                let second = UnixSocket::new_unbound(kind).map_err(|_| "second")?;
                let connecting = second.clone();
                let thread = process::spawn_test_thread(move |_| connecting.connect(&addr, false))?;
                kassert!(thread.settle());
                kassert!(server.lock_free());
                server.shutdown(ShutdownHow::Read).map_err(|_| "shut_rd")?;
                kassert!(!thread.settle());
                kassert_eq!(thread.join()?, Err(errno::ECONNREFUSED));
                server.shutdown(ShutdownHow::Write).map_err(|_| "shut_wr")?;
                kassert!(server.poll(AccessMode::ReadWrite, None).0.contains(PollMask::HUP));
                first.release();
                second.release();
                server.release();
            }

            // A2: Raising SO_SNDBUF above admission (still below quarter-rule POLLOUT)
            // wakes blocked senders for stream, seqpacket, and datagram.
            for kind in [SockKind::Stream, SockKind::Seqpacket, SockKind::Dgram] {
                let (sender, receiver) = UnixSocket::new_pair(kind).map_err(|_| "pair")?;
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf 4608")?;
                if kind == SockKind::Stream {
                    kassert_eq!(test_send(&*sender, base, 4544, true), Ok(4544));
                } else {
                    kassert_eq!(test_send(&*sender, base, 2300, true), Ok(2300));
                    kassert_eq!(test_send(&*sender, base, 2300, true), Ok(2300));
                }
                kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::EAGAIN));
                kassert!(!sender.poll(AccessMode::ReadWrite, None).0.contains(PollMask::OUT));
                let sending = sender.clone();
                let writer = process::spawn_test_thread(move |_| test_send(&*sending, base, 1, false))?;
                kassert!(writer.settle());
                kassert!(sender.lock_free());
                // Doubled to 9216: admission opens, while 4544/4664 > 9216/4 (POLLOUT still false).
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(4608)).map_err(|_| "sndbuf 9216")?;
                kassert!(!writer.settle());
                kassert_eq!(writer.join()?, Ok(1));
                kassert!(!sender.poll(AccessMode::ReadWrite, None).0.contains(PollMask::OUT));
                sender.release();
                receiver.release();
            }

            // A3: Peer reading 1 byte opens coalesced stream admission (send_space == 1 <= 64)
            // and wakes a blocked same-cred stream writer.
            {
                let (sender, receiver) = UnixSocket::new_pair(SockKind::Stream).map_err(|_| "pair")?;
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                kassert_eq!(test_send(&*sender, base, 4544, true), Ok(4544));
                kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::EAGAIN));
                let sending = sender.clone();
                let writer = process::spawn_test_thread(move |_| test_send(&*sending, base, 1, false))?;
                kassert!(writer.settle());
                kassert!(sender.lock_free());
                kassert_eq!(test_recv(&*receiver, base + 8192, 1), Ok(1));
                kassert!(!writer.settle());
                kassert_eq!(writer.join()?, Ok(1));
                sender.release();
                receiver.release();
            }

            // A4: Blocked datagram sender on a full receiver queue wakes immediately (no recv)
            // on local SHUT_WR (-> EPIPE), receiver connecting elsewhere (-> EPERM),
            // receiver connecting to sender (mutual -> Ok(1)), and receiver SHUT_RD (-> EPIPE).
            for case in 0..4 {
                let receiver = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "receiver")?;
                let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
                let third = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "third")?;
                let r_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-wake-dg-r").unwrap());
                let s_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-wake-dg-s").unwrap());
                let t_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-wake-dg-t").unwrap());
                receiver.bind(&r_addr).map_err(|_| "bind r")?;
                sender.bind(&s_addr).map_err(|_| "bind s")?;
                third.bind(&t_addr).map_err(|_| "bind t")?;
                for _ in 0..=DEFAULT_MAX_DGRAM_QLEN {
                    kassert_eq!(test_send_to(&*sender, base, 1, Some(r_addr), true), Ok(1));
                }
                kassert_eq!(test_send_to(&*sender, base, 1, Some(r_addr), true), Err(errno::EAGAIN));
                let sending = sender.clone();
                let writer =
                    process::spawn_test_thread(move |_| test_send_to(&*sending, base, 1, Some(r_addr), false))?;
                kassert!(writer.settle());
                kassert!(receiver.lock_free());
                let expected = match case {
                    0 => {
                        sender.shutdown(ShutdownHow::Write).map_err(|_| "sender shut_wr")?;
                        Err(errno::EPIPE)
                    }
                    1 => {
                        receiver.connect(&t_addr, true).map_err(|_| "receiver connect third")?;
                        Err(errno::EPERM)
                    }
                    2 => {
                        receiver.connect(&s_addr, true).map_err(|_| "receiver connect sender")?;
                        Ok(1)
                    }
                    _ => {
                        receiver.shutdown(ShutdownHow::Read).map_err(|_| "receiver shut_rd")?;
                        Err(errno::EPIPE)
                    }
                };
                kassert!(!writer.settle());
                kassert_eq!(writer.join()?, expected);
                sender.release();
                receiver.release();
                third.release();
            }
            Ok(())
        })?
    }

    pub(super) fn dgram_reset_on_send_and_live_peer_names() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;

            // B1: Pending datagram reset is consumed by send_dgram (af_unix.c:2021)
            // after EMSGSIZE (af_unix.c:2015), clearing SO_ERROR and leaving recv EAGAIN.
            {
                let (a, b) = UnixSocket::new_pair(SockKind::Dgram).map_err(|_| "dgram pair")?;
                b.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                kassert_eq!(test_send(&*b, base, 4, true), Ok(4));
                a.disconnect().map_err(|_| "disconnect a")?;
                // Oversize send returns EMSGSIZE without consuming pending ECONNRESET.
                kassert_eq!(test_send(&*b, base, 4577, true), Err(errno::EMSGSIZE));
                // Next normal send consumes ECONNRESET.
                kassert_eq!(test_send(&*b, base, 1, true), Err(errno::ECONNRESET));
                kassert_eq!(b.get_opt(SockOpt::Error), Ok(OptVal::Int(0)));
                kassert_eq!(test_recv(&*b, base + 8192, 8), Err(errno::EAGAIN));
                // Subsequent send succeeds (a is still open and now unconnected).
                kassert_eq!(test_send(&*b, base, 1, true), Ok(1));
                a.release();
                b.release();
            }

            // B2: Late bind on a socketpair or connected client shows live in getpeername
            // (af_unix.c:1787-1820), and survives peer release.
            for (kind, tag) in [
                (SockKind::Stream, b"ktest-late-sp-s".as_slice()),
                (SockKind::Seqpacket, b"ktest-late-sp-q".as_slice()),
                (SockKind::Dgram, b"ktest-late-sp-d".as_slice()),
            ] {
                let (a, b) = UnixSocket::new_pair(kind).map_err(|_| "pair")?;
                kassert_eq!(b.peer_name(), Ok(SockAddr::Unix(UnixName::Unnamed)));
                let late = SockAddr::Unix(UnixName::abstract_name(tag).unwrap());
                a.bind(&late).map_err(|_| "late bind")?;
                kassert_eq!(b.peer_name(), Ok(late));
                a.release();
                kassert_eq!(b.peer_name(), Ok(late));
                b.release();
            }

            // Late bind by an initially unbound connected client (both before and after accept),
            // plus accepted SO_SNDBUF staying at DEFAULT_SNDBUF (not inheriting the listener's
            // SO_SNDBUF, per Linux v6.12 `unix_stream_connect` -> `unix_create1`).
            for (kind, s_tag, c1_tag, c2_tag) in [
                (
                    SockKind::Stream,
                    b"ktest-late-srv-s".as_slice(),
                    b"ktest-late-cli1-s".as_slice(),
                    b"ktest-late-cli2-s".as_slice(),
                ),
                (
                    SockKind::Seqpacket,
                    b"ktest-late-srv-q".as_slice(),
                    b"ktest-late-cli1-q".as_slice(),
                    b"ktest-late-cli2-q".as_slice(),
                ),
            ] {
                let srv = UnixSocket::new_unbound(kind).map_err(|_| "srv")?;
                let s_addr = SockAddr::Unix(UnixName::abstract_name(s_tag).unwrap());
                srv.bind(&s_addr).map_err(|_| "bind srv")?;
                srv.set_opt(SockOpt::SndBuf, &OptVal::Int(4096)).map_err(|_| "srv sndbuf 8192")?;
                srv.listen(4).map_err(|_| "listen")?;

                // Client 1 binds after connect, before accept.
                let cli1 = UnixSocket::new_unbound(kind).map_err(|_| "cli1")?;
                cli1.connect(&s_addr, true).map_err(|_| "connect cli1")?;
                // Change listener SO_SNDBUF after connect, before accept.
                srv.set_opt(SockOpt::SndBuf, &OptVal::Int(16_384)).map_err(|_| "srv sndbuf 32768")?;
                let c1_addr = SockAddr::Unix(UnixName::abstract_name(c1_tag).unwrap());
                cli1.bind(&c1_addr).map_err(|_| "late bind cli1")?;
                let (acc1, peer1) = srv.accept(true).map_err(|_| "accept1")?;
                kassert_eq!(peer1, Some(c1_addr));
                kassert_eq!(acc1.peer_name(), Ok(c1_addr));
                kassert_eq!(acc1.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(DEFAULT_SNDBUF as i32)));

                // Client 2 binds after accept.
                let cli2 = UnixSocket::new_unbound(kind).map_err(|_| "cli2")?;
                cli2.connect(&s_addr, true).map_err(|_| "connect cli2")?;
                let (acc2, peer2) = srv.accept(true).map_err(|_| "accept2")?;
                kassert_eq!(peer2, Some(SockAddr::Unix(UnixName::Unnamed)));
                kassert_eq!(acc2.peer_name(), Ok(SockAddr::Unix(UnixName::Unnamed)));
                let c2_addr = SockAddr::Unix(UnixName::abstract_name(c2_tag).unwrap());
                cli2.bind(&c2_addr).map_err(|_| "late bind cli2")?;
                kassert_eq!(acc2.peer_name(), Ok(c2_addr));

                acc1.release();
                acc2.release();
                cli1.release();
                cli2.release();
                srv.release();
            }
            Ok(())
        })?
    }

    pub(super) fn dgram_send_waits_for_budget_before_resolving_peer() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
            let r1 = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "r1")?;
            let r2 = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "r2")?;
            let r1_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dg-reconn-r1").unwrap());
            let r2_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-dg-reconn-r2").unwrap());
            r1.bind(&r1_addr).map_err(|_| "bind r1")?;
            r2.bind(&r2_addr).map_err(|_| "bind r2")?;
            sender.connect(&r1_addr, true).map_err(|_| "connect r1")?;
            sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf 4608")?;

            // Exhaust sender's SendBudget with two datagrams queued at r1.
            kassert_eq!(test_send(&*sender, base, 2300, true), Ok(2300));
            kassert_eq!(test_send(&*sender, base, 2300, true), Ok(2300));
            kassert_eq!(test_send(&*sender, base, 6, true), Err(errno::EAGAIN));

            // Block an unnamed send on sender's budget, then reconnect sender -> r2 during the wait.
            copy_to_user(base + 4096, b"to-new").map_err(|_| "copy payload")?;
            let sending = sender.clone();
            let writer = process::spawn_test_thread(move |_| test_send(&*sending, base + 4096, 6, false))?;
            kassert!(writer.settle());
            kassert!(sender.lock_free());
            kassert!(r1.lock_free());

            sender.connect(&r2_addr, true).map_err(|_| "reconnect r2")?;
            // Still blocked on budget until r1 drains one datagram.
            kassert!(writer.settle());
            kassert_eq!(test_recv(&*r1, base + 8192, 2300), Ok(2300));
            kassert!(!writer.settle());
            kassert_eq!(writer.join()?, Ok(6));

            // r1 holds only the second 2300-byte datagram, not "to-new".
            kassert_eq!(test_recv(&*r1, base + 8192, 2300), Ok(2300));
            kassert_eq!(test_recv(&*r1, base + 8192, 64), Err(errno::EAGAIN));

            // r2 received "to-new".
            kassert_eq!(test_recv(&*r2, base + 8192, 64), Ok(6));
            let mut got = [0u8; 6];
            copy_from_user(&mut got, base + 8192).map_err(|_| "read r2")?;
            kassert_eq!(&got, b"to-new");

            sender.release();
            r1.release();
            r2.release();
            Ok(())
        })?
    }

    pub(super) fn sndbuf_set_while_connecting_applies_to_the_pair() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for (kind, tag) in [
                (SockKind::Stream, b"ktest-conn-sndbuf-s".as_slice()),
                (SockKind::Seqpacket, b"ktest-conn-sndbuf-q".as_slice()),
            ] {
                for raise in [false, true] {
                    let srv = UnixSocket::new_unbound(kind).map_err(|_| "srv")?;
                    let addr = SockAddr::Unix(UnixName::abstract_name(tag).unwrap());
                    srv.bind(&addr).map_err(|_| "bind")?;
                    srv.listen(0).map_err(|_| "listen")?;
                    let first = UnixSocket::new_unbound(kind).map_err(|_| "first")?;
                    first.connect(&addr, true).map_err(|_| "fill backlog")?;

                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli")?;
                    if raise {
                        cli.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "init sndbuf 4608")?;
                    }
                    let connecting = cli.clone();
                    let thread = process::spawn_test_thread(move |_| connecting.connect(&addr, false))?;
                    kassert!(thread.settle());
                    kassert!(srv.lock_free());

                    // Change SO_SNDBUF while cli is blocked in ConnPhase::Connecting.
                    let (req, expected_doubled) = if raise { (8192, 16_384) } else { (2304, 4_608) };
                    cli.set_opt(SockOpt::SndBuf, &OptVal::Int(req)).map_err(|_| "set sndbuf connecting")?;

                    let (a1, _) = srv.accept(true).map_err(|_| "accept first")?;
                    kassert!(!thread.settle());
                    kassert_eq!(thread.join()?, Ok(()));
                    let (a2, _) = srv.accept(true).map_err(|_| "accept cli")?;

                    kassert_eq!(cli.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(expected_doubled)));
                    match (kind, raise) {
                        (SockKind::Stream, false) => {
                            // Lowered to 4608: max single write is 4544 (4608 - 64).
                            kassert_eq!(test_send(&*cli, base, 5000, true), Ok(4544));
                            kassert_eq!(test_send(&*cli, base, 1, true), Err(errno::EAGAIN));
                        }
                        (SockKind::Stream, true) => {
                            // Raised from 4608 to 16384: 10000 bytes fit in one write.
                            kassert_eq!(test_send(&*cli, base, 10_000, true), Ok(10_000));
                        }
                        (SockKind::Seqpacket, false) => {
                            // Lowered to 4608: 4577 > 4608 - 32 -> EMSGSIZE; 4576 succeeds.
                            kassert_eq!(test_send(&*cli, base, 4577, true), Err(errno::EMSGSIZE));
                            kassert_eq!(test_send(&*cli, base, 4576, true), Ok(4576));
                        }
                        (SockKind::Seqpacket, true) => {
                            // Raised from 4608 to 16384: 10000-byte record is admitted.
                            kassert_eq!(test_send(&*cli, base, 10_000, true), Ok(10_000));
                        }
                        _ => unreachable!(),
                    }

                    a1.release();
                    a2.release();
                    first.release();
                    cli.release();
                    srv.release();
                }
            }
            Ok(())
        })?
    }

    pub(super) fn wait_loop_rechecks_peer_bind_and_seqpacket_reset() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;

            // 1. Unnamed datagram send blocked on receiver's full queue wakes
            //    immediately on reconnect -> new peer, or disconnect -> ENOTCONN.
            for disconnect in [false, true] {
                let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
                let r1 = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "r1")?;
                let r2 = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "r2")?;
                let r1_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-qwait-r1").unwrap());
                let r2_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-qwait-r2").unwrap());
                r1.bind(&r1_addr).map_err(|_| "bind r1")?;
                r2.bind(&r2_addr).map_err(|_| "bind r2")?;
                sender.connect(&r1_addr, true).map_err(|_| "connect r1")?;
                for _ in 0..=DEFAULT_MAX_DGRAM_QLEN {
                    kassert_eq!(test_send(&*sender, base, 1, true), Ok(1));
                }
                copy_to_user(base + 4096, b"swap").map_err(|_| "payload")?;
                let sending = sender.clone();
                let writer = process::spawn_test_thread(move |_| test_send(&*sending, base + 4096, 4, false))?;
                kassert!(writer.settle());
                kassert!(r1.lock_free());
                if disconnect {
                    sender.disconnect().map_err(|_| "disconnect")?;
                    kassert!(!writer.settle());
                    kassert_eq!(writer.join()?, Err(errno::ENOTCONN));
                } else {
                    sender.connect(&r2_addr, true).map_err(|_| "reconnect r2")?;
                    kassert!(!writer.settle());
                    kassert_eq!(writer.join()?, Ok(4));
                    kassert_eq!(test_recv(&*r2, base + 8192, 16), Ok(4));
                    let mut got = [0u8; 4];
                    copy_from_user(&mut got, base + 8192).map_err(|_| "read r2")?;
                    kassert_eq!(&got, b"swap");
                }
                sender.release();
                r1.release();
                r2.release();
            }

            // 2. Unbound datagram sender bound during its budget wait stamps
            //    the new bound address onto the delivered datagram.
            {
                let sender = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "sender")?;
                let receiver = UnixSocket::new_unbound(SockKind::Dgram).map_err(|_| "receiver")?;
                let r_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-bind-wait-r").unwrap());
                let s_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-bind-wait-s").unwrap());
                receiver.bind(&r_addr).map_err(|_| "bind r")?;
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                kassert_eq!(test_send_to(&*sender, base, 2300, Some(r_addr), true), Ok(2300));
                kassert_eq!(test_send_to(&*sender, base, 2300, Some(r_addr), true), Ok(2300));
                let sending = sender.clone();
                let writer =
                    process::spawn_test_thread(move |_| test_send_to(&*sending, base + 4096, 5, Some(r_addr), false))?;
                kassert!(writer.settle());
                kassert!(sender.lock_free());
                sender.bind(&s_addr).map_err(|_| "bind during budget wait")?;
                kassert_eq!(test_recv(&*receiver, base + 8192, 2300), Ok(2300));
                kassert!(!writer.settle());
                kassert_eq!(writer.join()?, Ok(5));
                kassert_eq!(test_recv(&*receiver, base + 8192, 2300), Ok(2300));
                let done = receiver
                    .recv(&mut RecvIo {
                        iov: crate::net::sock::UserIovec::new(&[crate::net::sock::UserSpan {
                            base: base + 8192,
                            len: 16,
                        }]),
                        flags: 0,
                        nonblock: true,
                    })
                    .map_err(|_| "recv bound")?;
                kassert_eq!(done.bytes, 5);
                kassert_eq!(done.from, Some(s_addr));
                sender.release();
                receiver.release();
            }

            // 3. Blocked send_seqpacket consumes ECONNRESET when peer closes with unread data.
            {
                let (a, b) = UnixSocket::new_pair(SockKind::Seqpacket).map_err(|_| "seq pair")?;
                a.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                kassert_eq!(test_send(&*a, base, 2300, true), Ok(2300));
                kassert_eq!(test_send(&*a, base, 2300, true), Ok(2300));
                let sending = a.clone();
                let writer = process::spawn_test_thread(move |_| test_send(&*sending, base, 1, false))?;
                kassert!(writer.settle());
                kassert!(a.lock_free());
                b.release();
                kassert!(!writer.settle());
                kassert_eq!(writer.join()?, Err(errno::ECONNRESET));
                kassert_eq!(a.get_opt(SockOpt::Error), Ok(OptVal::Int(0)));
                kassert_eq!(test_send(&*a, base, 1, true), Err(errno::EPIPE));
                a.release();
            }
            Ok(())
        })?
    }

    pub(super) fn connected_receives_report_the_sender_address() -> crate::ktest::TestResult {
        use crate::net::sock::{UserIovec, UserSpan};

        process::in_test_process(|_| {
            let recv_done = |sock: &dyn SockOps, base: u64, len: usize, flags: u32| {
                let spans = if len == 0 { alloc::vec![] } else { alloc::vec![UserSpan { base, len }] };
                let mut io = RecvIo { iov: UserIovec::new(&spans), flags, nonblock: true };
                sock.recv(&mut io)
            };
            let base = process::KTEST_USER_VA;
            let _ = copy_to_user(base, b"hello");

            for (kind, tag) in [(SockKind::Stream, "s"), (SockKind::Seqpacket, "q")] {
                // 1. Unbound sender (socketpair): `unix_copy_addr` leaves
                //    `msg_namelen = 0` (`from: None`) when `addr == NULL`.
                {
                    let (a, b) = UnixSocket::new_pair(kind).map_err(|_| "pair")?;
                    kassert_eq!(test_send(&*a, base, 5, true), Ok(5));
                    let peeked = recv_done(&*b, base + 4096, 16, MSG_PEEK).map_err(|_| "peek unbound")?;
                    kassert_eq!(peeked.bytes, 5);
                    kassert_eq!(peeked.from, None);
                    let got = recv_done(&*b, base + 4096, 16, 0).map_err(|_| "recv unbound")?;
                    kassert_eq!(got.bytes, 5);
                    kassert_eq!(got.from, None);

                    // Late bind after send: `unix_copy_addr` reads `skb->sk`'s
                    // address live at receive time.
                    kassert_eq!(test_send(&*a, base, 5, true), Ok(5));
                    let late_tag = alloc::format!("ktest-recv-late-{tag}");
                    let late_addr = SockAddr::Unix(UnixName::abstract_name(late_tag.as_bytes()).unwrap());
                    a.bind(&late_addr).map_err(|_| "late bind")?;
                    let got = recv_done(&*b, base + 4096, 16, 0).map_err(|_| "recv late")?;
                    kassert_eq!(got.bytes, 5);
                    kassert_eq!(got.from, Some(late_addr));
                    let mut enc = [0u8; SOCKADDR_UN_LEN + 1];
                    kassert_eq!(got.from.unwrap().encode(&mut enc), 2 + 1 + late_tag.len());
                    kassert_eq!(u16::from_ne_bytes([enc[0], enc[1]]), AF_UNIX);
                    kassert_eq!(enc[2], 0);
                    kassert_eq!(&enc[3..3 + late_tag.len()], late_tag.as_bytes());
                    a.release();
                    b.release();
                }

                // 2. Bound abstract client + bound abstract server: both ends
                //    report the peer's bound address (including MSG_PEEK,
                //    stream zero-length recv with queued data, and after peer
                //    close), while EOF reports `from: None`.
                {
                    let srv_tag = alloc::format!("ktest-recv-abs-srv-{tag}");
                    let cli_tag = alloc::format!("ktest-recv-abs-cli-{tag}");
                    let srv_addr = SockAddr::Unix(UnixName::abstract_name(srv_tag.as_bytes()).unwrap());
                    let cli_addr = SockAddr::Unix(UnixName::abstract_name(cli_tag.as_bytes()).unwrap());
                    let srv = UnixSocket::new_unbound(kind).map_err(|_| "srv")?;
                    srv.bind(&srv_addr).map_err(|_| "bind srv")?;
                    srv.listen(4).map_err(|_| "listen")?;
                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli")?;
                    cli.bind(&cli_addr).map_err(|_| "bind cli")?;
                    cli.connect(&srv_addr, false).map_err(|_| "connect")?;
                    let (acc, _) = srv.accept(true).map_err(|_| "accept")?;

                    kassert_eq!(test_send(&*cli, base, 5, true), Ok(5));
                    let peeked = recv_done(&*acc, base + 4096, 16, MSG_PEEK).map_err(|_| "peek abs")?;
                    kassert_eq!(peeked.bytes, 5);
                    kassert_eq!(peeked.from, Some(cli_addr));
                    if kind == SockKind::Stream {
                        let zero = recv_done(&*acc, base + 4096, 0, 0).map_err(|_| "zero queued")?;
                        kassert_eq!(zero.bytes, 0);
                        kassert_eq!(zero.from, Some(cli_addr));
                    }
                    // Peer's bound name survives peer close while data remains queued.
                    kassert_eq!(test_send(&*acc, base, 5, true), Ok(5));
                    let from_srv = recv_done(&*cli, base + 4096, 16, 0).map_err(|_| "cli recv")?;
                    kassert_eq!(from_srv.bytes, 5);
                    kassert_eq!(from_srv.from, Some(srv_addr));
                    cli.release();
                    let after_close = recv_done(&*acc, base + 4096, 16, 0).map_err(|_| "recv after close")?;
                    kassert_eq!(after_close.bytes, 5);
                    kassert_eq!(after_close.from, Some(cli_addr));
                    // EOF: no skb read -> `from: None`.
                    let eof = recv_done(&*acc, base + 4096, 16, 0).map_err(|_| "eof")?;
                    kassert_eq!(eof.bytes, 0);
                    kassert_eq!(eof.from, None);
                    if kind == SockKind::Stream {
                        let zero_eof = recv_done(&*acc, base + 4096, 0, 0).map_err(|_| "zero eof")?;
                        kassert_eq!(zero_eof.bytes, 0);
                        kassert_eq!(zero_eof.from, None);
                    }
                    acc.release();
                    srv.release();
                }

                // 3. Bound path client + bound path server on `/tmp`.
                {
                    let srv_path = alloc::format!("/tmp/ktest-recv-srv-{tag}.sock");
                    let cli_path = alloc::format!("/tmp/ktest-recv-cli-{tag}.sock");
                    let _ = lumen_vfs::unlink_at(tables(), None, srv_path.as_bytes(), false);
                    let _ = lumen_vfs::unlink_at(tables(), None, cli_path.as_bytes(), false);
                    let srv_addr = SockAddr::Unix(UnixName::path(srv_path.as_bytes()).unwrap());
                    let cli_addr = SockAddr::Unix(UnixName::path(cli_path.as_bytes()).unwrap());
                    let srv = UnixSocket::new_unbound(kind).map_err(|_| "path srv")?;
                    srv.bind(&srv_addr).map_err(|_| "bind path srv")?;
                    srv.listen(4).map_err(|_| "listen path")?;
                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "path cli")?;
                    cli.bind(&cli_addr).map_err(|_| "bind path cli")?;
                    cli.connect(&srv_addr, false).map_err(|_| "connect path")?;
                    let (acc, _) = srv.accept(true).map_err(|_| "accept path")?;

                    kassert_eq!(test_send(&*cli, base, 5, true), Ok(5));
                    let got = recv_done(&*acc, base + 4096, 16, 0).map_err(|_| "recv path cli")?;
                    kassert_eq!(got.bytes, 5);
                    kassert_eq!(got.from, Some(cli_addr));
                    let mut enc = [0u8; SOCKADDR_UN_LEN + 1];
                    kassert_eq!(got.from.unwrap().encode(&mut enc), 2 + cli_path.len() + 1);
                    kassert_eq!(&enc[2..2 + cli_path.len()], cli_path.as_bytes());
                    kassert_eq!(enc[2 + cli_path.len()], 0);

                    kassert_eq!(test_send(&*acc, base, 5, true), Ok(5));
                    let reply = recv_done(&*cli, base + 4096, 16, 0).map_err(|_| "recv path srv")?;
                    kassert_eq!(reply.bytes, 5);
                    kassert_eq!(reply.from, Some(srv_addr));
                    kassert_eq!(reply.from.unwrap().encode(&mut enc), 2 + srv_path.len() + 1);

                    cli.release();
                    acc.release();
                    srv.release();
                    let _ = lumen_vfs::unlink_at(tables(), None, srv_path.as_bytes(), false);
                    let _ = lumen_vfs::unlink_at(tables(), None, cli_path.as_bytes(), false);
                }
            }

            // 4. Datagram confirmation: unbound (`from: None`), late bind
            //    after send (`unix_copy_addr` live read), bound zero-length
            //    datagram, and EOF (`from: None`).
            {
                let (a, b) = UnixSocket::new_pair(SockKind::Dgram).map_err(|_| "dg pair")?;
                kassert_eq!(test_send(&*a, base, 5, true), Ok(5));
                let got = recv_done(&*b, base + 4096, 16, 0).map_err(|_| "dg unbound")?;
                kassert_eq!(got.bytes, 5);
                kassert_eq!(got.from, None);

                kassert_eq!(test_send(&*a, base, 5, true), Ok(5));
                let dg_addr = SockAddr::Unix(UnixName::abstract_name(b"ktest-recv-dg-late").unwrap());
                a.bind(&dg_addr).map_err(|_| "dg late bind")?;
                // Zero-length datagram from bound sender still carries sender's address.
                kassert_eq!(test_send(&*a, base, 0, true), Ok(0));
                a.release();
                let got_late = recv_done(&*b, base + 4096, 16, 0).map_err(|_| "dg late")?;
                kassert_eq!(got_late.bytes, 5);
                kassert_eq!(got_late.from, Some(dg_addr));
                let got_zero = recv_done(&*b, base + 4096, 16, 0).map_err(|_| "dg zero")?;
                kassert_eq!(got_zero.bytes, 0);
                kassert_eq!(got_zero.from, Some(dg_addr));
                b.shutdown(ShutdownHow::Read).map_err(|_| "dg shut rd")?;
                let eof_spans = [UserSpan { base: base + 4096, len: 16 }];
                let mut eof_io = RecvIo { iov: UserIovec::new(&eof_spans), flags: 0, nonblock: false };
                let dg_eof = b.recv(&mut eof_io).map_err(|_| "dg eof")?;
                kassert_eq!(dg_eof.bytes, 0);
                kassert_eq!(dg_eof.from, None);
                b.release();
            }
            Ok(())
        })?
    }

    pub(super) fn unix_c5_options_roundtrip() -> crate::ktest::TestResult {
        use lumen_sockabi::Linger;
        process::in_test_process(|_| -> crate::ktest::TestResult {
            for kind in [SockKind::Stream, SockKind::Dgram, SockKind::Seqpacket] {
                let s = UnixSocket::new_unbound(kind).map_err(|_| "unix socket")?;
                kassert_eq!(s.get_opt(SockOpt::Debug), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::ReuseAddr), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::ReusePort), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::KeepAlive), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::Broadcast), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::DontRoute), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::OobInline), Ok(OptVal::Int(0)));
                kassert_eq!(s.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: 0 })));
                kassert_eq!(s.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1)));
                kassert_eq!(s.get_opt(SockOpt::SndLowat), Ok(OptVal::Int(1)));

                for opt in [
                    SockOpt::Debug,
                    SockOpt::ReuseAddr,
                    SockOpt::ReusePort,
                    SockOpt::KeepAlive,
                    SockOpt::Broadcast,
                    SockOpt::DontRoute,
                    SockOpt::OobInline,
                ] {
                    kassert_eq!(s.set_opt(opt, &OptVal::Int(5)), Ok(()));
                    kassert_eq!(s.get_opt(opt), Ok(OptVal::Int(1)));
                    kassert_eq!(s.set_opt(opt, &OptVal::Int(0)), Ok(()));
                    kassert_eq!(s.get_opt(opt), Ok(OptVal::Int(0)));
                }
                kassert_eq!(s.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 1, linger: 3 })), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 1, linger: 3 })));
                kassert_eq!(s.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 0, linger: 7 })), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: 3 })));
                kassert_eq!(s.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 1, linger: -2 })), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 1, linger: i32::MAX })));
                kassert_eq!(s.set_opt(SockOpt::Linger, &OptVal::Linger(Linger { onoff: 0, linger: 0 })), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::Linger), Ok(OptVal::Linger(Linger { onoff: 0, linger: i32::MAX })));

                kassert_eq!(s.set_opt(SockOpt::RcvLowat, &OptVal::Int(0)), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(1)));
                kassert_eq!(s.set_opt(SockOpt::RcvLowat, &OptVal::Int(-1)), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(i32::MAX)));
                kassert_eq!(s.set_opt(SockOpt::RcvLowat, &OptVal::Int(128)), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::RcvLowat), Ok(OptVal::Int(128)));

                // SO_*BUFFORCE sets buffer size, refuses getsockopt with ENOPROTOOPT.
                kassert_eq!(s.set_opt(SockOpt::SndBufForce, &OptVal::Int(8192)), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::SndBuf), Ok(OptVal::Int(16384)));
                kassert_eq!(s.get_opt(SockOpt::SndBufForce), Err(errno::ENOPROTOOPT));
                kassert_eq!(s.set_opt(SockOpt::RcvBufForce, &OptVal::Int(4096)), Ok(()));
                kassert_eq!(s.get_opt(SockOpt::RcvBuf), Ok(OptVal::Int(8192)));
                kassert_eq!(s.get_opt(SockOpt::RcvBufForce), Err(errno::ENOPROTOOPT));

                // Inet options return ENOPROTOOPT on AF_UNIX SockOps.
                kassert_eq!(s.get_opt(SockOpt::TcpNoDelay), Err(errno::ENOPROTOOPT));
                kassert_eq!(s.get_opt(SockOpt::IpTtl), Err(errno::ENOPROTOOPT));
                kassert_eq!(s.get_opt(SockOpt::Ipv6V6Only), Err(errno::ENOPROTOOPT));
                s.release();
            }
            Ok(())
        })?
    }

    pub(super) fn pre_connect_shutdown_applies_before_accept() -> crate::ktest::TestResult {
        use core::sync::atomic::AtomicBool;

        struct AcceptedSnapshot {
            acc: Arc<dyn SockOps>,
            accept_peer: Option<SockAddr>,
            send_res: Result<usize, u32>,
            recv_res: Result<usize, u32>,
            poll_mask: PollMask,
            peer_name: Result<SockAddr, u32>,
            peer_cred: Result<OptVal, u32>,
            sndbuf: Result<OptVal, u32>,
        }

        // Accepts and inspects the newly queued connection synchronously inside
        // `target.poll.notify`'s deferred run (after listener unlock, before
        // `connect_pair` returns), catching any post-enqueue application window
        // deterministically without sleeps.
        struct AcceptOnNotify {
            server: Arc<UnixSocket>,
            base: u64,
            armed: AtomicBool,
            defer: DeferSlot<KernelLocks>,
            snapshot: SpinLock<Option<Result<AcceptedSnapshot, u32>>>,
        }

        impl PollDeferred for AcceptOnNotify {
            fn link(&self) -> &dyn DeferLink {
                &self.defer
            }

            fn run(&self) {
                if !self.armed.swap(false, Ordering::SeqCst) {
                    return;
                }
                let result = match self.server.accept(true) {
                    Ok((acc, accept_peer)) => {
                        let send_res = test_send(&*acc, self.base, 4, true);
                        let recv_res = test_recv(&*acc, self.base + 4096, 16);
                        let poll_mask = acc.poll(AccessMode::ReadWrite, None).0;
                        let peer_name = acc.peer_name();
                        let peer_cred = acc.get_opt(SockOpt::PeerCred);
                        let sndbuf = acc.get_opt(SockOpt::SndBuf);
                        Ok(AcceptedSnapshot {
                            acc,
                            accept_peer,
                            send_res,
                            recv_res,
                            poll_mask,
                            peer_name,
                            peer_cred,
                            sndbuf,
                        })
                    }
                    Err(err) => Err(err),
                };
                *self.snapshot.lock() = Some(result);
            }
        }

        struct NotifyWaker(Arc<AcceptOnNotify>);

        impl PollWaker for NotifyWaker {
            fn wake(&self, _: PollMask, defer: &mut PollDefer) {
                if self.0.armed.load(Ordering::SeqCst) {
                    defer.push(&self.0);
                }
            }
        }

        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            copy_to_user(base, b"ping").map_err(|_| "copy payload")?;
            let my_cred = OptVal::Ucred(to_abi_cred(current_ucred()));

            for (kind, tag) in [(SockKind::Stream, "s"), (SockKind::Seqpacket, "q")] {
                let srv_name = alloc::format!("ktest-508-srv-{tag}");
                let srv_addr = SockAddr::Unix(UnixName::abstract_name(srv_name.as_bytes()).unwrap());
                let srv = UnixSocket::new_unbound(kind).map_err(|_| "srv")?;
                srv.bind(&srv_addr).map_err(|_| "bind srv")?;
                srv.set_opt(SockOpt::SndBuf, &OptVal::Int(6144)).map_err(|_| "srv sndbuf")?;
                srv.listen(0).map_err(|_| "listen")?;

                let probe = Arc::new(AcceptOnNotify {
                    server: srv.clone(),
                    base,
                    armed: AtomicBool::new(false),
                    defer: DeferSlot::new(),
                    snapshot: SpinLock::new(None),
                });
                let _guard = srv.poll.subscribe(Arc::new(NotifyWaker(probe.clone())));

                // 1. SHUT_RD before connect (plus bound name, custom client SO_SNDBUF, credentials):
                //    immediate accept on listener notify sees EPIPE on non-empty send, Ok(0)
                //    with no SIGPIPE on zero-length stream send (vs EPIPE for seqpacket),
                //    bound peer name, credentials, and DEFAULT_SNDBUF (not inheriting
                //    listener SO_SNDBUF); client recv gives EOF while client -> server stays open.
                {
                    let cli_name = alloc::format!("ktest-508-rd-{tag}");
                    let cli_addr = SockAddr::Unix(UnixName::abstract_name(cli_name.as_bytes()).unwrap());
                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli rd")?;
                    cli.bind(&cli_addr).map_err(|_| "bind cli rd")?;
                    cli.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "cli rd sndbuf")?;
                    cli.shutdown(ShutdownHow::Read).map_err(|_| "shut_rd")?;

                    probe.armed.store(true, Ordering::SeqCst);
                    cli.connect(&srv_addr, true).map_err(|_| "connect rd")?;
                    let snap = probe
                        .snapshot
                        .lock()
                        .take()
                        .ok_or("probe did not fire on SHUT_RD")?
                        .map_err(|_| "accept rd")?;
                    kassert_eq!(snap.send_res, Err(errno::EPIPE));
                    kassert_eq!(snap.recv_res, Err(errno::EAGAIN));
                    kassert!(!snap.poll_mask.contains(PollMask::RDHUP));
                    kassert!(!snap.poll_mask.contains(PollMask::HUP));
                    kassert_eq!(snap.accept_peer, Some(cli_addr));
                    kassert_eq!(snap.peer_name, Ok(cli_addr));
                    kassert_eq!(snap.peer_cred, Ok(my_cred));
                    kassert_eq!(snap.sndbuf, Ok(OptVal::Int(DEFAULT_SNDBUF as i32)));
                    // Zero-length send without MSG_NOSIGNAL: stream returns Ok(0) with
                    // no SIGPIPE (Linux v6.12 `unix_stream_sendmsg` checks peer RCV_SHUTDOWN
                    // inside the loop), whereas seqpacket returns EPIPE (no SIGPIPE).
                    {
                        use crate::net::sock::UserIovec;
                        use lumen_signal::{Blocked, SigSet, Signal};
                        let acc_zero = snap.acc.clone();
                        let zero_thread = process::spawn_test_thread(move |_| {
                            process::set_current_blocked(Blocked::new(SigSet::of(&[Signal::PIPE])));
                            let res = acc_zero.send(&mut SendIo {
                                under_pipe_lock: false,
                                iov: UserIovec::new(&[]),
                                named: false,
                                to: None,
                                rights: Vec::new(),
                                creds: None,
                                flags: 0,
                                nonblock: true,
                            });
                            let sigpipe = process::current_pending().0 & Signal::PIPE.bit() != 0;
                            (res, sigpipe)
                        })?;
                        let (zero_res, zero_sigpipe) = zero_thread.join()?;
                        if kind == SockKind::Stream {
                            kassert_eq!(zero_res, Ok(0));
                        } else {
                            kassert_eq!(zero_res, Err(errno::EPIPE));
                        }
                        kassert!(!zero_sigpipe);
                    }
                    kassert_eq!(test_recv(&*cli, base + 8192, 16), Ok(0));
                    // Client -> server still works and enforces client's pre-connect SO_SNDBUF (4608).
                    kassert_eq!(test_send(&*cli, base, 4, true), Ok(4));
                    kassert_eq!(test_recv(&*snap.acc, base + 4096, 16), Ok(4));
                    if kind == SockKind::Stream {
                        kassert_eq!(test_send(&*cli, base, 5000, true), Ok(4544));
                        kassert_eq!(test_send(&*cli, base, 1, true), Err(errno::EAGAIN));
                    } else {
                        kassert_eq!(test_send(&*cli, base, 4577, true), Err(errno::EMSGSIZE));
                    }
                    snap.acc.release();
                    cli.release();
                }

                // 2. SHUT_WR before connect (Linux v6.12 `unix_shutdown`/`unix_stream_connect`):
                //    only the client end's send flag is set, so server recv gives EAGAIN with
                //    no POLLRDHUP/POLLHUP until the client closes, server -> client still delivers,
                //    and client send gives EPIPE.
                {
                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli wr")?;
                    cli.shutdown(ShutdownHow::Write).map_err(|_| "shut_wr")?;

                    probe.armed.store(true, Ordering::SeqCst);
                    cli.connect(&srv_addr, true).map_err(|_| "connect wr")?;
                    let snap = probe
                        .snapshot
                        .lock()
                        .take()
                        .ok_or("probe did not fire on SHUT_WR")?
                        .map_err(|_| "accept wr")?;
                    kassert_eq!(snap.recv_res, Err(errno::EAGAIN));
                    kassert!(!snap.poll_mask.contains(PollMask::RDHUP));
                    kassert!(!snap.poll_mask.contains(PollMask::HUP));
                    kassert_eq!(snap.send_res, Ok(4));
                    kassert_eq!(snap.peer_cred, Ok(my_cred));
                    // Client reads the 4 bytes the server sent inside the notify window.
                    kassert_eq!(test_recv(&*cli, base + 8192, 16), Ok(4));
                    let mut got = [0u8; 4];
                    copy_from_user(&mut got, base + 8192).map_err(|_| "read reply")?;
                    kassert_eq!(&got, b"ping");
                    // Client cannot write after pre-connect SHUT_WR.
                    kassert_eq!(test_send(&*cli, base, 1, true), Err(errno::EPIPE));
                    // Closing the client actually delivers EOF to the server.
                    cli.release();
                    kassert_eq!(test_recv(&*snap.acc, base + 4096, 16), Ok(0));
                    snap.acc.release();
                }

                // 3. SHUT_RDWR before connect: server send gives EPIPE (peer RCV_SHUTDOWN),
                //    server recv gives EAGAIN with no POLLRDHUP/POLLHUP; client gets EPIPE and EOF.
                {
                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli rdwr")?;
                    cli.shutdown(ShutdownHow::Both).map_err(|_| "shut_rdwr")?;

                    probe.armed.store(true, Ordering::SeqCst);
                    cli.connect(&srv_addr, true).map_err(|_| "connect rdwr")?;
                    let snap = probe
                        .snapshot
                        .lock()
                        .take()
                        .ok_or("probe did not fire on SHUT_RDWR")?
                        .map_err(|_| "accept rdwr")?;
                    kassert_eq!(snap.send_res, Err(errno::EPIPE));
                    kassert_eq!(snap.recv_res, Err(errno::EAGAIN));
                    kassert!(!snap.poll_mask.contains(PollMask::RDHUP));
                    kassert!(!snap.poll_mask.contains(PollMask::HUP));
                    kassert_eq!(test_send(&*cli, base, 1, true), Err(errno::EPIPE));
                    kassert_eq!(test_recv(&*cli, base + 8192, 16), Ok(0));
                    snap.acc.release();
                    cli.release();
                }

                // 4. Blocked `Connecting` on full backlog: SHUT_RD, late bind, and client
                //    SO_SNDBUF applied while Connecting are visible to the acceptor the
                //    instant the connection is enqueued, while listener SO_SNDBUF changes
                //    do not leak onto the accepted socket.
                {
                    let blocker = UnixSocket::new_unbound(kind).map_err(|_| "blocker")?;
                    blocker.connect(&srv_addr, true).map_err(|_| "fill backlog")?;

                    let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli blocked")?;
                    let connecting = cli.clone();
                    let thread = process::spawn_test_thread(move |_| connecting.connect(&srv_addr, false))?;
                    kassert!(thread.settle());
                    kassert!(srv.lock_free());

                    let late_name = alloc::format!("ktest-508-late-{tag}");
                    let late_addr = SockAddr::Unix(UnixName::abstract_name(late_name.as_bytes()).unwrap());
                    cli.shutdown(ShutdownHow::Read).map_err(|_| "shut_rd connecting")?;
                    cli.bind(&late_addr).map_err(|_| "bind connecting")?;
                    cli.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "cli sndbuf connecting")?;
                    srv.set_opt(SockOpt::SndBuf, &OptVal::Int(4096)).map_err(|_| "srv sndbuf connecting")?;

                    // Arm before accepting `blocker`: accepting `blocker` wakes `thread` via
                    // `connect_waiter` (not `srv.poll`), so `probe` fires strictly for `cli`.
                    probe.armed.store(true, Ordering::SeqCst);
                    let (a_blocker, _) = srv.accept(true).map_err(|_| "accept blocker")?;
                    kassert!(!thread.settle());
                    kassert_eq!(thread.join()?, Ok(()));

                    let snap = probe
                        .snapshot
                        .lock()
                        .take()
                        .ok_or("probe did not fire on blocked connect")?
                        .map_err(|_| "accept blocked")?;
                    kassert_eq!(snap.send_res, Err(errno::EPIPE));
                    kassert_eq!(snap.recv_res, Err(errno::EAGAIN));
                    kassert_eq!(snap.accept_peer, Some(late_addr));
                    kassert_eq!(snap.peer_name, Ok(late_addr));
                    kassert_eq!(snap.peer_cred, Ok(my_cred));
                    kassert_eq!(snap.sndbuf, Ok(OptVal::Int(DEFAULT_SNDBUF as i32)));
                    if kind == SockKind::Stream {
                        kassert_eq!(test_send(&*cli, base, 5000, true), Ok(4544));
                        kassert_eq!(test_send(&*cli, base, 1, true), Err(errno::EAGAIN));
                    } else {
                        kassert_eq!(test_send(&*cli, base, 4577, true), Err(errno::EMSGSIZE));
                    }

                    a_blocker.release();
                    snap.acc.release();
                    blocker.release();
                    cli.release();
                }

                drop(_guard);
                srv.release();
            }
            Ok(())
        })?
    }

    pub(super) fn release_while_connecting_aborts_without_enqueue() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            for (kind, tag) in [(SockKind::Stream, "s"), (SockKind::Seqpacket, "q")] {
                let srv_name = alloc::format!("ktest-508-rel-{tag}");
                let srv_addr = SockAddr::Unix(UnixName::abstract_name(srv_name.as_bytes()).unwrap());
                let srv = UnixSocket::new_unbound(kind).map_err(|_| "srv")?;
                srv.bind(&srv_addr).map_err(|_| "bind srv")?;
                srv.listen(0).map_err(|_| "listen")?;

                let blocker = UnixSocket::new_unbound(kind).map_err(|_| "blocker")?;
                blocker.connect(&srv_addr, true).map_err(|_| "fill backlog")?;

                let cli = UnixSocket::new_unbound(kind).map_err(|_| "cli")?;
                let connecting = cli.clone();
                let thread = process::spawn_test_thread(move |_| connecting.connect(&srv_addr, false))?;
                kassert!(thread.settle());
                kassert!(srv.lock_free());

                // Release client while blocked in ConnPhase::Connecting; once the
                // backlog opens, `connect_with`'s `prepare` sees `Closed`, returns
                // EINVAL, and enqueues nothing on the listener.
                cli.release();
                let (a_blocker, _) = srv.accept(true).map_err(|_| "accept blocker")?;
                kassert!(!thread.settle());
                kassert_eq!(thread.join()?, Err(errno::EINVAL));
                kassert_eq!(srv.accept(true).err(), Some(errno::EAGAIN));

                a_blocker.release();
                blocker.release();
                srv.release();
            }
            Ok(())
        })?
    }

    pub(super) fn unix_tiocoutq_stream_dgram_and_seqpacket() -> crate::ktest::TestResult {
        use crate::linux::{general, ioctl, net};
        use crate::net::sock::ktest_support::{neg, read_fd_pair, syscall};
        use crate::user::copy_from_user;

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let pair_va = base + 64;
            let val_va = base + 128;
            let tx_va = base + 256;
            let rx_va = base + 512;

            let read_outq = |fd: u64| -> Result<i32, &'static str> {
                copy_to_user(val_va, &(-1i32).to_le_bytes()).map_err(|_| "seed outq")?;
                kassert_eq!(syscall(general::__NR_ioctl, [fd, u64::from(ioctl::TIOCOUTQ), val_va, 0, 0, 0]), 0);
                let mut raw = [0u8; 4];
                copy_from_user(&mut raw, val_va).map_err(|_| "read outq")?;
                Ok(i32::from_le_bytes(raw))
            };

            let payload = b"queued data";
            copy_to_user(tx_va, payload).map_err(|_| "copy payload")?;

            for sock_type in [net::SOCK_STREAM, net::SOCK_DGRAM, net::SOCK_SEQPACKET] {
                kassert_eq!(
                    syscall(
                        general::__NR_socketpair,
                        [u64::from(net::AF_UNIX), u64::from(sock_type), 0, pair_va, 0, 0]
                    ),
                    0
                );
                let (fd0, fd1) = read_fd_pair(pair_va)?;

                // Fresh pair reports 0 on both ends.
                kassert_eq!(read_outq(fd0)?, 0);
                kassert_eq!(read_outq(fd1)?, 0);

                // Send from fd1 -> fd0: fd1 reports exact stream wmem (or > 0 for dgram/seqpacket),
                // fd0 remains 0.
                kassert_eq!(
                    syscall(general::__NR_sendto, [fd1, tx_va, payload.len() as u64, 0, 0, 0]),
                    payload.len() as u64
                );
                let after_send = read_outq(fd1)?;
                if sock_type == net::SOCK_STREAM {
                    kassert_eq!(after_send, (payload.len() + lumen_unix::SEGMENT_OVERHEAD) as i32);
                } else {
                    kassert!(after_send > 0);
                }
                kassert_eq!(read_outq(fd0)?, 0);

                if sock_type == net::SOCK_STREAM {
                    // Partial read keeps TIOCOUTQ positive and bounded by after_send.
                    kassert_eq!(syscall(general::__NR_recvfrom, [fd0, rx_va, 4, 0, 0, 0]), 4);
                    let after_partial = read_outq(fd1)?;
                    kassert!(after_partial > 0 && after_partial <= after_send);
                    kassert_eq!(syscall(general::__NR_recvfrom, [fd0, rx_va, 32, 0, 0, 0]), (payload.len() - 4) as u64);
                } else {
                    kassert_eq!(syscall(general::__NR_recvfrom, [fd0, rx_va, 32, 0, 0, 0]), payload.len() as u64);
                }
                kassert_eq!(read_outq(fd1)?, 0);

                // Queue data again, then close peer (fd0): TIOCOUTQ on fd1 succeeds and returns 0.
                kassert_eq!(
                    syscall(general::__NR_sendto, [fd1, tx_va, payload.len() as u64, 0, 0, 0]),
                    payload.len() as u64
                );
                kassert!(read_outq(fd1)? > 0);
                kassert_eq!(syscall(general::__NR_close, [fd0, 0, 0, 0, 0, 0]), 0);
                kassert_eq!(read_outq(fd1)?, 0);

                // Bad pointer -> EFAULT.
                kassert_eq!(
                    syscall(general::__NR_ioctl, [fd1, u64::from(ioctl::TIOCOUTQ), 0, 0, 0, 0]),
                    neg(errno::EFAULT)
                );

                kassert_eq!(syscall(general::__NR_close, [fd1, 0, 0, 0, 0, 0]), 0);
            }

            // Listening AF_UNIX socket: TIOCOUTQ succeeds with 0 (unlike FIONREAD -> EINVAL).
            let srv_fd =
                syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!(i64::from_ne_bytes(srv_fd.to_ne_bytes()) >= 0);
            let mut sun = [0u8; 16];
            sun[0..2].copy_from_slice(&(net::AF_UNIX as u16).to_le_bytes());
            sun[2] = 0; // abstract namespace
            sun[3..15].copy_from_slice(b"ktest-541-lq");
            copy_to_user(tx_va, &sun).map_err(|_| "copy sun")?;
            kassert_eq!(syscall(general::__NR_bind, [srv_fd, tx_va, 15, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_listen, [srv_fd, 4, 0, 0, 0, 0]), 0);
            kassert_eq!(read_outq(srv_fd)?, 0);
            kassert_eq!(
                syscall(general::__NR_ioctl, [srv_fd, u64::from(ioctl::FIONREAD), val_va, 0, 0, 0]),
                neg(errno::EINVAL)
            );
            kassert_eq!(syscall(general::__NR_close, [srv_fd, 0, 0, 0, 0, 0]), 0);

            // Non-socket (pipe) -> ENOTTY for TIOCOUTQ.
            kassert_eq!(syscall(general::__NR_pipe2, [pair_va, 0, 0, 0, 0, 0]), 0);
            let (pr, pw) = read_fd_pair(pair_va)?;
            kassert_eq!(
                syscall(general::__NR_ioctl, [pr, u64::from(ioctl::TIOCOUTQ), val_va, 0, 0, 0]),
                neg(errno::ENOTTY)
            );
            kassert_eq!(syscall(general::__NR_close, [pr, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [pw, 0, 0, 0, 0, 0]), 0);

            Ok(())
        })?
    }

    fn make_unix_pair(sv_va: u64, ty: u32, nonblock: bool) -> Result<[u64; 2], &'static str> {
        let flags = if nonblock { general::O_NONBLOCK } else { 0 };
        let rc = syscall(general::__NR_socketpair, [u64::from(AF_UNIX), u64::from(ty | flags), 0, sv_va, 0, 0]);
        kassert_eq!(rc, 0);
        let (a, b) = read_fd_pair(sv_va)?;
        Ok([a, b])
    }

    fn make_nb_pipe(pipe_va: u64) -> Result<[u64; 2], &'static str> {
        let rc = syscall(general::__NR_pipe2, [pipe_va, u64::from(general::O_NONBLOCK), 0, 0, 0, 0]);
        kassert_eq!(rc, 0);
        let (r, w) = read_fd_pair(pipe_va)?;
        Ok([r, w])
    }

    fn map_fault_pages() -> Result<(u64, u64), &'static str> {
        // Map two PROT_NONE pages and unmap the second so tests exercise both a
        // PROT_NONE VMA (exact gVisor FDPassRecvEFAULT setup) and a genuinely
        // unmapped user VA within [USER_MIN, USER_MAX).
        let prot_none = syscall(
            general::__NR_mmap,
            [0, 8192, 0, u64::from(general::MAP_PRIVATE | general::MAP_ANONYMOUS), u64::MAX, 0],
        );
        kassert!((prot_none as i64) > 0);
        let unmapped_va = prot_none + 4096;
        kassert_eq!(syscall(general::__NR_munmap, [unmapped_va, 4096, 0, 0, 0, 0]), 0);
        Ok((prot_none, unmapped_va))
    }

    fn close_fds(fds: &[u64]) -> Result<(), &'static str> {
        for &fd in fds {
            kassert_eq!(syscall(general::__NR_close, [fd, 0, 0, 0, 0, 0]), 0);
        }
        Ok(())
    }

    fn read_tiocoutq(fd: u64, val_va: u64) -> Result<i32, &'static str> {
        copy_to_user(val_va, &(-1i32).to_le_bytes()).map_err(|_| "seed outq")?;
        kassert_eq!(syscall(general::__NR_ioctl, [fd, u64::from(ioctl::TIOCOUTQ), val_va, 0, 0, 0]), 0);
        let mut raw = [0u8; 4];
        copy_from_user(&mut raw, val_va).map_err(|_| "read outq")?;
        Ok(i32::from_le_bytes(raw))
    }

    fn send_data_and_fds(sock_fd: u64, data: &[u8], fds: &[i32], base: u64) -> Result<u64, &'static str> {
        use lumen_sockabi::CmsgWriter;
        use lumen_sockabi::abi::Msghdr;

        let buf_va = base + 64;
        let iov_va = base + 128;
        let msg_va = base + 256;
        let ctl_va = base + 512;
        copy_to_user(buf_va, data).map_err(|_| "copy send data")?;
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&buf_va.to_le_bytes());
        iov[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
        copy_to_user(iov_va, &iov).map_err(|_| "copy send iov")?;

        let (msg_control, msg_controllen) = if fds.is_empty() {
            (0, 0)
        } else {
            let mut cbuf = [0u8; 128];
            let mut cw = CmsgWriter::new(&mut cbuf);
            let written = cw.push_rights(fds, fds.len());
            kassert_eq!(written, fds.len());
            let (clen, _) = cw.finish();
            copy_to_user(ctl_va, &cbuf[..clen]).map_err(|_| "copy send ctl")?;
            (ctl_va, clen as u64)
        };
        let hdr = Msghdr { msg_iov: iov_va, msg_iovlen: 1, msg_control, msg_controllen, ..Default::default() };
        put_msghdr(msg_va, &hdr)?;
        Ok(syscall(general::__NR_sendmsg, [sock_fd, msg_va, 0, 0, 0, 0]))
    }

    fn recv_with_iovs(
        sock_fd: u64,
        iovs: &[(u64, usize)],
        ctl_va: u64,
        ctl_cap: usize,
        flags: u64,
        base: u64,
    ) -> Result<(u64, Vec<i32>), &'static str> {
        use lumen_sockabi::abi::Msghdr;
        use lumen_sockabi::{CmsgIter, SCM_RIGHTS, SOL_SOCKET};

        let iov_va = base + 1024;
        let msg_va = base + 1280;
        let mut raw_iovs = Vec::with_capacity(iovs.len() * 16);
        for &(ptr, len) in iovs {
            raw_iovs.extend_from_slice(&ptr.to_le_bytes());
            raw_iovs.extend_from_slice(&(len as u64).to_le_bytes());
        }
        copy_to_user(iov_va, &raw_iovs).map_err(|_| "copy recv iovs")?;
        let hdr = Msghdr {
            msg_iov: iov_va,
            msg_iovlen: iovs.len() as u64,
            msg_control: ctl_va,
            msg_controllen: ctl_cap as u64,
            ..Default::default()
        };
        put_msghdr(msg_va, &hdr)?;
        let rc = syscall(general::__NR_recvmsg, [sock_fd, msg_va, flags, 0, 0, 0]);
        let mut fds = Vec::new();
        if (rc as i64) >= 0 && ctl_va != 0 && ctl_cap > 0 {
            let out_hdr = get_msghdr(msg_va)?;
            if out_hdr.msg_controllen > 0 {
                let mut ctl = alloc::vec![0u8; out_hdr.msg_controllen as usize];
                copy_from_user(&mut ctl, ctl_va).map_err(|_| "read recv ctl")?;
                for item in CmsgIter::new(&ctl) {
                    let cmsg = item.map_err(|_| "parse recv cmsg")?;
                    if cmsg.level == SOL_SOCKET && cmsg.cmsg_type == SCM_RIGHTS {
                        fds.extend(cmsg.rights_fds().map_err(|_| "decode recv rights")?);
                    }
                }
            }
        }
        Ok((rc, fds))
    }

    fn assert_received_pipe_works(got_fd: i32, pipe_rd: u64, base: u64) -> Result<(), &'static str> {
        let stat_va = base + 2048;
        let ch_va = base + 2560;
        let rd_va = base + 2624;
        kassert_eq!(syscall(general::__NR_fstat, [got_fd as u64, stat_va, 0, 0, 0, 0]), 0);
        let mut st_raw = [0u8; core::mem::size_of::<general::stat>()];
        copy_from_user(&mut st_raw, stat_va).map_err(|_| "read fstat")?;
        let mode_off = offset_of!(general::stat, st_mode);
        let mode = u32::from_le_bytes(st_raw[mode_off..mode_off + 4].try_into().unwrap());
        kassert_eq!(mode & general::S_IFMT, general::S_IFIFO);
        copy_to_user(ch_va, b"Z").map_err(|_| "copy pipe byte")?;
        kassert_eq!(syscall(general::__NR_write, [got_fd as u64, ch_va, 1, 0, 0, 0]), 1);
        kassert_eq!(syscall(general::__NR_read, [pipe_rd, rd_va, 1, 0, 0, 0]), 1);
        let mut got = [0u8; 1];
        copy_from_user(&mut got, rd_va).map_err(|_| "read pipe byte")?;
        kassert_eq!(got, *b"Z");
        Ok(())
    }

    pub(super) fn scm_rights_recv_efault_matches_linux_and_leaks_no_fds() -> crate::ktest::TestResult {
        process::in_test_process(|pid| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let val_va = base + 32;
            let data_va = base + 1536;
            let ctl_va = base + 1792;
            let rd_va = base + 2624;
            let ctl_cap = lumen_sockabi::cmsg_space(4).unwrap();

            let (prot_none, unmapped_va) = map_fault_pages()?;
            let baseline_inflight = unix_gc::total_inflight();

            for ty in [net::SOCK_STREAM, net::SOCK_DGRAM, net::SOCK_SEQPACKET] {
                for bad_va in [prot_none, unmapped_va] {
                    let sv = make_unix_pair(sv_va, ty, true)?;
                    let p = make_nb_pipe(pipe_va)?;
                    kassert_eq!(send_data_and_fds(sv[0], b"ab", &[p[1] as i32], base)?, 2);
                    kassert!(read_tiocoutq(sv[0], val_va)? > 0);
                    close_fds(&[p[1]])?;
                    let open_before = process::process_open_fds(pid).len();

                    // Partial-copy fault on 2nd iovec (exact gVisor FDPassRecvEFAULT shape).
                    // `process_open_fds` checks that no descriptor was installed/leaked.
                    let (rc, _) = recv_with_iovs(sv[1], &[(data_va, 1), (bad_va, 1)], ctl_va, ctl_cap, 0, base)?;
                    kassert_eq!(rc, neg(errno::EFAULT));
                    kassert_eq!(process::process_open_fds(pid).len(), open_before);

                    if ty == net::SOCK_STREAM {
                        // Linux `unix_stream_read_generic`: faulting first skb stays queued
                        // with its SCM_RIGHTS fd intact.
                        kassert!(read_tiocoutq(sv[0], val_va)? > 0);
                        kassert_eq!(syscall(general::__NR_read, [p[0], rd_va, 1, 0, 0, 0]), neg(errno::EAGAIN));
                        let (rc2, fds2) = recv_with_iovs(sv[1], &[(data_va, 2)], ctl_va, ctl_cap, 0, base)?;
                        kassert_eq!(rc2, 2);
                        let mut got = [0u8; 2];
                        copy_from_user(&mut got, data_va).map_err(|_| "read stream data")?;
                        kassert_eq!(&got, b"ab");
                        kassert_eq!(fds2.len(), 1);
                        assert_received_pipe_works(fds2[0], p[0], base)?;
                        close_fds(&[fds2[0] as u64])?;
                        kassert_eq!(syscall(general::__NR_read, [p[0], rd_va, 1, 0, 0, 0]), 0);
                        kassert_eq!(read_tiocoutq(sv[0], val_va)?, 0);
                    } else {
                        // Linux `__unix_dgram_recvmsg` / `unix_seqpacket_recvmsg`: non-peek
                        // fault consumes, refunds sender budget, and frees the skb + fds.
                        kassert_eq!(read_tiocoutq(sv[0], val_va)?, 0);
                        kassert_eq!(syscall(general::__NR_read, [p[0], rd_va, 1, 0, 0, 0]), 0);
                        let (rc2, fds2) = recv_with_iovs(sv[1], &[(data_va, 2)], ctl_va, ctl_cap, 0, base)?;
                        kassert_eq!(rc2, neg(errno::EAGAIN));
                        kassert!(fds2.is_empty());
                    }

                    kassert_eq!(process::process_open_fds(pid).len(), open_before);
                    close_fds(&[sv[0], sv[1], p[0]])?;
                }
            }

            // Coalesced fd-less stream writes ("hello" + "world") faulting on 2nd iov
            // return the 5-byte prefix and leave the remaining 5 bytes queued.
            {
                let sv = make_unix_pair(sv_va, net::SOCK_STREAM, true)?;
                kassert_eq!(send_data_and_fds(sv[0], b"hello", &[], base)?, 5);
                kassert_eq!(send_data_and_fds(sv[0], b"world", &[], base)?, 5);

                let (rc, _) = recv_with_iovs(sv[1], &[(data_va, 5), (prot_none, 5)], 0, 0, 0, base)?;
                kassert_eq!(rc, 5);
                let mut got = [0u8; 5];
                copy_from_user(&mut got, data_va).map_err(|_| "read hello")?;
                kassert_eq!(&got, b"hello");

                let (rc2, _) = recv_with_iovs(sv[1], &[(data_va, 5)], 0, 0, 0, base)?;
                kassert_eq!(rc2, 5);
                copy_from_user(&mut got, data_va).map_err(|_| "read world")?;
                kassert_eq!(&got, b"world");
                close_fds(&[sv[0], sv[1]])?;
            }

            // Multi-segment stream fault: seg 0 ("XY", no fd) succeeds and seg 1 ("ab" + fd)
            // faults -> returns 2 with no fd installed, leaving seg 1 + fd queued.
            {
                let sv = make_unix_pair(sv_va, net::SOCK_STREAM, true)?;
                let p = make_nb_pipe(pipe_va)?;
                kassert_eq!(send_data_and_fds(sv[0], b"XY", &[], base)?, 2);
                kassert_eq!(send_data_and_fds(sv[0], b"ab", &[p[1] as i32], base)?, 2);
                close_fds(&[p[1]])?;
                let open_before = process::process_open_fds(pid).len();

                let (rc, fds) = recv_with_iovs(sv[1], &[(data_va, 3), (prot_none, 1)], ctl_va, ctl_cap, 0, base)?;
                kassert_eq!(rc, 2);
                kassert!(fds.is_empty());
                kassert_eq!(process::process_open_fds(pid).len(), open_before);
                let mut head = [0u8; 2];
                copy_from_user(&mut head, data_va).map_err(|_| "read head")?;
                kassert_eq!(&head, b"XY");

                // seg 1 ("ab" + fd) is still intact.
                let (rc2, fds2) = recv_with_iovs(sv[1], &[(data_va, 4)], ctl_va, ctl_cap, 0, base)?;
                kassert_eq!(rc2, 2);
                let mut tail = [0u8; 2];
                copy_from_user(&mut tail, data_va).map_err(|_| "read tail")?;
                kassert_eq!(&tail, b"ab");
                kassert_eq!(fds2.len(), 1);
                assert_received_pipe_works(fds2[0], p[0], base)?;
                close_fds(&[fds2[0] as u64, sv[0], sv[1], p[0]])?;
            }

            // Discarding dgram/seqpacket EFAULT refunds SendBudget and wakes a blocked writer.
            for ty in [net::SOCK_DGRAM, net::SOCK_SEQPACKET] {
                let sv = make_unix_pair(sv_va, ty, false)?;
                copy_to_user(val_va, &2304i32.to_le_bytes()).map_err(|_| "copy sndbuf")?;
                kassert_eq!(
                    syscall(
                        general::__NR_setsockopt,
                        [sv[0], u64::from(net::SOL_SOCKET), u64::from(net::SO_SNDBUF), val_va, 4, 0],
                    ),
                    0
                );
                let big_va = base + 4096;
                kassert_eq!(syscall(general::__NR_sendto, [sv[0], big_va, 2300, 0, 0, 0]), 2300);
                kassert_eq!(syscall(general::__NR_sendto, [sv[0], big_va, 2300, 0, 0, 0]), 2300);
                kassert_eq!(
                    syscall(general::__NR_sendto, [sv[0], big_va, 1, u64::from(lumen_sockabi::MSG_DONTWAIT), 0, 0],),
                    neg(errno::EAGAIN)
                );

                let tx_fd = sv[0];
                let writer =
                    process::spawn_test_thread(move |_| syscall(general::__NR_sendto, [tx_fd, big_va, 1, 0, 0, 0]))?;
                kassert!(writer.settle());

                let (rc, _) = recv_with_iovs(sv[1], &[(data_va, 1), (prot_none, 1)], 0, 0, 0, base)?;
                kassert_eq!(rc, neg(errno::EFAULT));
                kassert!(!writer.settle());
                kassert_eq!(writer.join()?, 1);
                close_fds(&[sv[0], sv[1]])?;
            }

            kassert_eq!(unix_gc::total_inflight(), baseline_inflight);
            kassert_eq!(syscall(general::__NR_munmap, [prot_none, 4096, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }

    pub(super) fn scm_rights_peek_efault_no_control_preserves_message_and_fd() -> crate::ktest::TestResult {
        process::in_test_process(|pid| {
            let base = process::KTEST_USER_VA;
            let sv_va = base;
            let pipe_va = base + 16;
            let data_va = base + 1536;
            let ctl_va = base + 1792;
            let rd_va = base + 2624;
            let ctl_cap = lumen_sockabi::cmsg_space(4).unwrap();

            let (prot_none, unmapped_va) = map_fault_pages()?;
            let baseline_inflight = unix_gc::total_inflight();

            for ty in [net::SOCK_STREAM, net::SOCK_DGRAM, net::SOCK_SEQPACKET] {
                for bad_va in [prot_none, unmapped_va] {
                    let sv = make_unix_pair(sv_va, ty, true)?;
                    let p = make_nb_pipe(pipe_va)?;
                    kassert_eq!(send_data_and_fds(sv[0], b"ab", &[p[1] as i32], base)?, 2);
                    close_fds(&[p[1]])?;
                    let open_before = process::process_open_fds(pid).len();

                    // Exact gVisor FDPassPeekEFAULTNoControl shape: MSG_PEEK, bad 2nd iovec,
                    // no control buffer -> -EFAULT, message & fd stay queued, no fd leaks
                    // (verified by `process_open_fds`).
                    let (rc, _) = recv_with_iovs(sv[1], &[(data_va, 1), (bad_va, 1)], 0, 0, u64::from(MSG_PEEK), base)?;
                    kassert_eq!(rc, neg(errno::EFAULT));
                    kassert_eq!(process::process_open_fds(pid).len(), open_before);
                    kassert_eq!(syscall(general::__NR_read, [p[0], rd_va, 1, 0, 0, 0]), neg(errno::EAGAIN));

                    // Subsequent normal recvmsg gets the full data and a working fd.
                    let (rc2, fds2) = recv_with_iovs(sv[1], &[(data_va, 2)], ctl_va, ctl_cap, 0, base)?;
                    kassert_eq!(rc2, 2);
                    let mut got = [0u8; 2];
                    copy_from_user(&mut got, data_va).map_err(|_| "read normal data")?;
                    kassert_eq!(&got, b"ab");
                    kassert_eq!(fds2.len(), 1);
                    assert_received_pipe_works(fds2[0], p[0], base)?;

                    close_fds(&[fds2[0] as u64])?;
                    kassert_eq!(syscall(general::__NR_read, [p[0], rd_va, 1, 0, 0, 0]), 0);
                    kassert_eq!(process::process_open_fds(pid).len(), open_before);
                    close_fds(&[sv[0], sv[1], p[0]])?;
                }
            }

            kassert_eq!(unix_gc::total_inflight(), baseline_inflight);
            kassert_eq!(syscall(general::__NR_munmap, [prot_none, 4096, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }

    fn set_passcred_fd(fd: u64, enabled: bool, base: u64) -> crate::ktest::TestResult {
        copy_to_user(base + 32, &i32::from(enabled).to_le_bytes()).map_err(|_| "passcred value")?;
        kassert_eq!(
            syscall(
                general::__NR_setsockopt,
                [fd, u64::from(net::SOL_SOCKET), u64::from(net::SO_PASSCRED), base + 32, 4, 0]
            ),
            0
        );
        Ok(())
    }

    fn recv_cred_fd(
        fd: u64,
        len: usize,
        flags: u32,
        base: u64,
    ) -> Result<(u64, Option<AbiUcred>, Vec<i32>), &'static str> {
        let ctl_va = base + 1792;
        let (n, fds) = recv_with_iovs(fd, &[(base + 1536, len)], ctl_va, 128, u64::from(flags), base)?;
        let hdr = get_msghdr(base + 1280)?;
        let mut ctl = [0; 128];
        kassert!(hdr.msg_controllen <= ctl.len() as u64);
        copy_from_user(&mut ctl[..hdr.msg_controllen as usize], ctl_va).map_err(|_| "control copy")?;
        let mut cred = None;
        for item in lumen_sockabi::CmsgIter::new(&ctl[..hdr.msg_controllen as usize]) {
            let cmsg = item.map_err(|_| "cmsg")?;
            if cmsg.level == lumen_sockabi::SOL_SOCKET && cmsg.cmsg_type == lumen_sockabi::SCM_CREDENTIALS {
                kassert!(cred.is_none());
                cred = Some(cmsg.decode_creds().map_err(|_| "ucred")?);
            }
        }
        kassert_eq!(hdr.msg_flags, 0);
        Ok((n, cred, fds))
    }

    fn expected_cred(enabled: bool) -> AbiUcred {
        to_abi_cred(if enabled { current_ucred() } else { UnixUcred::ABSENT })
    }

    pub(super) fn unix_passcred_send_time_credentials() -> crate::ktest::TestResult {
        process::in_test_process(|pid| {
            let base = process::KTEST_USER_VA;
            let baseline = unix_gc::total_inflight();
            for ty in [net::SOCK_STREAM, net::SOCK_DGRAM, net::SOCK_SEQPACKET] {
                // write, sendmsg with null control, and SCM_RIGHTS, with each
                // endpoint independently enabling attachment at send time.
                for mode in 0..3 {
                    for (tx, rx) in [(false, false), (true, false), (false, true), (true, true)] {
                        let sv = make_unix_pair(base, ty, true)?;
                        let pipe = make_nb_pipe(base + 16)?;
                        set_passcred_fd(sv[0], tx, base)?;
                        set_passcred_fd(sv[1], rx, base)?;
                        if mode == 0 {
                            copy_to_user(base + 64, b"ab").map_err(|_| "write bytes")?;
                            kassert_eq!(syscall(general::__NR_write, [sv[0], base + 64, 2, 0, 0, 0]), 2);
                        } else {
                            let fds = if mode == 2 { &[pipe[1] as i32][..] } else { &[] };
                            kassert_eq!(send_data_and_fds(sv[0], b"ab", fds, base)?, 2);
                        }
                        set_passcred_fd(sv[0], false, base)?;
                        set_passcred_fd(sv[1], true, base)?;
                        let expected = expected_cred(tx || rx);
                        for flags in [MSG_PEEK, 0] {
                            let (n, cred, fds) = recv_cred_fd(sv[1], 8, flags, base)?;
                            kassert_eq!(n, 2);
                            kassert_eq!(cred, Some(expected));
                            let mut bytes = [0; 2];
                            copy_from_user(&mut bytes, base + 1536).map_err(|_| "data copy")?;
                            kassert_eq!(&bytes, b"ab");
                            kassert_eq!(fds.len(), usize::from(mode == 2));
                            for fd in fds {
                                assert_received_pipe_works(fd, pipe[0], base)?;
                                close_fds(&[fd as u64])?;
                            }
                        }
                        close_fds(&[sv[0], sv[1], pipe[0], pipe[1]])?;
                    }
                }
                // Explicit credentials are retained with both flags off.
                let sv = make_unix_pair(base, ty, true)?;
                let explicit = AbiUcred { pid: pid as i32, uid: 123, gid: 456 };
                kassert_eq!(send_data_and_fds(sv[0], b"", &[], base)?, 0);
                // The helper seeded the iovec/header; replace its empty payload
                // and control, then exercise the real syscall validation path.
                copy_to_user(base + 64, b"e").map_err(|_| "explicit data")?;
                copy_to_user(base + 136, &1u64.to_le_bytes()).map_err(|_| "iov length")?;
                let mut ctl = [0; 32];
                let mut writer = lumen_sockabi::CmsgWriter::new(&mut ctl);
                kassert!(writer.push_creds(explicit));
                let (used, _) = writer.finish();
                copy_to_user(base + 512, &ctl[..used]).map_err(|_| "explicit ctl")?;
                let mut hdr = get_msghdr(base + 256)?;
                hdr.msg_control = base + 512;
                hdr.msg_controllen = used as u64;
                put_msghdr(base + 256, &hdr)?;
                kassert_eq!(syscall(general::__NR_sendmsg, [sv[0], base + 256, 0, 0, 0, 0]), 1);
                // Datagram/seqpacket retain the preceding zero-byte record.
                if ty != net::SOCK_STREAM {
                    kassert_eq!(recv_cred_fd(sv[1], 8, 0, base)?.0, 0);
                }
                set_passcred_fd(sv[1], true, base)?;
                let (n, cred, fds) = recv_cred_fd(sv[1], 8, 0, base)?;
                kassert_eq!(n, 1);
                kassert_eq!(cred, Some(explicit));
                kassert!(fds.is_empty());
                close_fds(&sv)?;
            }
            kassert_eq!(unix_gc::total_inflight(), baseline);
            Ok(())
        })?
    }

    pub(super) fn unix_passcred_stream_boundaries() -> crate::ktest::TestResult {
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for (first, second) in [(false, true), (true, false), (false, false), (true, true)] {
                for receive_creds in [false, true] {
                    let sv = make_unix_pair(base, net::SOCK_STREAM, false)?;
                    set_passcred_fd(sv[1], first, base)?;
                    kassert_eq!(send_data_and_fds(sv[0], b"ab", &[], base)?, 2);
                    set_passcred_fd(sv[1], second, base)?;
                    kassert_eq!(send_data_and_fds(sv[0], b"cd", &[], base)?, 2);
                    set_passcred_fd(sv[1], receive_creds, base)?;
                    kassert_eq!(syscall(general::__NR_shutdown, [sv[0], 1, 0, 0, 0, 0]), 0);
                    let split = receive_creds && first != second;
                    for flags in [MSG_PEEK, MSG_WAITALL] {
                        let (n, cred, fds) = recv_cred_fd(sv[1], 8, flags, base)?;
                        kassert_eq!(n, if split { 2 } else { 4 });
                        kassert_eq!(cred, receive_creds.then(|| expected_cred(first)));
                        kassert!(fds.is_empty());
                        let mut bytes = [0; 4];
                        copy_from_user(&mut bytes[..n as usize], base + 1536).map_err(|_| "boundary data")?;
                        kassert_eq!(&bytes[..n as usize], &b"abcd"[..n as usize]);
                    }
                    if split {
                        let (n, cred, _) = recv_cred_fd(sv[1], 8, 0, base)?;
                        kassert_eq!(n, 2);
                        kassert_eq!(cred, Some(expected_cred(second)));
                    }
                    // Empty EOF still emits the zero-initialized Linux scm cookie.
                    for flags in [0, MSG_PEEK] {
                        for len in [0, 8] {
                            let (n, cred, fds) = recv_cred_fd(sv[1], len, flags, base)?;
                            kassert_eq!(n, 0);
                            kassert_eq!(cred, receive_creds.then_some(AbiUcred { pid: 0, uid: 0, gid: 0 }));
                            kassert!(fds.is_empty());
                        }
                    }
                    close_fds(&sv)?;
                }
            }
            // A real WAITALL sleep after chunk 1, plus both directions of a
            // SO_PASSCRED transition during that sleep, plus disabling it while
            // waiting on an initially empty queue. Bound scheduling by
            // yields, never elapsed time; each thread uses disjoint user memory.
            for mode in 0..4 {
                use crate::net::sock::UserSpan;
                let (sender, receiver) = UnixSocket::new_pair(SockKind::Stream).map_err(|_| "pair")?;
                receiver.set_opt(SockOpt::PassCred, &OptVal::Int(i32::from(mode == 1))).map_err(|_| "option")?;
                copy_to_user(base, b"ab").map_err(|_| "chunk 1")?;
                if mode != 3 {
                    kassert_eq!(test_send(&*sender, base, 2, true), Ok(2));
                }
                receiver.set_opt(SockOpt::PassCred, &OptVal::Int(i32::from(mode != 2))).map_err(|_| "option")?;
                let reading = receiver.clone();
                let reader = process::spawn_test_thread(move |_| {
                    reading
                        .recv(&mut RecvIo {
                            iov: UserIovec::new(&[UserSpan { base: base + 8192, len: if mode == 3 { 4 } else { 8 } }]),
                            flags: MSG_WAITALL,
                            nonblock: false,
                        })
                        .map(|done| (done.bytes, done.creds))
                })?;
                for _ in 0..10_000 {
                    if reader.blocked() || reader.finished() {
                        break;
                    }
                    crate::sched::yield_now();
                }
                kassert!(reader.blocked());
                if mode != 3 {
                    let mut got = [0; 2];
                    copy_from_user(&mut got, base + 8192).map_err(|_| "first chunk copied")?;
                    kassert_eq!(&got, b"ab");
                }
                receiver
                    .set_opt(SockOpt::PassCred, &OptVal::Int(i32::from(mode != 1 && mode != 3)))
                    .map_err(|_| "option")?;
                if mode == 3 {
                    kassert_eq!(test_send(&*sender, base, 2, true), Ok(2));
                    sender.set_opt(SockOpt::PassCred, &OptVal::Int(1)).map_err(|_| "sender option")?;
                }
                copy_to_user(base, b"cd").map_err(|_| "chunk 2")?;
                kassert_eq!(test_send(&*sender, base, 2, true), Ok(2));
                if mode == 2 {
                    // Enabling after the first copy accepts chunk 2 as the
                    // credential baseline, without stopping at that transition.
                    for _ in 0..10_000 {
                        if reader.blocked() && !receiver.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN)
                            || reader.finished()
                        {
                            break;
                        }
                        crate::sched::yield_now();
                    }
                    kassert!(reader.blocked());
                    let mut got = [0; 4];
                    copy_from_user(&mut got, base + 8192).map_err(|_| "second chunk copied")?;
                    kassert_eq!(&got, b"abcd");
                    receiver.set_opt(SockOpt::PassCred, &OptVal::Int(0)).map_err(|_| "option")?;
                    kassert_eq!(test_send(&*sender, base, 2, true), Ok(2));
                    receiver.set_opt(SockOpt::PassCred, &OptVal::Int(1)).map_err(|_| "option")?;
                }
                for _ in 0..10_000 {
                    if reader.finished() {
                        break;
                    }
                    crate::sched::yield_now();
                }
                let finished = reader.finished();
                // Ensure a regression can be joined instead of hanging the suite.
                sender.shutdown(ShutdownHow::Write).map_err(|_| "shutdown")?;
                let result = reader.join()?.map_err(|_| "waitall")?;
                kassert!(finished);
                kassert_eq!(
                    result,
                    (if mode >= 2 { 4 } else { 2 }, (mode != 1 && mode != 3).then(|| expected_cred(mode == 2)))
                );
                if mode == 3 {
                    let mut got = [0; 4];
                    copy_from_user(&mut got, base + 8192).map_err(|_| "read-through data")?;
                    kassert_eq!(&got, b"abcd");
                }
                sender.release();
                receiver.release();
            }
            // A blocked send must select credentials again after queue space opens.
            {
                use crate::net::sock::UserSpan;
                let (sender, receiver) = UnixSocket::new_pair(SockKind::Stream).map_err(|_| "pair")?;
                receiver.set_opt(SockOpt::PassCred, &OptVal::Int(0)).map_err(|_| "option")?;
                sender.set_opt(SockOpt::SndBuf, &OptVal::Int(2304)).map_err(|_| "sndbuf")?;
                kassert_eq!(test_send(&*sender, base, 4544, true), Ok(4544));
                kassert_eq!(test_send(&*sender, base, 1, true), Err(errno::EAGAIN));
                let sending = sender.clone();
                let writer = process::spawn_test_thread(move |_| test_send(&*sending, base, 1, false))?;
                kassert!(writer.settle());
                receiver.set_opt(SockOpt::PassCred, &OptVal::Int(1)).map_err(|_| "option")?;
                let recv = |len| {
                    receiver
                        .recv(&mut RecvIo {
                            iov: UserIovec::new(&[UserSpan { base: base + 8192, len }]),
                            flags: 0,
                            nonblock: true,
                        })
                        .map(|done| (done.bytes, done.creds))
                };
                kassert_eq!(recv(128), Ok((128, Some(to_abi_cred(UnixUcred::ABSENT)))));
                kassert_eq!(writer.join()?, Ok(1));
                kassert_eq!(recv(4544), Ok((4416, Some(to_abi_cred(UnixUcred::ABSENT)))));
                kassert_eq!(recv(4544), Ok((1, Some(to_abi_cred(current_ucred())))));
                sender.release();
                receiver.release();
            }
            Ok(())
        })?
    }

    pub(super) fn unix_passcred_before_accept() -> crate::ktest::TestResult {
        use crate::net::sock::UserSpan;
        process::in_test_process(|_| {
            let base = process::KTEST_USER_VA;
            for kind in [SockKind::Stream, SockKind::Seqpacket] {
                for (inherited, sender_passcred) in [(false, false), (true, false), (false, true), (true, true)] {
                    let listener = UnixSocket::new_unbound(kind).map_err(|_| "listener")?;
                    listener.bind(&SockAddr::Unix(UnixName::Unnamed)).map_err(|_| "bind")?;
                    listener.set_opt(SockOpt::PassCred, &OptVal::Int(i32::from(!inherited))).map_err(|_| "option")?;
                    listener.listen(1).map_err(|_| "listen")?;
                    let client = UnixSocket::new_unbound(kind).map_err(|_| "client")?;
                    client
                        .set_opt(SockOpt::PassCred, &OptVal::Int(i32::from(sender_passcred)))
                        .map_err(|_| "client option")?;
                    client.connect(&listener.local_name().map_err(|_| "name")?, true).map_err(|_| "connect")?;
                    kassert_eq!(test_send(&*client, base, 1, true), Ok(1));
                    listener
                        .set_opt(SockOpt::PassCred, &OptVal::Int(i32::from(inherited)))
                        .map_err(|_| "flip listener option")?;
                    let (server, _) = listener.accept(true).map_err(|_| "accept")?;
                    kassert_eq!(server.get_opt(SockOpt::PassCred), Ok(OptVal::Int(i32::from(inherited))));
                    // Queue a second record AFTER accept but before enabling
                    // SO_PASSCRED: either endpoint can request attachment.
                    kassert_eq!(test_send(&*client, base, 1, true), Ok(1));
                    server.set_opt(SockOpt::PassCred, &OptVal::Int(1)).map_err(|_| "enable")?;
                    for expected in [
                        current_ucred(),
                        if inherited || sender_passcred { current_ucred() } else { UnixUcred::ABSENT },
                    ] {
                        let spans = [UserSpan { base: base + 4096, len: 1 }];
                        let done = server
                            .recv(&mut RecvIo { iov: UserIovec::new(&spans), flags: 0, nonblock: true })
                            .map_err(|_| "recv")?;
                        kassert_eq!(done.bytes, 1);
                        kassert_eq!(done.creds, Some(to_abi_cred(expected)));
                    }
                    client.release();
                    server.release();
                    listener.release();
                }
            }
            Ok(())
        })?
    }
}

crate::ktest!(
    fn unix_passcred_send_time_credentials() {
        ktests::unix_passcred_send_time_credentials()
    }
);
crate::ktest!(
    fn unix_passcred_stream_boundaries() {
        ktests::unix_passcred_stream_boundaries()
    }
);
crate::ktest!(
    fn unix_passcred_before_accept() {
        ktests::unix_passcred_before_accept()
    }
);

crate::ktest!(
    fn credentials_peercred_uses_effective_and_scm_uses_real_ids() {
        use crate::kassert_eq;
        process::in_test_process(|pid| {
            let c = lumen_cred::Creds::root().setresgid(4000, 5000, 6000).unwrap().setresuid(1000, 2000, 3000).unwrap();
            process::current_process().update_creds(|_| Ok((c.clone(), ()))).map_err(|_| "credentials")?;
            for kind in [SockKind::Stream, SockKind::Dgram, SockKind::Seqpacket] {
                let (a, b) = UnixSocket::new_pair(kind).map_err(|_| "socketpair")?;
                let expected = OptVal::Ucred(to_abi_cred(UnixUcred::new(pid as i32, 2000, 5000)));
                let result = (|| {
                    kassert_eq!(a.get_opt(SockOpt::PeerCred), Ok(expected));
                    kassert_eq!(b.get_opt(SockOpt::PeerCred), Ok(expected));
                    Ok(())
                })();
                a.release();
                b.release();
                result?;
            }
            kassert_eq!(current_ucred(), UnixUcred::new(pid as i32, 1000, 4000));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn credentials_unix_receiver_namespace() {
        use crate::kassert_eq;
        process::in_test_process(|pid| {
            let (a, b) = UnixSocket::new_pair(SockKind::Stream).map_err(|_| "socketpair")?;
            let peer = current_peercred();
            let mut frame = crate::arch::syscall::SyscallFrame {
                rax: u64::from(crate::linux::general::__NR_unshare),
                rdi: u64::from(crate::linux::general::CLONE_NEWUSER),
                ..Default::default()
            };
            let _ = crate::linux::syscall::dispatch(&mut frame);
            kassert_eq!(frame.rax, 0);
            let visible = to_abi_cred(peer);
            kassert_eq!((visible.uid, visible.gid), (65534, 65534));
            let result = a.get_opt(SockOpt::PeerCred);
            a.release();
            b.release();
            kassert_eq!(result, Ok(OptVal::Ucred(AbiUcred { pid: pid as i32, uid: 65534, gid: 65534 })));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn network_namespace_abstract_names_and_socket_creation_lifetime() {
        use crate::{kassert, kassert_eq};
        process::in_test_process(|_| {
            let p = process::current_process();
            let boot = p.net_namespace();
            let private = super::namespace::NetNs::new(0, None).map_err(|_| "namespace")?;
            for kind in [SockKind::Stream, SockKind::Dgram, SockKind::Seqpacket] {
                p.install_net_namespace(boot.clone());
                let listener = UnixSocket::new_unbound(kind).map_err(|_| "listener")?;
                let old_client = UnixSocket::new_unbound(kind).map_err(|_| "client")?;
                let name = SockAddr::Unix(UnixName::abstract_name(b"m11-s3-ktest").map_err(|_| "name")?);
                listener.bind(&name).map_err(|_| "boot bind")?;
                if kind != SockKind::Dgram {
                    listener.listen(2).map_err(|_| "listen")?;
                }
                p.install_net_namespace(private.clone());
                let isolated = UnixSocket::new_unbound(kind).map_err(|_| "private socket")?;
                kassert_eq!(isolated.connect(&name, true), Err(errno::ECONNREFUSED));
                // A socket created before setns still addresses the old namespace.
                old_client.connect(&name, true).map_err(|_| "old socket connect")?;
                if kind != SockKind::Dgram {
                    let (accepted, _) = listener.accept(true).map_err(|_| "accept")?;
                    kassert_eq!(accepted.net_namespace().id(), boot.id());
                    accepted.release();
                }
                isolated.bind(&name).map_err(|_| "independent bind")?;
                kassert!(Arc::ptr_eq(&isolated.namespace, &private));
                isolated.release();
                old_client.release();
                listener.release();
            }
            p.install_net_namespace(boot);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn unix_socket_from_a_kernel_thread() {
        use crate::{kassert, kassert_eq};
        let result = Arc::new(crate::sync::SleepMutex::new(None));
        let saved = result.clone();
        let thread = crate::sched::spawn("kernel-unix", move || {
            let test = (|| -> crate::ktest::TestResult {
                kassert!(process::try_current_thread().is_none());
                kassert_eq!(process::current_umask(), 0);
                kassert_eq!(current_ucred(), UnixUcred::new(0, 0, 0));
                let listener = create_socket(SockKind::Stream, 0).map_err(|_| "listener")?;
                let client = create_socket(SockKind::Stream, 0).map_err(|_| "client")?;
                let addr = SockAddr::Unix(UnixName::path(b"/tmp/kernel-unix-test").map_err(|_| "path")?);
                let outcome = (|| -> crate::ktest::TestResult {
                    listener.bind(&addr).map_err(|_| "kernel bind")?;
                    listener.listen(1).map_err(|_| "kernel listen")?;
                    client.connect(&addr, true).map_err(|_| "kernel connect")?;
                    let (server, _) = listener.accept(true).map_err(|_| "kernel accept")?;
                    let io_result = (|| -> crate::ktest::TestResult {
                        kassert_eq!(
                            server.get_opt(SockOpt::PeerCred),
                            Ok(OptVal::Ucred(AbiUcred { pid: 0, uid: 0, gid: 0 }))
                        );
                        let inode = crate::vfs::tmpfs::new_memfd(
                            b"kernel-right",
                            crate::vfs::tmpfs::MemfdSealing::AllowSealing,
                        )
                        .map_err(|_| "memfd")?;
                        inode.write_at(0, b"pixels").map_err(|_| "write")?;
                        let file = process::KernelFile::new_memfd(inode).map_err(|_| "file")?;
                        let right = InFlightFile::from_kernel(file);
                        let weak = right.downgrade();
                        let mut send = SendIo::kernel(b"frame", true);
                        send.flags = MSG_NOSIGNAL;
                        send.rights.push(right.kernel_clone().map_err(|_| "clone")?);
                        kassert_eq!(client.send(&mut send), Ok(5));
                        drop(send);
                        drop(right);
                        let mut bytes = [0; 16];
                        let got = server
                            .recv(&mut RecvIo {
                                iov: UserIovec::from_kernel_output(&mut bytes),
                                flags: 0,
                                nonblock: true,
                            })
                            .map_err(|_| "kernel recv")?;
                        kassert_eq!(&bytes[..got.bytes], b"frame");
                        kassert_eq!(got.rights.len(), 1);
                        let mut pixels = [0; 6];
                        kassert_eq!(got.rights[0].file().read_at(0, &mut pixels), Ok(6));
                        kassert_eq!(&pixels, b"pixels");
                        drop(got);
                        kassert!(weak.upgrade().is_none());
                        let mut reply = SendIo::kernel(b"done", true);
                        reply.flags = MSG_NOSIGNAL;
                        kassert_eq!(server.send(&mut reply), Ok(4));
                        let got = client
                            .recv(&mut RecvIo {
                                iov: UserIovec::from_kernel_output(&mut bytes),
                                flags: 0,
                                nonblock: true,
                            })
                            .map_err(|_| "reply")?;
                        kassert_eq!(&bytes[..got.bytes], b"done");
                        server.release();
                        let mut send = SendIo::kernel(b"closed", true);
                        kassert_eq!(send.flags, MSG_NOSIGNAL);
                        send.flags = 0;
                        kassert_eq!(client.send(&mut send), Err(errno::EPIPE));
                        Ok(())
                    })();
                    let _ = server.shutdown(ShutdownHow::Both);
                    server.release();
                    io_result
                })();
                let _ = client.shutdown(ShutdownHow::Both);
                client.release();
                let _ = listener.shutdown(ShutdownHow::Both);
                listener.release();
                let (root, cwd) = process::current_fs_paths();
                let start = lumen_vfs::resolve::LookupStart::Path { root: &root, start: &cwd };
                let _ = lumen_vfs::unlink_at(crate::vfs::tables(), start, b"/tmp/kernel-unix-test", false);
                outcome
            })();
            *saved.lock() = Some(test);
        })
        .map_err(|_| "spawn")?;
        thread.join();
        result.lock().take().ok_or("thread result")?
    }
);
