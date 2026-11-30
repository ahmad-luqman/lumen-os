//! Bidirectional `AF_UNIX` `SOCK_SEQPACKET` pair (`SeqpacketPair`).
//!
//! Models Linux v6.12 `net/unix/af_unix.c` `unix_seqpacket_sendmsg` and
//! `unix_seqpacket_recvmsg` as a connected pair of [`DgramQueue`]s with a
//! per-direction [`SendBudget`]:
//! - Message boundaries are preserved (including zero-length records) and
//!   truncation/peeking follow [`DgramQueue::recv`] (`MSG_TRUNC`, `MSG_PEEK`).
//! - Both ends are mutually connected (`peer_is_sender == true`), so
//!   `max_dgram_qlen` never throttles sends; admission is governed by each
//!   direction's [`SendBudget`] (`-EMSGSIZE` above `sndbuf - 32`, overshoot
//!   admission while `used < sndbuf`, quarter-rule `writable`). Slot rings
//!   grow lazily outside the lock via [`DgramSendOutcome::NeedSlot`] and
//!   [`SeqpacketPair::grow_slots`].
//! - Connected `shutdown` propagates bidirectionally like
//!   [`StreamPair`](crate::StreamPair) (`SHUT_RD` -> peer's `send_shutdown`,
//!   `SHUT_WR` -> peer's `recv_shutdown`), whereas pre-connect
//!   [`SeqpacketPair::apply_pre_connect`] sets only the client end's own flags
//!   (`End::A`) per Linux v6.12 `unix_shutdown`/`unix_stream_connect`.
//! - `close` shuts down both ends, purges the closing end's own receive queue
//!   (leaving the peer's receive queue readable), credits the peer's
//!   [`SendBudget`], and sets `ECONNRESET` on the peer when unread records
//!   were discarded or on [`SeqpacketPair::close_reset`] (unaccepted `embrion`).
//! - Sending to a closed peer returns [`DgramSendOutcome::PeerClosed`] (which
//!   the kernel maps to `-EPIPE` without `SIGPIPE` for seqpacket, matching
//!   Linux's routing through `unix_dgram_sendmsg`).

use core::fmt;

use crate::{
    DEFAULT_MAX_DGRAM_QLEN, DGRAM_MAX_MSG_OVERHEAD, Datagram, DgramCopyFault, DgramPayload, DgramQueue,
    DgramRecvOutcome, DgramSendOutcome, DgramSlotStorage, DgramUndelivered, End, PendingShutdown, Readiness,
    RecvAncillary, RecvValue, SendBudget, SetSndbufError, ShutdownHow, Ucred,
};

/// Minimum valid seqpacket `sndbuf` (`DGRAM_MAX_MSG_OVERHEAD + 1`), ensuring
/// at least a 1-byte record fits under [`SendBudget::max_msg_len`].
pub const MIN_SEQPACKET_SNDBUF: usize = DGRAM_MAX_MSG_OVERHEAD + 1;

/// Error returned by [`SeqpacketPair::recv_with`] when the caller's `copy`
/// closure fails (e.g. `-EFAULT` copying to user space).
///
/// Matches Linux v6.12 `net/unix/af_unix.c:2393-2520` (`unix_seqpacket_recvmsg`
/// -> `__unix_dgram_recvmsg`):
/// - [`Self::Peeked`]: `peek == true`; the record remains queued and the peer's
///   [`SendBudget`] is untouched.
/// - [`Self::Consumed`]: `peek == false`; the record was dequeued and the peer's
///   [`SendBudget`] was already credited. The caller must unregister any
///   in-flight fds in `discarded.ancillary` under lock, then outside the lock
///   drop `discarded.sender`, drain/drop the fds, drop `discarded.payload`,
///   and wake the peer if `wake_writer`.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum SeqpacketCopyFault<E, F, S = ()> {
    /// Copy failed under `MSG_PEEK`; the record remains queued and budget intact.
    Peeked(E),
    /// Copy failed on a consuming receive; the record was dequeued and the
    /// peer's [`SendBudget`] was refunded. Caller must dispose `discarded`
    /// (unregister/drain fds, drop payload and `sender`) outside the lock and
    /// wake the peer if `wake_writer`.
    Consumed { error: E, discarded: Datagram<F, (), S>, wake_writer: bool },
}

/// Result returned by [`SeqpacketPair::recv_with`].
pub type SeqpacketRecvResult<'a, E, F, S = ()> = Result<SeqpacketRecvOutcome<'a, F, S>, SeqpacketCopyFault<E, F, S>>;

/// Outcome of [`SeqpacketPair::recv`] and [`SeqpacketPair::recv_with`].
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum SeqpacketRecvOutcome<'a, F, S = ()> {
    /// Received one complete seqpacket record.
    Data {
        /// Bytes copied into the caller's buffer (`max_len.min(full_len)`).
        copied: usize,
        /// Original record length in bytes (returned when `MSG_TRUNC` is set).
        full_len: usize,
        /// `true` if `full_len > max_len` (kernel sets `MSG_TRUNC` in `msg_flags`).
        truncated: bool,
        /// Writer credentials recorded on send (`UNIXCB(skb)`).
        cred: Ucred,
        /// Caller-supplied per-record metadata handle `S` (owned on consume,
        /// borrowed on peek) so the kernel can drop any budget charge outside
        /// the socket lock.
        sender: RecvValue<'a, S>,
        /// Ancillary data attached to this record, if any.
        ancillary: Option<RecvAncillary<'a, F>>,
        /// `true` if `peek == false` and the peer's [`SendBudget`] transitioned
        /// from `!writable` to `writable` under Linux's quarter watermark.
        wake_writer: bool,
        /// Consumed payload buffer returned on `peek == false` so the kernel
        /// can free it outside the socket lock; `None` on `peek`.
        reclaimed: Option<DgramPayload>,
    },
    /// Pending `ECONNRESET` error, cleared and reported once regardless of
    /// `peek` (Linux `sock_error`).
    Reset,
    /// Receive queue is empty and no more records can arrive (`return 0` even
    /// when non-blocking).
    Eof,
    /// Receive queue is empty and the peer may still send (`-EAGAIN`).
    WouldBlock,
}

/// Connected bidirectional `AF_UNIX` `SOCK_SEQPACKET` socket pair.
///
/// Direction `A -> B` (`a_to_b`) is charged against `budget_a` and read by `B`;
/// direction `B -> A` (`b_to_a`) is charged against `budget_b` and read by `A`.
/// Each end's shutdown, close, and pending-reset flags live on its own receive
/// queue (`b_to_a` for `End::A`, `a_to_b` for `End::B`).
pub struct SeqpacketPair<F, S = ()> {
    a_to_b: DgramQueue<F, (), S>,
    b_to_a: DgramQueue<F, (), S>,
    budget_a: SendBudget,
    budget_b: SendBudget,
}

impl<F, S> fmt::Debug for SeqpacketPair<F, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SeqpacketPair")
            .field("a_to_b_msgs", &self.a_to_b.message_count())
            .field("a_to_b_bytes", &self.a_to_b.bytes_in_flight())
            .field("budget_a", &self.budget_a)
            .field("b_to_a_msgs", &self.b_to_a.message_count())
            .field("b_to_a_bytes", &self.b_to_a.bytes_in_flight())
            .field("budget_b", &self.budget_b)
            .finish()
    }
}

impl<F, S> SeqpacketPair<F, S> {
    /// Create a connected seqpacket pair with send buffer limit `sndbuf` per
    /// direction (pass [`DEFAULT_SNDBUF`](crate::DEFAULT_SNDBUF) for Linux's
    /// default 208 KiB).
    ///
    /// # Errors
    ///
    /// - [`SetSndbufError::Invalid`] if `sndbuf < MIN_SEQPACKET_SNDBUF`.
    /// - [`SetSndbufError::NoMemory`] if slot-ring allocation fails.
    pub fn try_new(sndbuf: usize) -> Result<Self, SetSndbufError> {
        if sndbuf < MIN_SEQPACKET_SNDBUF {
            return Err(SetSndbufError::Invalid);
        }
        let a_to_b = DgramQueue::try_new(DEFAULT_MAX_DGRAM_QLEN)?;
        let b_to_a = DgramQueue::try_new(DEFAULT_MAX_DGRAM_QLEN)?;
        Ok(Self { a_to_b, b_to_a, budget_a: SendBudget::new(sndbuf), budget_b: SendBudget::new(sndbuf) })
    }

    const fn send_queue(&self, sender: End) -> &DgramQueue<F, (), S> {
        match sender {
            End::A => &self.a_to_b,
            End::B => &self.b_to_a,
        }
    }

    const fn send_queue_mut(&mut self, sender: End) -> &mut DgramQueue<F, (), S> {
        match sender {
            End::A => &mut self.a_to_b,
            End::B => &mut self.b_to_a,
        }
    }

    const fn recv_queue(&self, reader: End) -> &DgramQueue<F, (), S> {
        self.send_queue(reader.peer())
    }

    const fn recv_queue_mut(&mut self, reader: End) -> &mut DgramQueue<F, (), S> {
        self.send_queue_mut(reader.peer())
    }

    const fn send_budget(&self, sender: End) -> &SendBudget {
        match sender {
            End::A => &self.budget_a,
            End::B => &self.budget_b,
        }
    }

    const fn send_budget_mut(&mut self, sender: End) -> &mut SendBudget {
        match sender {
            End::A => &mut self.budget_a,
            End::B => &mut self.budget_b,
        }
    }

    /// Configured `sk_sndbuf` limit for `sender`.
    pub const fn sndbuf(&self, sender: End) -> usize {
        self.send_budget(sender).limit()
    }

    /// Maximum record payload length accepted from `sender` without `-EMSGSIZE`.
    pub const fn max_msg_len(&self, sender: End) -> usize {
        self.send_budget(sender).max_msg_len()
    }

    /// Bytes currently charged against `sender`'s [`SendBudget`].
    pub const fn budget_used(&self, sender: End) -> usize {
        self.send_budget(sender).used()
    }

    /// Outbound bytes charged to `sender` (`TIOCOUTQ` / `SIOCOUTQ`): Lumen's
    /// analogue of Linux v6.12 `net/unix/af_unix.c` `unix_ioctl`
    /// `sk_wmem_alloc_get(sk)`.
    ///
    /// Charges payload bytes plus [`DGRAM_MAX_MSG_OVERHEAD`] per queued record
    /// (standing in for Linux's `skb->truesize`) and drops to `0` once the peer
    /// consumes all records sent by `sender` or closes (which purges the peer's
    /// receive queue and credits `sender`'s [`SendBudget`]).
    pub const fn outq_len(&self, sender: End) -> usize {
        self.budget_used(sender)
    }

    /// `true` if `sender`'s [`SendBudget`] can admit another record right now.
    pub const fn can_admit(&self, sender: End) -> bool {
        self.send_budget(sender).can_admit()
    }

    /// Update `sender`'s send buffer limit (`SO_SNDBUF`). Never allocates.
    ///
    /// Returns `Ok(true)` if `sender`'s [`SendBudget::writable`] transitioned
    /// from `false` to `true`.
    ///
    /// # Errors
    ///
    /// Returns [`SetSndbufError::Invalid`] if `new_sndbuf < MIN_SEQPACKET_SNDBUF`.
    pub fn set_sndbuf(&mut self, sender: End, new_sndbuf: usize) -> Result<bool, SetSndbufError> {
        if new_sndbuf < MIN_SEQPACKET_SNDBUF {
            return Err(SetSndbufError::Invalid);
        }
        Ok(self.send_budget_mut(sender).set_limit(new_sndbuf))
    }

    /// Current allocated message-slot capacity for `sender`'s outbound queue.
    pub fn slot_capacity(&self, sender: End) -> usize {
        self.send_queue(sender).slot_capacity()
    }

    /// Recommended capacity for [`DgramSlotStorage::try_with_capacity`] after
    /// [`SeqpacketPair::send`] returned [`DgramSendOutcome::NeedSlot`].
    /// Never allocates.
    pub fn next_slot_capacity(&self, sender: End) -> usize {
        self.send_queue(sender).next_slot_capacity()
    }

    /// Install pre-allocated [`DgramSlotStorage`] for `sender`'s outbound
    /// queue without allocating, returning the old storage to drop outside
    /// the lock.
    pub fn grow_slots(&mut self, sender: End, spare: DgramSlotStorage<F, (), S>) -> DgramSlotStorage<F, (), S> {
        self.send_queue_mut(sender).grow_slots(spare)
    }

    /// Total payload bytes queued for `reader` (`0` if empty; `FIONREAD`).
    /// Linux v6.12 `net/unix/af_unix.c:3088-3096` sums all seqpacket records.
    pub fn fionread(&self, reader: End) -> usize {
        self.recv_queue(reader).bytes_in_flight()
    }

    /// Number of queued records waiting for `reader`.
    pub fn message_count(&self, reader: End) -> usize {
        self.recv_queue(reader).message_count()
    }

    /// Total payload bytes currently queued in `sender`'s outbound direction.
    pub const fn bytes_in_flight(&self, sender: End) -> usize {
        self.send_queue(sender).bytes_in_flight()
    }

    /// Undelivered `SCM_RIGHTS` file references currently queued in `sender`'s
    /// outbound direction.
    pub const fn in_flight_fds(&self, sender: End) -> usize {
        self.send_queue(sender).in_flight_fds()
    }

    /// Undelivered `SCM_RIGHTS` file references currently queued for `reader`.
    pub const fn recv_in_flight_fds(&self, reader: End) -> usize {
        self.recv_queue(reader).in_flight_fds()
    }

    /// Total undelivered `SCM_RIGHTS` file references across both directions.
    pub const fn total_in_flight_fds(&self) -> usize {
        self.a_to_b.in_flight_fds() + self.b_to_a.in_flight_fds()
    }

    /// Visit every in-flight `SCM_RIGHTS` file reference currently queued in
    /// `reader`'s receive queue in FIFO order, without draining or allocating
    /// (for the kernel's `AF_UNIX` garbage collector).
    pub fn for_each_queued_fd(&self, reader: End, f: impl FnMut(&F)) {
        self.recv_queue(reader).for_each_queued_fd(f);
    }

    /// Enqueue a pre-allocated seqpacket record from `sender` to `sender.peer()`
    /// (Linux v6.12 `net/unix/af_unix.c` `unix_seqpacket_sendmsg` ->
    /// `unix_dgram_sendmsg`).
    ///
    /// Checks `MessageTooLong` (`len > sndbuf - 32`) first, then `PeerClosed`
    /// if the peer has closed, then `BrokenPipe` if `sender`'s send side is
    /// shut down (local `SHUT_WR` or peer `SHUT_RD`), then `SendBudget`
    /// admission (`WouldBlock`), then slot capacity (`NeedSlot`).
    ///
    /// Never allocates.
    pub fn send(&mut self, sender: End, dgram: Datagram<F, (), S>) -> DgramSendOutcome<F, (), S> {
        let max_len = self.send_budget(sender).max_msg_len();
        if dgram.len() > max_len {
            return DgramSendOutcome::MessageTooLong(dgram);
        }
        if self.send_queue(sender).is_closed() {
            return DgramSendOutcome::PeerClosed(dgram);
        }
        if self.is_send_shutdown(sender) {
            return DgramSendOutcome::BrokenPipe(dgram);
        }
        let (queue, budget) = match sender {
            End::A => (&mut self.a_to_b, &mut self.budget_a),
            End::B => (&mut self.b_to_a, &mut self.budget_b),
        };
        queue.send_charged(budget, dgram, true)
    }

    /// Receive or peek the head record for `reader` into `buf`. Never allocates.
    pub fn recv<'a>(&'a mut self, reader: End, buf: &mut [u8], peek: bool) -> SeqpacketRecvOutcome<'a, F, S> {
        match self.recv_with(reader, buf.len(), peek, |src| -> Result<(), core::convert::Infallible> {
            if !src.is_empty() {
                buf[..src.len()].copy_from_slice(src);
            }
            Ok(())
        }) {
            Ok(outcome) => outcome,
            Err(SeqpacketCopyFault::Peeked(e) | SeqpacketCopyFault::Consumed { error: e, .. }) => match e {},
        }
    }

    /// Receive or peek the head record for `reader`, invoking `copy` with
    /// `payload[..max_len.min(full_len)]` (Linux v6.12
    /// `unix_seqpacket_recvmsg` -> `__unix_dgram_recvmsg`).
    ///
    /// - On a consuming receive, automatically credits the peer's
    ///   [`SendBudget`] and sets `wake_writer` if `writable` transitioned from
    ///   `false` to `true`.
    /// - When `peek == true` and `copy` returns `Err(e)`, returns
    ///   [`SeqpacketCopyFault::Peeked`] and leaves the record queued and the
    ///   peer's [`SendBudget`] untouched.
    /// - When `peek == false` and `copy` returns `Err(e)`, consumes the record,
    ///   credits the peer's [`SendBudget`], and returns
    ///   [`SeqpacketCopyFault::Consumed`] without dropping the record under
    ///   lock.
    /// - Never allocates.
    pub fn recv_with<'a, E>(
        &'a mut self,
        reader: End,
        max_len: usize,
        peek: bool,
        copy: impl FnOnce(&[u8]) -> Result<(), E>,
    ) -> SeqpacketRecvResult<'a, E, F, S> {
        let (queue, peer_budget) = match reader {
            End::A => (&mut self.b_to_a, &mut self.budget_b),
            End::B => (&mut self.a_to_b, &mut self.budget_a),
        };
        match queue.recv_with(max_len, peek, copy) {
            Err(DgramCopyFault::Peeked(error)) => Err(SeqpacketCopyFault::Peeked(error)),
            Err(DgramCopyFault::Consumed { error, discarded, .. }) => {
                let wake_writer = peer_budget.release(discarded.len());
                Err(SeqpacketCopyFault::Consumed { error, discarded, wake_writer })
            }
            Ok(DgramRecvOutcome::Reset) => Ok(SeqpacketRecvOutcome::Reset),
            Ok(DgramRecvOutcome::Eof) => Ok(SeqpacketRecvOutcome::Eof),
            Ok(DgramRecvOutcome::WouldBlock) => Ok(SeqpacketRecvOutcome::WouldBlock),
            Ok(DgramRecvOutcome::Data { copied, full_len, truncated, sender, cred, ancillary, reclaimed, .. }) => {
                let wake_writer = if peek { false } else { peer_budget.release(full_len) };
                Ok(SeqpacketRecvOutcome::Data {
                    copied,
                    full_len,
                    truncated,
                    cred,
                    sender,
                    ancillary,
                    wake_writer,
                    reclaimed,
                })
            }
        }
    }

    /// Shut down reading, writing, or both on `end`, propagating `SHUT_RD` to
    /// `end.peer()`'s send side and `SHUT_WR` to `end.peer()`'s receive side
    /// (Linux v6.12 `net/unix/af_unix.c` `unix_shutdown`). Never allocates.
    pub fn shutdown(&mut self, end: End, how: ShutdownHow) {
        if how.shuts_read() {
            let _ = self.recv_queue_mut(end).shutdown(ShutdownHow::Read);
            let _ = self.recv_queue_mut(end.peer()).shutdown(ShutdownHow::Write);
        }
        if how.shuts_write() {
            let _ = self.recv_queue_mut(end).shutdown(ShutdownHow::Write);
            let _ = self.recv_queue_mut(end.peer()).shutdown(ShutdownHow::Read);
        }
    }

    /// Apply pre-connect client state (`client_sndbuf`, `pending_shutdown`) to
    /// `End::A` before enqueuing the pair on a [`Listener`](crate::Listener).
    ///
    /// Matches Linux v6.12 `net/unix/af_unix.c` `unix_shutdown` /
    /// `unix_stream_connect`: a pre-connect shutdown sets only the client end's
    /// own `sk_shutdown` flags (`End::A`) and is never copied onto `newsk`
    /// (`End::B`), which keeps the default send buffer from creation. The
    /// server's `send` still observes `End::A`'s read shutdown as
    /// [`DgramSendOutcome::BrokenPipe`] (`-EPIPE`), while the server's `recv`
    /// and `poll` see neither EOF nor `POLLRDHUP`/`POLLHUP` until the client
    /// actually closes.
    ///
    /// Never allocates. On error, leaves both ends untouched.
    ///
    /// # Errors
    ///
    /// Returns [`SetSndbufError::Invalid`] if `client_sndbuf` is smaller than
    /// [`MIN_SEQPACKET_SNDBUF`].
    pub fn apply_pre_connect(
        &mut self,
        client_sndbuf: usize,
        pending_shutdown: PendingShutdown,
    ) -> Result<(), SetSndbufError> {
        // Validate before mutating shutdown flags so an error leaves both ends untouched.
        if client_sndbuf < MIN_SEQPACKET_SNDBUF {
            return Err(SetSndbufError::Invalid);
        }
        self.set_sndbuf(End::A, client_sndbuf)?;
        // Linux v6.12 `net/unix/af_unix.c` `unix_shutdown` (when `other == NULL`)
        // sets only the client's own `sk_shutdown`, and `unix_stream_connect`
        // does not copy it onto `newsk`.
        if let Some(how) = pending_shutdown.how() {
            let _ = self.recv_queue_mut(End::A).shutdown(how);
        }
        Ok(())
    }

    /// Empty `end`'s receive queue without modifying shutdown, closed, or
    /// reset state, crediting the peer's [`SendBudget`] and returning every
    /// dropped record without allocating (for `unix_gc`).
    pub fn purge_recv(&mut self, end: End) -> DgramUndelivered<F, (), S> {
        let (queue, peer_budget) = match end {
            End::A => (&mut self.b_to_a, &mut self.budget_b),
            End::B => (&mut self.a_to_b, &mut self.budget_a),
        };
        let mut undel = queue.purge();
        let wake = undel.credit_all_to(peer_budget);
        undel.set_wake_writers(wake);
        undel
    }

    /// Close `end` (Linux v6.12 `net/unix/af_unix.c` `unix_release_sock`).
    ///
    /// Shuts down both directions on both ends, leaves `end.peer()`'s receive
    /// queue readable, purges `end`'s own receive queue (crediting the peer's
    /// [`SendBudget`]), and sets `ECONNRESET` on `end.peer()` if unread records
    /// were discarded. Idempotent. Never allocates.
    pub fn close(&mut self, end: End) -> DgramUndelivered<F, (), S> {
        self.close_inner(end, false)
    }

    /// Close `end` and unconditionally reset `end.peer()` (`ECONNRESET`), for
    /// unaccepted `embrion` connections when closing a [`Listener`](crate::Listener).
    /// Idempotent. Never allocates.
    pub fn close_reset(&mut self, end: End) -> DgramUndelivered<F, (), S> {
        self.close_inner(end, true)
    }

    fn close_inner(&mut self, end: End, force_reset: bool) -> DgramUndelivered<F, (), S> {
        let already_closed = self.recv_queue(end).is_closed();
        self.shutdown(end, ShutdownHow::Both);
        let (queue, peer_budget) = match end {
            End::A => (&mut self.b_to_a, &mut self.budget_b),
            End::B => (&mut self.a_to_b, &mut self.budget_a),
        };
        let mut undel = queue.close();
        if already_closed {
            return undel;
        }
        let wake = undel.credit_all_to(peer_budget);
        undel.set_wake_writers(wake);
        if force_reset || undel.had_dropped() {
            self.recv_queue_mut(end.peer()).set_reset();
        }
        undel
    }

    /// Read and clear `end`'s pending `ECONNRESET` error (`SO_ERROR`).
    /// Never allocates.
    pub fn take_error(&mut self, end: End) -> bool {
        self.recv_queue_mut(end).take_error()
    }

    /// Whether `end` has been closed.
    pub const fn is_closed(&self, end: End) -> bool {
        self.recv_queue(end).is_closed()
    }

    /// Whether `end` cannot send because its own write side (`sock_alloc_send_pskb`,
    /// `SEND_SHUTDOWN`) or its peer's read side (`unix_dgram_sendmsg`,
    /// Linux v6.12 `net/unix/af_unix.c:2113-2115`, `RCV_SHUTDOWN`) is shut down.
    pub const fn is_send_shutdown(&self, end: End) -> bool {
        self.recv_queue(end).send_shutdown() || self.send_queue(end).recv_shutdown()
    }

    /// `POLLIN | POLLRDNORM`: `true` if a record is queued or `end`'s read side
    /// is shut down. Never allocates.
    pub fn readable(&self, end: End) -> bool {
        self.recv_queue(end).readable()
    }

    /// `POLLOUT | POLLWRNORM`: `true` iff `end`'s [`SendBudget::writable`] holds
    /// (`used << 2 <= sndbuf`). Never allocates.
    pub const fn writable(&self, end: End) -> bool {
        self.send_budget(end).writable()
    }

    /// `POLLRDHUP`: `true` if `end`'s read side is shut down. Never allocates.
    pub const fn rdhup(&self, end: End) -> bool {
        self.recv_queue(end).rdhup()
    }

    /// `POLLHUP`: `true` if both directions are shut down on `end`. Never allocates.
    pub const fn hup(&self, end: End) -> bool {
        self.recv_queue(end).hup()
    }

    /// `POLLERR`: `true` if `end` has a pending `ECONNRESET` error. Never allocates.
    pub const fn err(&self, end: End) -> bool {
        self.recv_queue(end).err()
    }

    /// Combined readiness snapshot for `end`. Never allocates.
    pub fn readiness(&self, end: End) -> Readiness {
        Readiness {
            readable: self.readable(end),
            writable: self.writable(end),
            rdhup: self.rdhup(end),
            hup: self.hup(end),
            err: self.err(end),
        }
    }
}
