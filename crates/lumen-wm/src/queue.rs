//! A window's event queue (#153 keeps one per window, behind its lock).
//!
//! **Entries and flags.** The queue holds [`Entry`]s: key events (presses
//! and releases), pointer events ([`PointerEntry`]) and automation
//! requests. In ordinary queues, `Lost`, `Close`, a focus loss and a focus gain
//! are not entries:
//! they are flags beside the queue, set with [`EventQueue::set_lost`],
//! [`EventQueue::request_close`] and [`EventQueue::set_focus`], so they
//! need no slot and can never be dropped ([`Entry`] has no variant for one,
//! so one can't be pushed).
//!
//! **Flags in their place.** Each flag is delivered after the entries
//! queued before it was set (a flag set again moves to the end).
//! Delivering it first, ahead of older entries, would let an owner clear
//! its held keys and buttons on `FocusLost` or `Lost` and then see a press
//! queued before it, whose release (a stray now) never comes: a key stuck
//! down. A loss is never folded away: a loss then a gain (a pause, then
//! resuming) delivers both, so the owner still releases what it held; a
//! gain then a loss delivers only the loss. When several are due at once
//! they come in the order `Lost`, focus lost, focus gained, `Close`.
//!
//! Seat queues preserve each focus/modifier snapshot and every accepted event in
//! one bounded FIFO. Their shared sequence numbers let the owner merge windows
//! in input order. Moves coalesce only with the immediately preceding event
//! across all seat queues. Overflow retains `Lost` and the final focus snapshot,
//! ordered after its `Lost`. Later events still queue; `Lost` takes no slot.
//! Button releases remain paired; only unpaired key releases are retained.
//!
//! **Ordinary queues:** [`CAPACITY`] entries.
//! - A move replaces a move at the tail (unless a flag is due after the
//!   tail).
//! - Presses, moves, hover enters and requests are queued only while fewer than
//!   [`RATIONED`] entries are: past that a press, move or hover enter is dropped
//!   (counted in `rationed`) and a request refused ([`Refused::Busy`],
//!   handed back: `ui invoke` says "window <id> busy (try again)").
//! - A release is queued, in any free slot, only if the queue took that
//!   key's or button's press. Any other release is ignored and counted: a
//!   key's as `key_releases_unpaired` (expected: keys go to the window
//!   focused when they arrive, so Shift held across a click, or the Enter
//!   of `desktop` itself, is released in a window that never saw it go
//!   down); a button's as `stray_forgotten` if its press was forgotten (by
//!   `FocusLost` or `Lost`) or dropped, else as `stray_unpressed` (never
//!   expected: the window manager only delivers a button's release after
//!   its press). A release of a press taken that doesn't fit sets `Lost`
//!   (counted in `overflowed`).
//! - Hover `Leave` always queues in any free slot, or sets `Lost` if full.
//!
//! The first drop since the queue last emptied is [`Pushed::Dropped`] with
//! `first_in_burst` set, for #153's one `WARN desktop: window <id> is
//! behind: dropping events` per burst. After the window is destroyed the
//! queue is dead ([`EventQueue::kill`], which drains what was queued):
//! pushes and flags are counted (`dead_pushes`), never queued.
//!
//! **Requests answer for themselves** (#156: a `ui invoke` request answers
//! "window closed" when dropped unanswered, and wakes its asker), so none
//! is ever dropped inside the queue, where its window's lock is held:
//! [`EventQueue::push_request`] hands a refused one back
//! ([`Refused::Busy`], [`Refused::Dead`]) and [`EventQueue::kill`] returns
//! the ones still queued, for the caller to answer once its locks are
//! released. (`push` of an [`Entry::Request`] is a bug, a `debug_assert`:
//! a refused one would be dropped there.)

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

static SEAT_ORDER: AtomicU64 = AtomicU64::new(1);

use lumen_input::Button;

use crate::route::PointerEntry;

/// Entries the queue holds.
pub const CAPACITY: usize = 64;
/// Presses, moves and requests are queued only while fewer entries than
/// this are.
pub const RATIONED: usize = 48;

/// A key event as the queue needs to see it: implemented for the desktop's
/// key event, `lumen_input::KeyEvent` (#151), below.
pub trait KeyLike {
    /// Names a key, to pair a release with its press.
    type Code: Copy + PartialEq;
    fn code(&self) -> Self::Code;
    /// A press (a typematic repeat is a press too), not a release.
    fn is_press(&self) -> bool;
}

/// The desktop's key event (#151): named by its physical key, a press
/// (typematic repeats included) or a release.
impl KeyLike for lumen_input::KeyEvent {
    type Code = lumen_input::KeyCode;
    fn code(&self) -> lumen_input::KeyCode {
        self.code
    }
    fn is_press(&self) -> bool {
        matches!(self.action, lumen_input::KeyAction::Press { .. })
    }
}

/// One entry of a window's queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry<K, R> {
    Key(K),
    Pointer(PointerEntry),
    /// An automation request (#156).
    Request(R),
}

/// What a press or release is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held<C> {
    Code(C),
    Button(Button),
}

/// What kind of entry, for the queue's rules.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class<C> {
    Press(Held<C>),
    Release(Held<C>),
    Move,
    HoverEnter,
    HoverLeave,
    Request,
}

impl<K: KeyLike, R> Entry<K, R> {
    fn class(&self) -> Class<K::Code> {
        match self {
            Entry::Key(k) if k.is_press() => Class::Press(Held::Code(k.code())),
            Entry::Key(k) => Class::Release(Held::Code(k.code())),
            Entry::Pointer(PointerEntry::Down { button, .. }) => Class::Press(Held::Button(*button)),
            Entry::Pointer(PointerEntry::Up { button, .. }) => Class::Release(Held::Button(*button)),
            Entry::Pointer(PointerEntry::Move { .. }) => Class::Move,
            Entry::Pointer(PointerEntry::Enter { .. }) => Class::HoverEnter,
            Entry::Pointer(PointerEntry::Leave) => Class::HoverLeave,
            Entry::Request(_) => Class::Request,
        }
    }
}

/// What [`EventQueue::next_event`] returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<E> {
    /// Events were lost: treat every key and button as released.
    Lost,
    /// The window gained (`true`) or lost the focus; losing it also means
    /// every key and button is released.
    Focus(bool),
    /// Seat focus with the modifiers captured at this exact transition.
    FocusState {
        gained: bool,
        mods: lumen_input::Mods,
        logo: u8,
    },
    /// The close box was clicked, or `ui invoke <root> close`.
    Close,
    Event(E),
}

/// What [`EventQueue::push`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pushed {
    Queued,
    /// A move replaced the move at the tail.
    Merged,
    /// Dropped (counted in `rationed` or `overflowed`); `first_in_burst`
    /// if it is the first since the queue last emptied.
    Dropped {
        first_in_burst: bool,
    },
    /// A request refused: too many entries queued.
    Busy,
    /// A key/button release whose press the queue did not take: ignored (except seat keys).
    Stray,
    /// The queue is dead (its window destroyed).
    Dead,
}

/// A request [`EventQueue::push_request`] refused, handed back so its
/// caller can answer it after releasing its locks.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused<R> {
    /// [`RATIONED`] entries are queued: `ui invoke` says "window <id> busy
    /// (try again)".
    Busy(R),
    /// The queue is dead (its window destroyed).
    Dead(R),
}

/// What the queue counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueCounts {
    /// Presses, moves and hover enters dropped past [`RATIONED`].
    pub rationed: u64,
    /// Releases and hover leaves that didn't fit at [`CAPACITY`] (each set `Lost`).
    pub overflowed: u64,
    /// Requests refused as busy.
    pub busy: u64,
    /// Button releases whose press was forgotten (`FocusLost`, `Lost`) or
    /// dropped: expected after a reset or a drop.
    pub stray_forgotten: u64,
    /// Button releases of a button never pressed: never expected.
    pub stray_unpressed: u64,
    /// Key releases whose press the queue didn't take: expected (keys go
    /// to the window focused when they arrive).
    pub key_releases_unpaired: u64,
    /// Pushes and flags after the queue died.
    pub dead_pushes: u64,
    /// Moves merged into the move at the tail.
    pub merged: u64,
}

impl QueueCounts {
    /// Every event dropped (the `windows` command's `lost` column).
    pub fn lost(&self) -> u64 {
        self.rationed + self.overflowed
    }
}

/// Field by field: a closed window's counts added to the totals (`desktop
/// status`, #153).
impl core::ops::AddAssign<&QueueCounts> for QueueCounts {
    fn add_assign(&mut self, other: &QueueCounts) {
        let QueueCounts {
            rationed,
            overflowed,
            busy,
            stray_forgotten,
            stray_unpressed,
            key_releases_unpaired,
            dead_pushes,
            merged,
        } = *other;
        self.rationed += rationed;
        self.overflowed += overflowed;
        self.busy += busy;
        self.stray_forgotten += stray_forgotten;
        self.stray_unpressed += stray_unpressed;
        self.key_releases_unpaired += key_releases_unpaired;
        self.dead_pushes += dead_pushes;
        self.merged += merged;
    }
}

/// A window's event queue: see the module's doc.
#[derive(Clone, Debug)]
pub struct EventQueue<K: KeyLike, R> {
    entries: VecDeque<Entry<K, R>>,
    /// Keys and buttons whose press was queued and whose release wasn't.
    pressed: Vec<Held<K::Code>>,
    /// Buttons whose press was forgotten or dropped and whose release
    /// hasn't come (none of them in `pressed`).
    forgotten: Vec<Button>,
    keep_unpaired_keys: bool,
    seat_events: VecDeque<(u64, Next<Entry<K, R>>)>,
    #[cfg(test)]
    seat_order: &'static AtomicU64,
    seat_focus: Option<(u64, bool, lumen_input::Mods, u8)>,
    seat_close: Option<u64>,
    seat_len: usize,
    /// Each flag set, with how many entries come before it.
    lost: Option<usize>,
    focus_lost: Option<usize>,
    focus_gained: Option<usize>,
    close: Option<usize>,
    dead: bool,
    behind: bool,
    counts: QueueCounts,
}

impl<K: KeyLike, R> Default for EventQueue<K, R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: KeyLike, R> EventQueue<K, R> {
    /// An empty queue. Its [`CAPACITY`] entries are allocated here, once,
    /// with room for 8 keys or buttons held at once (more grow it).
    pub fn new() -> Self {
        Self::with_entries(VecDeque::with_capacity(CAPACITY))
    }

    fn with_entries(entries: VecDeque<Entry<K, R>>) -> Self {
        EventQueue {
            entries,
            pressed: Vec::with_capacity(8),
            forgotten: Vec::with_capacity(5),
            keep_unpaired_keys: false,
            seat_events: VecDeque::new(),
            #[cfg(test)]
            seat_order: &SEAT_ORDER,
            seat_focus: None,
            seat_close: None,
            seat_len: 0,
            lost: None,
            focus_lost: None,
            focus_gained: None,
            close: None,
            dead: false,
            behind: false,
            counts: QueueCounts::default(),
        }
    }

    /// The ordered seat queue (#706).
    pub fn for_seat() -> Self {
        Self {
            keep_unpaired_keys: true,
            seat_events: VecDeque::with_capacity(2 * CAPACITY + 3),
            ..Self::with_entries(VecDeque::new())
        }
    }

    fn seat_order(&self) -> u64 {
        #[cfg(test)]
        let counter = self.seat_order;
        #[cfg(not(test))]
        let counter = &SEAT_ORDER;
        counter.fetch_add(1, Ordering::Relaxed)
    }

    /// Entries queued, including seat focus snapshots (but not Lost or Close).
    pub fn len(&self) -> usize {
        if self.keep_unpaired_keys {
            self.seat_len + usize::from(self.seat_focus.is_some())
        } else {
            self.entries.len()
        }
    }

    /// No entry queued; a flag may still be pending (owners block on
    /// [`EventQueue::is_idle`]).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Nothing to deliver: no entry and no flag.
    pub fn is_idle(&self) -> bool {
        self.seat_events.is_empty()
            && self.seat_focus.is_none()
            && self.seat_close.is_none()
            && self.entries.is_empty()
            && self.flags().iter().all(Option::is_none)
    }

    pub fn counts(&self) -> QueueCounts {
        self.counts
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// Queues `e` by the rules in the module's doc.
    pub fn push(&mut self, e: Entry<K, R>) -> Pushed {
        if self.dead {
            self.counts.dead_pushes += 1;
            return Pushed::Dead;
        }
        if self.keep_unpaired_keys {
            let limit = if matches!(e.class(), Class::Release(_) | Class::HoverLeave) { CAPACITY } else { RATIONED };
            debug_assert!(!matches!(e, Entry::Request(_)), "use `push_request`");
            let order = self.seat_order();
            if matches!(e.class(), Class::Move)
                && let Some((last_order, Next::Event(last))) = self.seat_events.back_mut()
                && last_order.checked_add(1) == Some(order)
                && matches!(last.class(), Class::Move)
            {
                *last = e;
                *last_order = order;
                self.counts.merged += 1;
                return Pushed::Merged;
            }
            if let Class::Release(h) = e.class()
                && !remove(&mut self.pressed, h)
                && let Held::Button(b) = h
            {
                if remove(&mut self.forgotten, b) {
                    self.counts.stray_forgotten += 1;
                } else {
                    self.counts.stray_unpressed += 1;
                }
                return Pushed::Stray;
            }
            if self.len() < limit {
                if let Class::Press(h) = e.class() {
                    add(&mut self.pressed, h);
                    if let Held::Button(b) = h {
                        remove(&mut self.forgotten, b);
                    }
                }
                self.append_seat(order, Next::Event(e));
                return Pushed::Queued;
            }
            if let Class::Press(Held::Button(b)) = e.class()
                && !self.pressed.contains(&Held::Button(b))
            {
                add(&mut self.forgotten, b);
            }
            if limit == CAPACITY {
                self.counts.overflowed += 1;
                self.set_lost();
            } else {
                self.counts.rationed += 1;
            }
            return self.dropped();
        }
        let len = self.entries.len();
        match e.class() {
            Class::Move => {
                let tail_is_move = self.entries.back().is_some_and(|b| b.class() == Class::Move);
                if tail_is_move && !self.flag_after_tail() {
                    *self.entries.back_mut().expect("a tail") = e;
                    self.counts.merged += 1;
                    Pushed::Merged
                } else if len < RATIONED {
                    self.entries.push_back(e);
                    Pushed::Queued
                } else {
                    self.counts.rationed += 1;
                    self.dropped()
                }
            }
            Class::HoverEnter => {
                if len < RATIONED {
                    self.entries.push_back(e);
                    Pushed::Queued
                } else {
                    self.counts.rationed += 1;
                    self.dropped()
                }
            }
            Class::HoverLeave => {
                if len < CAPACITY {
                    self.entries.push_back(e);
                    Pushed::Queued
                } else {
                    self.set_lost();
                    self.counts.overflowed += 1;
                    self.dropped()
                }
            }
            Class::Press(h) => {
                if len < RATIONED {
                    self.entries.push_back(e);
                    add(&mut self.pressed, h);
                    if let Held::Button(b) = h {
                        remove(&mut self.forgotten, b);
                    }
                    Pushed::Queued
                } else {
                    // Its release will be an expected stray, unless the
                    // owner holds it already (a key's typematic repeat).
                    if let Held::Button(b) = h
                        && !self.pressed.contains(&h)
                    {
                        add(&mut self.forgotten, b);
                    }
                    self.counts.rationed += 1;
                    self.dropped()
                }
            }
            Class::Request => {
                // A refused request would be dropped here, under the
                // window's lock: requests answer for themselves (#156), so
                // they go through `push_request`, which hands one back.
                debug_assert!(false, "a request pushed with `push`: use `push_request`");
                let Entry::Request(r) = e else { unreachable!("a request's class") };
                match self.push_request(r) {
                    Ok(()) => Pushed::Queued,
                    Err(Refused::Busy(_)) => Pushed::Busy,
                    Err(Refused::Dead(_)) => Pushed::Dead,
                }
            }
            Class::Release(h) => {
                if !remove(&mut self.pressed, h) && !(self.keep_unpaired_keys && matches!(h, Held::Code(_))) {
                    match h {
                        Held::Code(_) => self.counts.key_releases_unpaired += 1,
                        Held::Button(b) if remove(&mut self.forgotten, b) => self.counts.stray_forgotten += 1,
                        Held::Button(_) => self.counts.stray_unpressed += 1,
                    }
                    return Pushed::Stray;
                }
                if len < CAPACITY {
                    self.entries.push_back(e);
                    Pushed::Queued
                } else {
                    self.set_lost();
                    self.counts.overflowed += 1;
                    self.dropped()
                }
            }
        }
    }

    /// Queues request `r` while fewer than [`RATIONED`] entries are queued
    /// (counted in `busy` otherwise); a refused one is handed back.
    pub fn push_request(&mut self, r: R) -> Result<(), Refused<R>> {
        if self.dead {
            self.counts.dead_pushes += 1;
            return Err(Refused::Dead(r));
        }
        if self.keep_unpaired_keys {
            if self.len() >= RATIONED {
                self.counts.busy += 1;
                return Err(Refused::Busy(r));
            }
            self.append_seat(self.seat_order(), Next::Event(Entry::Request(r)));
            return Ok(());
        }
        if self.entries.len() < RATIONED {
            self.entries.push_back(Entry::Request(r));
            Ok(())
        } else {
            self.counts.busy += 1;
            Err(Refused::Busy(r))
        }
    }

    /// Events for the window were lost elsewhere (a gap in a ring): the
    /// owner is told after what is queued now.
    pub fn set_lost(&mut self) {
        if self.dead {
            self.counts.dead_pushes += 1;
            return;
        }
        if self.keep_unpaired_keys {
            if !matches!(self.seat_events.back(), Some((_, Next::Lost))) {
                self.append_seat(self.seat_order(), Next::Lost);
            }
            self.forget_presses();
            return;
        }
        self.lost = Some(self.entries.len());
        self.forget_presses();
    }

    /// The window gained or lost the focus, delivered after what is queued
    /// now. A loss drops a gain not yet delivered; a gain keeps a loss.
    pub fn set_focus(&mut self, gained: bool) {
        if self.dead {
            self.counts.dead_pushes += 1;
            return;
        }
        if self.keep_unpaired_keys {
            self.set_focus_state(gained, lumen_input::Mods::NONE, 0);
            return;
        }
        let at = Some(self.entries.len());
        if gained {
            self.focus_gained = at;
        } else {
            self.focus_lost = at;
            self.focus_gained = None;
            self.forget_presses();
        }
    }

    /// The window was asked to close.
    pub fn request_close(&mut self) {
        if self.dead {
            self.counts.dead_pushes += 1;
            return;
        }
        if self.keep_unpaired_keys {
            let order = self.seat_order();
            self.seat_close = Some(order);
            return;
        }
        self.close = Some(self.entries.len());
    }

    /// The window was destroyed: nothing is queued from now on, and what was
    /// queued is gone. The requests among it come back, in order, for the
    /// caller to answer once its locks are released.
    #[must_use = "the requests still queued must be answered (after the locks)"]
    pub fn kill(&mut self) -> Vec<R> {
        self.dead = true;
        self.seat_focus = None;
        self.seat_close = None;
        self.seat_len = 0;
        if self.keep_unpaired_keys {
            return self
                .seat_events
                .drain(..)
                .filter_map(|(_, e)| match e {
                    Next::Event(Entry::Request(r)) => Some(r),
                    _ => None,
                })
                .collect();
        }
        for flag in [&mut self.lost, &mut self.focus_lost, &mut self.focus_gained, &mut self.close] {
            *flag = None;
        }
        self.entries
            .drain(..)
            .filter_map(|e| match e {
                Entry::Request(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// The shared seat ordering key of the next event (ordinary queues have none).
    pub fn next_order(&self) -> Option<u64> {
        self.seat_events
            .front()
            .map(|e| e.0)
            .into_iter()
            .chain(self.seat_focus.map(|e| e.0))
            .chain(self.seat_close)
            .min()
    }

    /// Preserve each seat focus transition with its input-state snapshot.
    pub fn set_focus_state(&mut self, gained: bool, mods: lumen_input::Mods, logo: u8) {
        if !self.keep_unpaired_keys {
            self.set_focus(gained);
            return;
        }
        if self.dead {
            self.counts.dead_pushes += 1;
            return;
        }
        if !gained {
            self.forget_presses();
        }
        if self.len() < CAPACITY {
            self.append_seat(self.seat_order(), Next::FocusState { gained, mods, logo });
        } else {
            // Only the tail slot may be replaced: any later append moved it into the FIFO.
            self.seat_focus = None;
            self.set_lost();
            self.seat_focus = Some((self.seat_order(), gained, mods, logo));
        }
    }

    fn queue_seat_focus(&mut self) {
        if let Some((order, gained, mods, logo)) = self.seat_focus.take() {
            self.seat_events.push_back((order, Next::FocusState { gained, mods, logo }));
            self.seat_len += 1;
        }
    }

    fn append_seat(&mut self, order: u64, event: Next<Entry<K, R>>) {
        self.queue_seat_focus();
        self.seat_len += usize::from(!matches!(event, Next::Lost));
        self.seat_events.push_back((order, event));
    }

    /// Pop only the seat event selected by the consumer, or let it re-select.
    pub fn next_event_at(&mut self, order: u64) -> Option<Next<Entry<K, R>>> {
        if self.next_order() != Some(order) {
            return None;
        }
        self.next_event()
    }

    /// The next flag or entry in delivery order.
    pub fn next_event(&mut self) -> Option<Next<Entry<K, R>>> {
        if self.keep_unpaired_keys {
            let order = self.next_order()?;
            let event = if self.seat_events.front().is_some_and(|e| e.0 == order) {
                let (_, event) = self.seat_events.pop_front()?;
                self.seat_len -= usize::from(!matches!(event, Next::Lost));
                Some(event)
            } else if self.seat_focus.is_some_and(|e| e.0 == order) {
                let (_, gained, mods, logo) = self.seat_focus.take()?;
                Some(Next::FocusState { gained, mods, logo })
            } else {
                self.seat_close = None;
                Some(Next::Close)
            };
            if self.is_idle() {
                self.behind = false;
            }
            return event;
        }
        if self.lost == Some(0) {
            self.lost = None;
            return Some(Next::Lost);
        }
        if self.focus_lost == Some(0) {
            self.focus_lost = None;
            return Some(Next::Focus(false));
        }
        if self.focus_gained == Some(0) {
            self.focus_gained = None;
            return Some(Next::Focus(true));
        }
        if self.close == Some(0) {
            self.close = None;
            return Some(Next::Close);
        }
        let e = self.entries.pop_front()?;
        for at in [&mut self.lost, &mut self.focus_lost, &mut self.focus_gained, &mut self.close].into_iter().flatten()
        {
            *at = at.saturating_sub(1);
        }
        if self.entries.is_empty() {
            self.behind = false;
        }
        Some(Next::Event(e))
    }

    fn flags(&self) -> [Option<usize>; 4] {
        [self.lost, self.focus_lost, self.focus_gained, self.close]
    }

    /// A flag is due after the last entry, so nothing may merge into it.
    fn flag_after_tail(&self) -> bool {
        self.flags().contains(&Some(self.entries.len()))
    }

    /// The owner treats every key and button as released: a button's
    /// release will be an expected stray (a key's is counted apart anyway).
    fn forget_presses(&mut self) {
        for h in self.pressed.drain(..) {
            if let Held::Button(b) = h {
                add(&mut self.forgotten, b);
            }
        }
    }

    fn dropped(&mut self) -> Pushed {
        let first_in_burst = !self.behind;
        self.behind = true;
        Pushed::Dropped { first_in_burst }
    }
}

fn add<T: PartialEq>(set: &mut Vec<T>, x: T) {
    if !set.contains(&x) {
        set.push(x);
    }
}

/// Removes `x`; whether it was there.
fn remove<T: PartialEq>(set: &mut Vec<T>, x: T) -> bool {
    match set.iter().position(|y| *y == x) {
        Some(at) => {
            set.swap_remove(at);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lumen_input::Buttons;

    /// A key event: its code, and whether it is a press.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Key(u8, bool);

    impl KeyLike for Key {
        type Code = u8;
        fn code(&self) -> u8 {
            self.0
        }
        fn is_press(&self) -> bool {
            self.1
        }
    }

    type Q = EventQueue<Key, u32>;
    type E = Entry<Key, u32>;

    fn down(k: u8) -> E {
        Entry::Key(Key(k, true))
    }
    fn up(k: u8) -> E {
        Entry::Key(Key(k, false))
    }
    fn mv(x: i32) -> E {
        Entry::Pointer(PointerEntry::Move { x, y: 0, buttons: Buttons::NONE })
    }
    fn ask(i: u32) -> E {
        Entry::Request(i)
    }
    fn bdown(b: Button) -> E {
        Entry::Pointer(PointerEntry::Down { x: 0, y: 0, button: b, buttons: b.into() })
    }
    fn bup(b: Button) -> E {
        Entry::Pointer(PointerEntry::Up { x: 0, y: 0, button: b, buttons: Buttons::NONE })
    }

    fn drain(q: &mut Q) -> Vec<Next<E>> {
        let events: Vec<_> = core::iter::from_fn(|| q.next_event()).take(2 * CAPACITY + 4).collect();
        assert!(q.is_idle(), "drain must terminate within the queue bound");
        events
    }

    /// 48 presses (keys 0 to 47), then releases of 1 to 16: full at 64.
    fn full() -> Q {
        let mut q = Q::new();
        for k in 0..RATIONED as u8 {
            assert_eq!(q.push(down(k)), Pushed::Queued);
        }
        for k in 1..=(CAPACITY - RATIONED) as u8 {
            assert_eq!(q.push(up(k)), Pushed::Queued);
        }
        assert_eq!(q.len(), CAPACITY);
        q
    }

    /// Filled with requests to just below the threshold.
    fn rationed() -> Q {
        let mut q = Q::new();
        for i in 0..RATIONED as u32 {
            assert_eq!(q.push_request(i), Ok(()));
        }
        q
    }

    #[test]
    fn the_sizes_are_48_of_64() {
        assert_eq!((RATIONED, CAPACITY), (48, 64));
    }

    #[test]
    fn moves_merge_at_the_tail_and_nowhere_else() {
        let mut q = Q::new();
        assert_eq!(q.push(mv(1)), Pushed::Queued);
        assert_eq!(q.push(mv(2)), Pushed::Merged);
        assert_eq!(q.push(down(0)), Pushed::Queued);
        assert_eq!(q.push(mv(3)), Pushed::Queued);
        assert_eq!(q.push(mv(4)), Pushed::Merged);
        assert_eq!(drain(&mut q), [Next::Event(mv(2)), Next::Event(down(0)), Next::Event(mv(4))]);
        assert_eq!(q.counts().merged, 2);
    }

    #[test]
    fn presses_moves_and_requests_fit_until_48_are_queued() {
        let mut q = Q::new();
        for i in 0..RATIONED as u32 - 1 {
            let _ = q.push_request(i);
        }
        // At 47 a move, then (at 48) a press, a move and a request don't.
        assert_eq!(q.push(mv(1)), Pushed::Queued);
        assert_eq!(q.push(down(1)), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.push_request(1), Err(Refused::Busy(1)));
        // A move at the tail still merges at 48.
        assert_eq!(q.push(mv(2)), Pushed::Merged);
        let mut q = Q::new();
        for i in 0..RATIONED as u32 - 1 {
            let _ = q.push_request(i);
        }
        assert_eq!(q.push(down(1)), Pushed::Queued);
        assert_eq!(q.push(mv(1)), Pushed::Dropped { first_in_burst: true });
    }

    #[test]
    fn a_full_queue_drops_presses_but_keeps_releases() {
        let mut q = Q::new();
        for k in 0..8 {
            assert_eq!(q.push(down(k)), Pushed::Queued);
        }
        assert_eq!(q.push(bdown(Button::Left)), Pushed::Queued);
        for i in 9..RATIONED as u32 {
            assert_eq!(q.push_request(i), Ok(()));
        }
        assert_eq!(q.len(), RATIONED);
        // Past the threshold: a press and a move are dropped, the first
        // drop of the burst said so.
        assert_eq!(q.push(bdown(Button::Right)), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.push(mv(1)), Pushed::Dropped { first_in_burst: false });
        // Every release of a press taken still fits.
        for k in 0..8 {
            assert_eq!(q.push(up(k)), Pushed::Queued);
        }
        assert_eq!(q.push(bup(Button::Left)), Pushed::Queued);
        // The dropped button's release is an expected stray; a release of
        // a button never pressed is the other kind; a key's is counted
        // apart.
        assert_eq!(q.push(bup(Button::Right)), Pushed::Stray);
        assert_eq!(q.push(bup(Button::Middle)), Pushed::Stray);
        assert_eq!(q.push(up(200)), Pushed::Stray);
        let c = q.counts();
        assert_eq!(
            (c.rationed, c.overflowed, c.lost(), c.stray_forgotten, c.stray_unpressed, c.key_releases_unpaired),
            (2, 0, 2, 1, 1, 1)
        );
        let got = drain(&mut q);
        assert_eq!(got.len(), RATIONED + 9);
        assert_eq!(got.last(), Some(&Next::Event(bup(Button::Left))));
        // Emptied: the next drop is a new burst.
        for i in 0..RATIONED as u32 {
            let _ = q.push_request(i);
        }
        assert_eq!(q.push(down(1)), Pushed::Dropped { first_in_burst: true });
    }

    #[test]
    fn a_release_that_doesnt_fit_sets_lost() {
        let mut q = full();
        // Key 0's press was taken; its release finds no slot.
        assert_eq!(q.push(up(0)), Pushed::Dropped { first_in_burst: true });
        let c = q.counts();
        assert_eq!((c.overflowed, c.rationed, c.lost(), c.key_releases_unpaired), (1, 0, 1, 0));
        // Lost forgot the other presses: their releases are unpaired now.
        assert_eq!(q.push(up(30)), Pushed::Stray);
        assert_eq!(q.counts().key_releases_unpaired, 1);
        let got = drain(&mut q);
        assert_eq!(got.len(), CAPACITY + 1);
        assert_eq!(got.last(), Some(&Next::Lost));
    }

    #[test]
    fn forgotten_buttons_dont_go_stale() {
        // A press dropped while the button is already pressed (a repeat)
        // isn't forgotten: its later release pairs with the press taken,
        // and another release is a release of nothing pressed.
        let mut q = Q::new();
        q.push(bdown(Button::Left));
        for i in 1..RATIONED as u32 {
            let _ = q.push_request(i);
        }
        assert_eq!(q.push(bdown(Button::Left)), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.push(bup(Button::Left)), Pushed::Queued);
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!((q.counts().stray_forgotten, q.counts().stray_unpressed), (0, 1));
        // A press dropped, then the same button's press taken: the taken
        // one clears the forgotten mark.
        let mut q = rationed();
        assert_eq!(q.push(bdown(Button::Right)), Pushed::Dropped { first_in_burst: true });
        drain(&mut q);
        assert_eq!(q.push(bdown(Button::Right)), Pushed::Queued);
        assert_eq!(q.push(bup(Button::Right)), Pushed::Queued);
        assert_eq!(q.push(bup(Button::Right)), Pushed::Stray);
        assert_eq!((q.counts().stray_forgotten, q.counts().stray_unpressed), (0, 1));
    }

    #[test]
    fn a_request_past_the_threshold_is_refused_as_busy() {
        let mut q = rationed();
        assert_eq!(q.push_request(99), Err(Refused::Busy(99)));
        assert_eq!((q.counts().busy, q.counts().lost()), (1, 0));
        q.next_event();
        assert_eq!(q.push_request(100), Ok(()));
    }

    #[test]
    fn lost_close_and_focus_are_never_dropped() {
        let mut q = full();
        q.set_focus(false);
        q.request_close();
        q.set_lost();
        assert_eq!(q.push(up(0)), Pushed::Stray, "lost forgot key 0's press");
        let got = drain(&mut q);
        assert_eq!(&got[CAPACITY..], [Next::Lost, Next::Focus(false), Next::Close]);
        assert!(q.is_idle());
    }

    #[test]
    fn flags_due_together_come_lost_loss_gain_close() {
        let mut q = Q::new();
        q.push(mv(1));
        q.request_close();
        q.set_focus(true);
        assert!(!q.is_empty() && !q.is_idle());
        q.next_event();
        assert!(q.is_empty() && !q.is_idle(), "flags pending: empty but not idle");
        assert_eq!(drain(&mut q), [Next::Focus(true), Next::Close]);
        q.set_focus(false);
        q.set_focus(true);
        q.request_close();
        q.set_lost();
        assert_eq!(drain(&mut q), [Next::Lost, Next::Focus(false), Next::Focus(true), Next::Close]);
    }

    #[test]
    fn a_flag_comes_after_what_was_queued_before_it() {
        let mut q = Q::new();
        q.push(bdown(Button::Left));
        q.set_focus(false);
        q.push(bdown(Button::Right));
        // Left's release is a stray (focus lost forgot it); right's isn't.
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!(q.push(bup(Button::Right)), Pushed::Queued);
        assert_eq!(
            drain(&mut q),
            [
                Next::Event(bdown(Button::Left)),
                Next::Focus(false),
                Next::Event(bdown(Button::Right)),
                Next::Event(bup(Button::Right))
            ]
        );
        assert_eq!((q.counts().stray_forgotten, q.counts().stray_unpressed), (1, 0));
    }

    #[test]
    fn a_focus_loss_is_never_folded_into_a_gain() {
        let mut q = Q::new();
        q.push(down(1));
        q.set_focus(false); // a pause
        q.set_focus(true); // resumed before the owner read anything
        assert_eq!(q.push(up(1)), Pushed::Stray);
        assert_eq!(drain(&mut q), [Next::Event(down(1)), Next::Focus(false), Next::Focus(true)]);
        // A gain then a loss: only the loss.
        q.set_focus(true);
        q.set_focus(false);
        assert_eq!(drain(&mut q), [Next::Focus(false)]);
    }

    #[test]
    fn a_flag_set_again_moves_to_the_end_and_a_loss_drops_a_pending_gain() {
        let mut q = Q::new();
        q.set_lost();
        q.set_focus(true);
        q.push(mv(1));
        q.set_lost();
        q.set_focus(false);
        // A move after a due flag isn't merged into the move before it.
        assert_eq!(q.push(mv(2)), Pushed::Queued);
        assert_eq!(drain(&mut q), [Next::Event(mv(1)), Next::Lost, Next::Focus(false), Next::Event(mv(2))]);
    }

    #[test]
    fn a_dead_queue_counts_pushes_and_flags_and_takes_none() {
        let mut q = Q::new();
        q.push(down(1));
        assert_eq!(q.kill(), Vec::<u32>::new(), "no request was queued");
        assert!(q.is_dead());
        assert_eq!(q.push(up(1)), Pushed::Dead);
        assert_eq!(q.push_request(1), Err(Refused::Dead(1)));
        q.set_lost();
        q.set_focus(false);
        q.request_close();
        assert_eq!(q.counts().dead_pushes, 5);
        assert_eq!(drain(&mut q), [], "what was queued went with it");
    }

    #[test]
    fn the_desktop_s_key_event_is_a_key_like() {
        // `lumen_input::KeyEvent` as the queue sees it: its key names it, a
        // press is a press; a press and its release go through a queue of
        // them in order, and a release whose press was never queued is a
        // stray, counted.
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        let ev = |code, action| KeyEvent { code, action, mods: Mods::NONE, altgr_composed: false, after_drop: false };
        let a_down = ev(KeyCode::A, KeyAction::Press { text: Some('a') });
        let a_up = ev(KeyCode::A, KeyAction::Release);
        assert_eq!((a_down.code(), a_down.is_press(), a_up.is_press()), (KeyCode::A, true, false));
        let mut q = EventQueue::<KeyEvent, ()>::new();
        assert_eq!(q.push(Entry::Key(a_down)), Pushed::Queued);
        assert_eq!(q.push(Entry::Key(a_up)), Pushed::Queued);
        assert_eq!(q.push(Entry::Key(ev(KeyCode::B, KeyAction::Release))), Pushed::Stray);
        let got: Vec<_> = core::iter::from_fn(|| q.next_event()).collect();
        assert_eq!(got, [Next::Event(Entry::Key(a_down)), Next::Event(Entry::Key(a_up))]);
        assert_eq!(q.counts().key_releases_unpaired, 1);
    }

    #[test]
    fn counts_add_field_by_field() {
        let a = QueueCounts {
            rationed: 1,
            overflowed: 2,
            busy: 3,
            stray_forgotten: 4,
            stray_unpressed: 5,
            key_releases_unpaired: 6,
            dead_pushes: 7,
            merged: 8,
        };
        let mut sum = a;
        sum += &a;
        assert_eq!(
            sum,
            QueueCounts {
                rationed: 2,
                overflowed: 4,
                busy: 6,
                stray_forgotten: 8,
                stray_unpressed: 10,
                key_releases_unpaired: 12,
                dead_pushes: 14,
                merged: 16,
            }
        );
        assert_eq!(sum.lost(), 6);
    }

    #[test]
    fn a_refused_request_is_handed_back() {
        // Past the ration a request comes back as busy; once the queue is
        // dead, as dead; queued otherwise. None is dropped in the queue.
        let mut q = rationed();
        assert_eq!(q.push_request(99), Err(Refused::Busy(99)));
        assert_eq!(q.counts().busy, 1);
        let mut q = Q::new();
        assert_eq!(q.push_request(1), Ok(()));
        assert_eq!(q.next_event(), Some(Next::Event(ask(1))));
        assert_eq!(q.kill(), Vec::<u32>::new());
        assert_eq!(q.push_request(2), Err(Refused::Dead(2)));
        assert_eq!(q.counts().dead_pushes, 1);
    }

    #[test]
    fn killing_a_queue_hands_back_its_requests_in_order() {
        // Its requests come back to be answered ("window closed"); the
        // other entries and the flags go; nothing is delivered after.
        let mut q = Q::new();
        assert_eq!(q.push(down(1)), Pushed::Queued);
        assert_eq!(q.push_request(10), Ok(()));
        q.set_focus(true);
        assert_eq!(q.push(mv(3)), Pushed::Queued);
        assert_eq!(q.push_request(11), Ok(()));
        q.request_close();
        assert_eq!(q.kill(), [10, 11]);
        assert!(q.is_dead() && q.is_idle());
        assert_eq!(q.next_event(), None);
    }

    #[test]
    #[should_panic(expected = "use `push_request`")]
    fn a_request_pushed_with_push_is_a_bug() {
        // It would be dropped inside the queue if refused: requests go
        // through `push_request`.
        let mut q = Q::new();
        let _ = q.push(ask(1));
    }

    #[test]
    fn dropped_enter_then_motion_or_down_still_leaves() {
        // Mutant: delete self.entries.push_back(e) from the HoverLeave arm.
        let enter = Entry::Pointer(PointerEntry::Enter { x: 1, y: 2 });
        let leave = Entry::Pointer(PointerEntry::Leave);
        for event in [mv(3), bdown(Button::Left)] {
            let mut q = rationed();
            assert_eq!(q.push(enter), Pushed::Dropped { first_in_burst: true });
            drain(&mut q);
            assert_eq!(q.push(event), Pushed::Queued);
            assert_eq!(q.push(leave), Pushed::Queued);
            assert_eq!(drain(&mut q), [Next::Event(event), Next::Event(leave)]);
        }
        let mut q = Q::new();
        q.push(enter);
        q.push(leave);
        for i in 2..RATIONED as u32 {
            q.push_request(i).unwrap();
        }
        assert_eq!(q.push(enter), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.push(leave), Pushed::Queued);
        assert_eq!(drain(&mut q).last(), Some(&Next::Event(leave)));
        let mut q = full();
        assert_eq!(q.push(leave), Pushed::Dropped { first_in_burst: true });
        assert_eq!(drain(&mut q).last(), Some(&Next::Lost));
    }

    #[test]
    fn seat_unpaired_releases_use_any_slot_and_overflow_sets_lost() {
        // Mutants: for_seat keeps keep_unpaired_keys=false; release uses RATIONED.
        let mut q = Q::for_seat();
        for i in 0..CAPACITY as u8 {
            assert_eq!(q.push(up(i)), Pushed::Queued);
        }
        assert_eq!(q.counts().key_releases_unpaired, 0);
        assert_eq!(q.push(up(200)), Pushed::Dropped { first_in_burst: true });
        assert_eq!(drain(&mut q).last(), Some(&Next::Lost));
        assert_eq!(q.counts().overflowed, 1);
    }

    #[test]
    fn hover_leave_is_unconditional_and_never_merges_with_moves() {
        let mut q = Q::new();
        let enter = Entry::Pointer(PointerEntry::Enter { x: 1, y: 2 });
        let leave = Entry::Pointer(PointerEntry::Leave);
        // Even without an Enter, Leave is delivered (the seat may have implicitly entered).
        assert_eq!(q.push(leave), Pushed::Queued);
        assert_eq!(q.counts(), QueueCounts::default());

        assert_eq!(drain(&mut q), [Next::Event(leave)]);

        // Enter -> Move -> Move (merges) -> Leave -> Move (does not merge with Leave).
        assert_eq!(q.push(enter), Pushed::Queued);
        assert_eq!(q.push(mv(3)), Pushed::Queued);
        assert_eq!(q.push(mv(4)), Pushed::Merged);
        assert_eq!(q.push(leave), Pushed::Queued);
        assert_eq!(q.push(mv(5)), Pushed::Queued);
        assert_eq!(drain(&mut q), [Next::Event(enter), Next::Event(mv(4)), Next::Event(leave), Next::Event(mv(5))]);

        // Past RATIONED: Enter drops, but Leave still fits.
        let mut q = rationed();
        assert_eq!(q.push(enter), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.push(leave), Pushed::Queued);
        assert_eq!((q.counts().rationed, q.counts().overflowed), (1, 0));
        let got = drain(&mut q);
        assert_eq!(got.len(), RATIONED + 1);
        assert!(!got.contains(&Next::Lost));

        // When Enter was taken below RATIONED, Leave still fits in any free slot past RATIONED.
        let mut q = Q::new();
        assert_eq!(q.push(enter), Pushed::Queued);
        for i in 1..RATIONED as u32 {
            assert_eq!(q.push_request(i), Ok(()));
        }
        assert_eq!(q.len(), RATIONED);
        assert_eq!(q.push(leave), Pushed::Queued);
        assert_eq!(q.len(), RATIONED + 1);
        assert_eq!(q.counts().lost(), 0);
        assert_eq!(drain(&mut q).last(), Some(&Next::Event(leave)));

        // When Enter was taken and the queue reaches CAPACITY, Leave cannot fit and sets Lost.
        let mut q = Q::new();
        assert_eq!(q.push(enter), Pushed::Queued);
        for k in 0..(RATIONED - 1) as u8 {
            assert_eq!(q.push(down(k)), Pushed::Queued);
        }
        for k in 0..(CAPACITY - RATIONED) as u8 {
            assert_eq!(q.push(up(k)), Pushed::Queued);
        }
        assert_eq!(q.len(), CAPACITY);
        assert_eq!(q.push(leave), Pushed::Dropped { first_in_burst: true });
        assert_eq!((q.counts().overflowed, q.counts().rationed), (1, 0));
        let got = drain(&mut q);
        assert_eq!(got.len(), CAPACITY + 1);
        assert_eq!(got.last(), Some(&Next::Lost));
    }
    #[test]
    fn seat_queues_merge_in_input_order_with_focus_snapshots() {
        let mut a = Q::for_seat();
        let mut b = Q::for_seat();
        let none = lumen_input::Mods::NONE;
        a.set_focus_state(true, none, 0);
        a.push(down(1));
        a.set_focus_state(false, none, 0);
        b.set_focus_state(true, none.with_shift(), 1);
        b.push(down(2));
        b.set_focus_state(false, none, 0);
        a.set_focus_state(true, none, 0);
        a.push(up(1));
        let mut got = Vec::new();
        loop {
            let next = [a.next_order(), b.next_order()]
                .iter()
                .enumerate()
                .filter_map(|(i, order)| order.map(|order| (order, i)))
                .min();
            let Some((_, i)) = next else { break };
            assert!(got.len() < 2 * (2 * CAPACITY + 4), "drain must terminate");
            got.push((i, if i == 0 { a.next_event().unwrap() } else { b.next_event().unwrap() }));
        }
        assert_eq!(
            got,
            vec![
                (0, Next::FocusState { gained: true, mods: none, logo: 0 }),
                (0, Next::Event(down(1))),
                (0, Next::FocusState { gained: false, mods: none, logo: 0 }),
                (1, Next::FocusState { gained: true, mods: none.with_shift(), logo: 1 }),
                (1, Next::Event(down(2))),
                (1, Next::FocusState { gained: false, mods: none, logo: 0 }),
                (0, Next::FocusState { gained: true, mods: none, logo: 0 }),
                (0, Next::Event(up(1))),
            ]
        );
        // A move on A cannot replace its older move across an event on B.
        assert_eq!(a.push(mv(1)), Pushed::Queued);
        assert_eq!(b.push(mv(2)), Pushed::Queued);
        assert_eq!(a.push(mv(3)), Pushed::Queued);
        assert!(a.next_order() < b.next_order());
        assert_eq!(a.next_event(), Some(Next::Event(mv(1))));
        assert!(b.next_order() < a.next_order());
        assert_eq!(b.next_event(), Some(Next::Event(mv(2))));
        assert_eq!(a.next_event(), Some(Next::Event(mv(3))));
    }

    #[test]
    fn seat_overflow_retains_loss_final_focus_and_requests() {
        let mut q = Q::for_seat();
        q.push_request(17).unwrap();
        for i in 1..CAPACITY {
            assert_eq!(q.push(up(i as u8)), Pushed::Queued);
        }
        q.set_focus_state(false, lumen_input::Mods::NONE, 0);
        q.set_focus_state(true, lumen_input::Mods::NONE.with_shift(), 1);
        q.request_close();
        assert_eq!(q.push_request(18), Err(Refused::Busy(18)));
        let got = drain(&mut q);
        assert_eq!(got[0], Next::Event(ask(17)));
        assert_eq!(
            &got[CAPACITY..],
            &[
                Next::Lost,
                Next::FocusState { gained: true, mods: lumen_input::Mods::NONE.with_shift(), logo: 1 },
                Next::Close
            ]
        );
        assert!(q.is_idle());
        q.push_request(19).unwrap();
        assert_eq!(q.kill(), vec![19]);
        assert!(q.next_order().is_none());
    }
    #[test]
    fn seat_lost_accepts_later_events_and_requests() {
        // Mutants: refuse pushes/requests/focus while Lost is pending; count Lost as a slot.
        let mut q = Q::for_seat();
        q.set_lost();
        assert!(!q.is_idle());
        assert_eq!(q.push(down(1)), Pushed::Queued);
        q.set_focus(true);
        assert_eq!(q.push_request(7), Ok(()));
        assert_eq!(
            drain(&mut q),
            [
                Next::Lost,
                Next::Event(down(1)),
                Next::FocusState { gained: true, mods: lumen_input::Mods::NONE, logo: 0 },
                Next::Event(ask(7))
            ]
        );
        assert_eq!(q.counts(), QueueCounts::default());
        q.set_lost();
        for i in 0..RATIONED {
            assert_eq!(q.push(down(i as u8)), Pushed::Queued);
        }
    }

    #[test]
    fn seat_rationed_button_press_drops_its_release() {
        // Mutants: omit seat pressed/forgotten tracking, or forget_presses in set_lost.
        let mut q = Q::for_seat();
        for i in 0..RATIONED {
            q.push(down(i as u8));
        }
        assert_eq!(q.push(bdown(Button::Left)), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!(q.counts().stray_forgotten, 1);
        // Mutant: a rationed drop calls set_lost.
        assert!(!drain(&mut q).contains(&Next::Lost));
        assert_eq!(q.push(bdown(Button::Left)), Pushed::Queued);
        q.set_lost();
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!(q.counts().stray_forgotten, 2);
        assert_eq!(q.push(bup(Button::Right)), Pushed::Stray);
        assert_eq!(q.counts().stray_unpressed, 1);
        assert_eq!(q.push(bdown(Button::Left)), Pushed::Queued);
        assert_eq!(q.push(bup(Button::Left)), Pushed::Queued);
    }

    #[test]
    fn seat_merge_rations_close_and_idle() {
        // Mutants: disable merge, keep the old merge order, use CAPACITY for rations,
        // ignore seat entries/flags in is_idle, order Close last, use ordinary set_focus.
        static ORDER: AtomicU64 = AtomicU64::new(1);
        let mut q = Q::for_seat();
        q.seat_order = &ORDER;
        assert_eq!(q.push(mv(1)), Pushed::Queued);
        let first = q.next_order();
        assert!(!q.is_idle());
        assert_eq!(q.push(mv(2)), Pushed::Merged);
        assert!(q.next_order() > first);
        assert_eq!(drain(&mut q), [Next::Event(mv(2))]);
        q.request_close();
        assert!(!q.is_idle());
        q.push(down(1));
        q.set_focus(true);
        assert_eq!(
            drain(&mut q),
            [
                Next::Close,
                Next::Event(down(1)),
                Next::FocusState { gained: true, mods: lumen_input::Mods::NONE, logo: 0 }
            ]
        );
        for i in 0..RATIONED {
            q.push(down(i as u8));
        }
        for entry in [down(99), mv(3), Entry::Pointer(PointerEntry::Enter { x: 0, y: 0 })] {
            assert!(matches!(q.push(entry), Pushed::Dropped { .. }));
        }
        assert_eq!(q.push_request(9), Err(Refused::Busy(9)));
        assert_eq!(q.push(Entry::Pointer(PointerEntry::Leave)), Pushed::Queued);
        assert_eq!(q.counts().rationed, 3);
        drain(&mut q);
        for i in 0..CAPACITY {
            q.push(up(i as u8));
        }
        q.set_focus(true);
        for _ in 0..=CAPACITY {
            assert!(q.next_event().is_some());
        }
        assert!(!q.is_idle(), "the out-of-band focus snapshot is still pending");
        assert_eq!(q.next_event(), Some(Next::FocusState { gained: true, mods: lumen_input::Mods::NONE, logo: 0 }));
        assert!(q.is_idle());
    }

    #[test]
    fn seat_two_overflows_keep_both_losses_and_reset_behind() {
        // Mutants: re-stamp/merge a prior Lost; emit Lost before old entries; omit behind reset.
        let mut q = Q::for_seat();
        for i in 0..CAPACITY {
            q.push(up(i as u8));
        }
        assert_eq!(q.push(up(99)), Pushed::Dropped { first_in_burst: true });
        assert_eq!(q.next_event(), Some(Next::Event(up(0))));
        assert_eq!(q.push(up(100)), Pushed::Queued);
        assert_eq!(q.push(up(101)), Pushed::Dropped { first_in_burst: false });
        let events = drain(&mut q);
        assert_eq!(&events[CAPACITY - 1..], &[Next::Lost, Next::Event(up(100)), Next::Lost]);
        for i in 0..CAPACITY {
            q.push(up(i as u8));
        }
        assert_eq!(q.push(up(99)), Pushed::Dropped { first_in_burst: true });
    }

    #[test]
    fn seat_second_overflow_preserves_gain_before_press() {
        // Mutant: append without moving seat_focus to the FIFO first.
        let mut q = Q::for_seat();
        for i in 0..CAPACITY {
            q.push(up(i as u8));
        }
        q.set_focus(true);
        assert_eq!(q.len(), CAPACITY + 1);
        for _ in 0..18 {
            q.next_event().unwrap();
        }
        assert_eq!(q.push(down(5)), Pushed::Queued);
        while q.len() < CAPACITY {
            assert_eq!(q.push(up(99)), Pushed::Queued);
        }
        q.set_focus(false);
        let got = drain(&mut q);
        let gain = got.iter().position(|e| matches!(e, Next::FocusState { gained: true, .. })).unwrap();
        let down = got.iter().position(|e| *e == Next::Event(down(5))).unwrap();
        assert!(gain < down);
        assert!(matches!(got.last(), Some(Next::FocusState { gained: false, .. })));
    }

    #[test]
    fn seat_focus_loss_forgets_button_press() {
        // Mutant: remove forget_presses from set_focus_state(false).
        let mut q = Q::for_seat();
        q.push(bdown(Button::Left));
        q.set_focus_state(false, lumen_input::Mods::NONE, 0);
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!(q.counts().stray_forgotten, 1);
    }

    #[test]
    fn seat_focus_uses_reserved_slots_without_loss() {
        // Mutant: limit focus snapshots to RATIONED instead of CAPACITY.
        for count in RATIONED..CAPACITY {
            let mut q = Q::for_seat();
            for i in 0..count {
                q.push(up(i as u8));
            }
            q.set_focus(true);
            assert_eq!(q.len(), count + 1);
            assert!(q.seat_focus.is_none());
            let got = drain(&mut q);
            assert!(!got.contains(&Next::Lost));
            assert!(matches!(got.last(), Some(Next::FocusState { gained: true, .. })));
        }
    }

    #[test]
    fn seat_repressed_forgotten_button_counts_once() {
        // Mutant: a queued button press does not remove it from forgotten.
        let mut q = Q::for_seat();
        q.push(bdown(Button::Left));
        q.set_lost();
        drain(&mut q);
        q.push(bdown(Button::Left));
        for i in 1..RATIONED {
            q.push(down(i as u8));
        }
        assert!(matches!(q.push(bdown(Button::Left)), Pushed::Dropped { .. }));
        assert_eq!(q.push(bup(Button::Left)), Pushed::Queued);
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!(q.counts().stray_forgotten, 0);
        drain(&mut q);
        q.push(bdown(Button::Left));
        q.set_focus(false);
        assert_eq!(q.push(bup(Button::Left)), Pushed::Stray);
        assert_eq!(q.counts().stray_forgotten, 1);
    }

    #[test]
    fn seat_pop_reselects_a_replaced_order() {
        // Mutant: next_event_at ignores the selected order.
        let mut q = Q::for_seat();
        q.request_close();
        let old = q.next_order().unwrap();
        q.push(up(1));
        q.request_close();
        assert_eq!(q.next_event_at(old), None);
        assert_eq!(q.next_event_at(q.next_order().unwrap()), Some(Next::Event(up(1))));
    }

    #[test]
    fn seat_kill_clears_events_and_all_flags() {
        // Mutant: kill retains seat focus/close/Lost or next_order.
        let mut q = Q::for_seat();
        q.push_request(7).unwrap();
        for i in 1..CAPACITY {
            q.push(up(i as u8));
        }
        q.set_focus(true); // full: out-of-band snapshot after Lost
        q.request_close();
        assert_eq!(q.kill(), [7]);
        assert!(q.is_idle());
        assert_eq!(q.next_order(), None);
        assert_eq!(q.next_event(), None);
        assert_eq!(q.push(down(1)), Pushed::Dead);
        // Mutant: set_focus_state omits its dead guard.
        q.set_focus_state(true, lumen_input::Mods::NONE, 0);
        assert!(q.is_idle());
    }
}
