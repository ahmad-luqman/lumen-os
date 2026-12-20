//! Fixed storage for queued tty input. Only scrubbing removals are exposed.
use super::{Entry, Kind, NoMemory};
use alloc::collections::VecDeque;
use core::ops::Index;

const CLEARED: Entry = Entry { byte: 0, kind: Kind::Plain, width: 0 };

pub(super) struct InputQueue {
    slots: VecDeque<Entry>,
    #[cfg(any(test, feature = "test-util"))]
    pub(super) cleared: usize,
    #[cfg(test)]
    pub(super) on_drop: Option<alloc::sync::Arc<core::sync::atomic::AtomicUsize>>,
}

impl InputQueue {
    pub(super) fn new(capacity: usize) -> Result<Self, NoMemory> {
        let mut slots = VecDeque::new();
        slots.try_reserve_exact(capacity).map_err(|_| NoMemory)?;
        Ok(Self {
            slots,
            #[cfg(any(test, feature = "test-util"))]
            cleared: 0,
            #[cfg(test)]
            on_drop: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = &Entry> {
        self.slots.iter()
    }

    pub(super) fn reset_kinds(&mut self, canonical: bool) {
        for entry in &mut self.slots {
            entry.kind = Kind::Plain;
        }
        if canonical && let Some(last) = self.slots.back_mut() {
            last.kind = Kind::LineEnd;
        }
    }

    pub(super) fn set_width(&mut self, index: usize, width: u8) {
        self.slots[index].width = width;
    }

    pub(super) fn push_back(&mut self, entry: Entry) {
        // Never reallocate and leave a copy in the old buffer.
        assert!(self.len() < self.slots.capacity());
        self.slots.push_back(entry);
    }

    fn clear_slot(&mut self, index: usize) {
        let slot = &mut self.slots[index];
        *slot = CLEARED;
        core::hint::black_box(&*slot);
    }

    pub(super) fn pop_front(&mut self) {
        self.clear_slot(0);
        #[cfg(any(test, feature = "test-util"))]
        if self.slots[0] == CLEARED {
            self.cleared += 1;
        }
        self.slots.pop_front();
    }

    pub(super) fn discard_from(&mut self, start: usize) {
        for i in start..self.len() {
            self.clear_slot(i);
        }
        // Observe distinct removed slots, independently of the wipe loop.
        #[cfg(any(test, feature = "test-util"))]
        {
            self.cleared += self.slots.range(start..).filter(|&&e| e == CLEARED).count();
        }
        self.slots.truncate(start);
    }
}

impl Index<usize> for InputQueue {
    type Output = Entry;
    fn index(&self, index: usize) -> &Entry {
        &self.slots[index]
    }
}

// WF2 (#756): wipe queued input before freeing storage, even without a hangup.
impl Drop for InputQueue {
    fn drop(&mut self) {
        self.discard_from(0);
        #[cfg(test)]
        if let Some(count) = &self.on_drop {
            count.store(self.cleared, core::sync::atomic::Ordering::Relaxed);
        }
    }
}
