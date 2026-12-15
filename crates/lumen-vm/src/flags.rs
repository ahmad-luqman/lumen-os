//! VMA inheritance and memory-lock accounting.

use super::*;

/// Attributes preserved by VMA splits and remapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmaFlags(u8);

impl VmaFlags {
    pub const NONE: Self = Self(0);
    pub const DONTFORK: Self = Self(1);
    pub const LOCKED: Self = Self(2);
    /// File mapping made on a noexec mount: never grant executable protection.
    pub const NOEXEC: Self = Self(4);

    pub const fn bits(self) -> u8 {
        self.0
    }
    pub const fn contains(self, flag: Self) -> bool {
        self.0 & flag.0 == flag.0
    }
    pub const fn with(self, flag: Self, enabled: bool) -> Self {
        Self(if enabled { self.0 | flag.0 } else { self.0 & !flag.0 })
    }
}

impl VmaMap {
    /// Replace a mapped range with the same backing and flags at `dest`.
    /// Looks up the live source and validates single-VMA coverage, committed
    /// stack bounds, and offsets before mutation. The caller retires replaced PTEs.
    pub fn remap_to(
        &mut self,
        old_start: u64,
        old_len: u64,
        dest: u64,
        new_len: u64,
        stack: StackBounds,
    ) -> Result<Vec<Vma>, VmError> {
        let mapped = self.validate_remap(old_start, old_len, dest, new_len, stack)?;
        let end = mapped.end;
        if old_len != 0 {
            self.unmap(old_start, old_len)?;
        }
        let replaced = self.unmap_range_unchecked(dest, end);
        self.insert_and_merge(mapped);
        Ok(replaced)
    }
    /// Validate a remap without cloning or mutating the VMA tree.
    ///
    /// Moving pages out of a [`StackRole::Reservation`] VMA to a different
    /// address marks the destination [`StackRole::Moved`]; an in-place resize
    /// (`dest == old_start`) retains [`StackRole::Reservation`]. Uncommitted
    /// reservation pages (`old_start < stack.committed`) are refused with
    /// [`VmError::InvalidRange`].
    pub fn validate_remap(
        &self,
        old_start: u64,
        old_len: u64,
        dest: u64,
        new_len: u64,
        stack: StackBounds,
    ) -> Result<Vma, VmError> {
        validate_user_range(dest, new_len)?;
        let source = *self.find(old_start).ok_or(VmError::InvalidRange)?;
        if matches!(source.backing, crate::Backing::Special { .. } | crate::Backing::Device { .. })
            || stack.uncommitted(&source, old_start)
        {
            return Err(VmError::InvalidRange);
        }
        let delta = old_start.checked_sub(source.start).ok_or(VmError::InvalidRange)?;
        if old_start >= source.end || old_start.checked_add(old_len).is_none_or(|end| end > source.end) {
            return Err(VmError::InvalidRange);
        }
        let backing = source.backing.advance(delta).ok_or(VmError::InvalidRange)?;
        if let Some(offset) = backing.offset() {
            offset.checked_add(new_len).ok_or(VmError::InvalidRange)?;
        }
        let role = match source.stack {
            StackRole::None => StackRole::None,
            StackRole::Reservation if dest == old_start => StackRole::Reservation,
            StackRole::Reservation | StackRole::Moved => StackRole::Moved,
        };
        Ok(Vma { start: dest, end: dest + new_len, prot: source.prot, backing, flags: source.flags, stack: role })
    }
    /// Commit a validated remap without cloning the tree or allocating range lists.
    /// B-tree node insertion still uses the allocator's infallible API.
    pub fn remap_in_place(
        &mut self,
        old: u64,
        old_len: u64,
        dest: u64,
        new_len: u64,
        stack: StackBounds,
    ) -> Result<(), VmError> {
        let mapped = self.validate_remap(old, old_len, dest, new_len, stack)?;
        if old_len != 0 {
            self.unmap_discard(old, old_len)?;
        }
        self.unmap_discard(dest, new_len)?;
        self.insert_and_merge(mapped);
        Ok(())
    }

    /// Remove a range without constructing a list of removed VMAs.
    /// The caller must retire leaves and backing references separately.
    pub fn unmap_discard(&mut self, start: u64, len: u64) -> Result<(), VmError> {
        let end = validate_user_range(start, len)?;
        let mut cursor = start;
        loop {
            let next = self.overlapping(cursor, end).next().copied();
            let Some(vma) = next else {
                break;
            };
            self.vmas.remove(&vma.start);
            if vma.start < start {
                self.vmas.insert(vma.start, vma.subrange(vma.start, start, vma.prot).expect("validated split"));
            }
            if vma.end > end {
                self.vmas.insert(end, vma.subrange(end, vma.end, vma.prot).expect("validated split"));
            }
            cursor = vma.end;
            if cursor >= end {
                break;
            }
        }
        Ok(())
    }

    /// Whether every byte of the range belongs to a VMA.
    pub fn covers(&self, start: u64, end: u64) -> bool {
        let mut covered = start;
        for vma in self.overlapping(start, end) {
            if vma.start > covered {
                return false;
            }
            covered = vma.end;
        }
        covered >= end
    }

    /// Change one flag over mapped coverage, preserving file offsets and
    /// all other attributes. Empty or combined flags return `InvalidRange`.
    /// Any error leaves the map unchanged.
    ///
    /// `VmaFlags::LOCKED` skips [`Backing::Device`] VMAs without setting the
    /// flag or splitting them (device pages are already resident and count
    /// neither toward `RLIMIT_MEMLOCK` nor `VmLck`).
    pub fn set_flag(&mut self, start: u64, len: u64, flag: VmaFlags, enabled: bool) -> Result<(), VmError> {
        if !flag.bits().is_power_of_two() {
            return Err(VmError::InvalidRange);
        }
        if len == 0 {
            return Ok(());
        }
        let end = validate_user_range(start, align_up_page(len).ok_or(VmError::InvalidRange)?)?;
        if !self.covers(start, end) {
            return Err(VmError::NoMem);
        }
        if flag == VmaFlags::LOCKED {
            let mut cursor = start;
            while cursor < end {
                let Some(&vma) = self.overlapping(cursor, end).next() else {
                    break;
                };
                cursor = vma.end;
                if vma.backing.is_device() {
                    continue;
                }
                let a = start.max(vma.start);
                let b = end.min(vma.end);
                for mut piece in self.unmap_range_unchecked(a, b) {
                    piece.flags = piece.flags.with(flag, enabled);
                    self.insert_and_merge(piece);
                }
            }
            return Ok(());
        }
        let removed = self.unmap_range_unchecked(start, end);
        for mut vma in removed {
            vma.flags = vma.flags.with(flag, enabled);
            self.insert_and_merge(vma);
        }
        Ok(())
    }

    /// Total length of VMAs carrying LOCKED.
    pub fn locked_bytes(&self) -> u64 {
        self.iter().filter(|v| v.flags.contains(VmaFlags::LOCKED)).map(Vma::len).sum()
    }

    /// Fork's VMA map: omit DONTFORK and clear inherited memory locks.
    pub fn fork_map(&self) -> Self {
        let mut result = Self::new();
        for mut vma in self.iter().copied().filter(|v| !v.flags.contains(VmaFlags::DONTFORK)) {
            vma.flags = vma.flags.with(VmaFlags::LOCKED, false);
            result.insert_and_merge(vma);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_identity_and_flags_survive_split_remap_and_fork() {
        let mut map = VmaMap::new();
        let a = USER_STACK_BOTTOM;
        let p = PAGE_SIZE;
        let stack = StackBounds::new(a, a);
        map.map_stack(a, 3 * p, Prot::READ | Prot::WRITE).unwrap();
        map.set_flag(a + p, p, VmaFlags::LOCKED, true).unwrap();
        assert_eq!(map.iter().count(), 3);
        assert!(map.iter().all(|v| v.stack == StackRole::Reservation));
        let middle = *map.find(a + p).unwrap();
        assert!(middle.flags.contains(VmaFlags::LOCKED));
        let ordinary = Vma { stack: StackRole::None, ..*map.find(a + 2 * p).unwrap() };
        assert!(!map.find(a).unwrap().can_merge_with(&Vma { start: a + p, end: a + 2 * p, ..ordinary }));
        map.remap_to(a + p, p, USER_MIN, p, stack).unwrap();
        let moved = map.find(USER_MIN).unwrap();
        assert_eq!(moved.stack, StackRole::Moved);
        assert!(moved.flags.contains(VmaFlags::LOCKED));
        assert!(!is_data_vma(moved));
        let child = map.fork_map();
        assert_eq!(child.find(USER_MIN).unwrap().stack, StackRole::Moved);
        assert!(!child.find(USER_MIN).unwrap().flags.contains(VmaFlags::LOCKED));
        assert!(map.find(USER_MIN).unwrap().flags.contains(VmaFlags::LOCKED));
    }

    #[test]
    fn uncommitted_stack_boundary_and_roles() {
        let mut map = VmaMap::new();
        let committed = USER_STACK_TOP - 2 * PAGE_SIZE;
        let bottom = committed - 2 * PAGE_SIZE;
        let stack = StackBounds::new(bottom, committed);
        map.map_stack(bottom, 4 * PAGE_SIZE, Prot::READ | Prot::WRITE).unwrap();
        let reservation = *map.find(bottom).unwrap();
        assert!(stack.uncommitted(&reservation, committed - PAGE_SIZE));
        assert!(!stack.uncommitted(&reservation, committed));
        assert!(!stack.uncommitted(&reservation, committed + PAGE_SIZE));
        for role in [StackRole::None, StackRole::Moved] {
            assert!(!stack.uncommitted(&Vma { stack: role, ..reservation }, bottom));
        }
    }

    #[test]
    fn moved_stack_repro_keeps_total_bytes_and_stack_roles() {
        let mut map = VmaMap::new();
        let p = PAGE_SIZE;
        let bottom = USER_STACK_TOP - 256 * p;
        let committed = USER_STACK_TOP - 32 * p; // 128 KiB = 131072 bytes
        let stack = StackBounds::new(bottom, committed);
        let rw = Prot::READ | Prot::WRITE;
        map.map_stack(bottom, 256 * p, rw).unwrap();
        assert_eq!(map.total_bytes(stack), 131_072);
        assert_eq!(map.data_bytes(), 0);

        // Moving one uncommitted reservation page is refused and leaves the map unchanged.
        let before = map.clone();
        assert_eq!(map.remap_to(committed - p, p, USER_MIN, p, stack), Err(VmError::InvalidRange));
        assert_eq!(map.remap_in_place(committed - p, p, committed - p, p, stack), Err(VmError::InvalidRange));
        assert_eq!(map, before);

        // Moving one committed stack page drops Reservation -> Moved, keeping total_bytes at 131072.
        let src = committed;
        map.remap_to(src, p, USER_MIN, p, stack).unwrap();
        let moved = *map.find(USER_MIN).unwrap();
        assert_eq!(moved.stack, StackRole::Moved);
        assert!(!is_data_vma(&moved));
        assert_eq!(map.total_bytes(stack), 131_072);
        assert_eq!(map.data_bytes(), 0);

        // mprotect preview treats Moved as non-data even under 0 RLIMIT_DATA.
        let zero_data = VmLimits { rlimit_as: u64::MAX, rlimit_data_cur: 0, rlimit_data_max: 0 };
        map.protect_with_limits(USER_MIN, p, Prot::READ, zero_data, stack).unwrap();
        map.protect_with_limits(USER_MIN, p, rw, zero_data, stack).unwrap();
        assert_eq!(map.data_bytes(), 0);

        // Fork preserves Moved and full accounting.
        let child = map.fork_map();
        assert_eq!(child.find(USER_MIN).unwrap().stack, StackRole::Moved);
        assert_eq!(child.total_bytes(stack), 131_072);
        assert_eq!(child.data_bytes(), 0);

        // Moving a Moved VMA back into the stack reservation stays Moved and never merges with Reservation.
        let back = committed - 4 * p;
        map.remap_to(USER_MIN, p, back, p, stack).unwrap();
        let returned = map.find(back).unwrap();
        assert_eq!(returned.stack, StackRole::Moved);
        assert_eq!(returned.len(), p);
        assert_eq!(map.find(back - p).unwrap().stack, StackRole::Reservation);
        assert_eq!(map.find(back + p).unwrap().stack, StackRole::Reservation);
        assert_eq!(map.total_bytes(stack), 131_072);

        // Moved merges with adjacent Moved, never with Reservation or None.
        let src2 = USER_STACK_TOP - 4 * p;
        map.remap_to(src2, p, back + p, p, stack).unwrap();
        let merged = map.find(back).unwrap();
        assert_eq!(merged.stack, StackRole::Moved);
        assert_eq!(merged.len(), 2 * p);
        assert_eq!(map.total_bytes(stack), 131_072);

        // In-place resize (`dest == old`) of a committed Reservation piece keeps Reservation.
        let tail = USER_STACK_TOP - p;
        map.remap_in_place(tail, p, tail, p, stack).unwrap();
        assert_eq!(map.find(tail).unwrap().stack, StackRole::Reservation);
        // Shrink a committed Reservation piece in place: stays Reservation.
        let res_chunk = USER_STACK_TOP - 8 * p;
        map.remap_in_place(res_chunk, 2 * p, res_chunk, p, stack).unwrap();
        assert_eq!(map.find(res_chunk).unwrap().stack, StackRole::Reservation);

        // A moved ordinary heap/anon mapping stays StackRole::None and never merges with Moved.
        let heap = USER_MIN + 16 * p;
        map.map_anon(MapPlace::Fixed(heap), p, rw).unwrap();
        assert_eq!(map.find(heap).unwrap().stack, StackRole::None);
        map.remap_to(heap, p, back + 2 * p, p, stack).unwrap();
        let moved_heap = map.find(back + 2 * p).unwrap();
        assert_eq!(moved_heap.stack, StackRole::None);
        assert_eq!(moved_heap.len(), p);
        assert_eq!(map.find(back).unwrap().len(), 2 * p);
    }

    #[test]
    fn flags_split_preserve_offsets_and_fork_clears_locks() {
        let mut map = VmaMap::new();
        let base = USER_MIN;
        let file = FileMapping { open_id: 0, file_id: 17, offset: 2 * PAGE_SIZE, shared: true, may_write: true };
        map.map_file(MapPlace::Fixed(base), 4 * PAGE_SIZE, Prot::READ, file).unwrap();
        map.set_flag(base + PAGE_SIZE, PAGE_SIZE, VmaFlags::DONTFORK, true).unwrap();
        map.set_flag(base, 3 * PAGE_SIZE, VmaFlags::LOCKED, true).unwrap();
        assert_eq!(map.locked_bytes(), 3 * PAGE_SIZE);
        assert_eq!(
            map.find(base + 2 * PAGE_SIZE).unwrap().backing,
            Backing::File(FileMapping { offset: 4 * PAGE_SIZE, ..file })
        );
        let child = map.fork_map();
        assert!(child.find(base + PAGE_SIZE).is_none());
        assert!(child.find(base).is_some());
        assert!(child.find(base + 2 * PAGE_SIZE).is_some());
        assert_eq!(child.locked_bytes(), 0);
        map.set_flag(base + PAGE_SIZE, PAGE_SIZE, VmaFlags::DONTFORK, false).unwrap();
        map.set_flag(base, 4 * PAGE_SIZE, VmaFlags::LOCKED, false).unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map.locked_bytes(), 0);
        let before = map.clone();
        assert_eq!(map.set_flag(base, 5 * PAGE_SIZE, VmaFlags::LOCKED, true), Err(VmError::NoMem));
        assert_eq!(map, before);
    }

    #[test]
    fn remap_preserves_backing_flags_and_replaces_only_destination() {
        let mut map = VmaMap::new();
        let a = USER_MIN;
        let b = a + 16 * PAGE_SIZE;
        let file = FileMapping { open_id: 0, file_id: 596, offset: 3 * PAGE_SIZE, shared: true, may_write: true };
        map.map_file(MapPlace::Fixed(a), 4 * PAGE_SIZE, Prot::READ, file).unwrap();
        map.set_flag(a, 4 * PAGE_SIZE, VmaFlags::LOCKED, true).unwrap();
        map.map_fixed_noreplace(b, 4 * PAGE_SIZE, Prot::READ).unwrap();
        let removed = map.remap_to(a + PAGE_SIZE, 2 * PAGE_SIZE, b + PAGE_SIZE, PAGE_SIZE, StackBounds::EMPTY).unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!((removed[0].start, removed[0].end), (b + PAGE_SIZE, b + 2 * PAGE_SIZE));
        assert!(map.find(a + PAGE_SIZE).is_none());
        assert!(map.find(a).is_some());
        assert!(map.find(a + 3 * PAGE_SIZE).is_some());
        assert!(map.find(b).is_some());
        assert!(map.find(b + 2 * PAGE_SIZE).is_some());
        let moved = map.find(b + PAGE_SIZE).unwrap();
        assert_eq!(moved.backing, Backing::File(FileMapping { offset: 4 * PAGE_SIZE, ..file }));
        assert!(moved.flags.contains(VmaFlags::LOCKED));
        assert_eq!(map.locked_bytes(), 3 * PAGE_SIZE);
        let source = *moved;
        map.remap_in_place(source.start, 0, b + 8 * PAGE_SIZE, PAGE_SIZE, StackBounds::EMPTY).unwrap();
        assert_eq!(map.find(source.start), Some(&source));
        assert_eq!(map.find(b + 8 * PAGE_SIZE).unwrap().backing, source.backing);
        let before = map.clone();
        assert_eq!(
            map.remap_in_place(source.start + 4 * PAGE_SIZE, PAGE_SIZE, b, PAGE_SIZE, StackBounds::EMPTY),
            Err(VmError::InvalidRange)
        );
        assert_eq!(map, before);
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;

    #[test]
    fn holes_at_start_and_middle_leave_flags_unchanged() {
        for hole in [0, PAGE_SIZE] {
            let mut map = VmaMap::new();
            map.map_anon(MapPlace::Fixed(USER_MIN), 3 * PAGE_SIZE, Prot::READ).unwrap();
            map.unmap(USER_MIN + hole, PAGE_SIZE).unwrap();
            let before = map.clone();
            assert!(!map.covers(USER_MIN, USER_MIN + 3 * PAGE_SIZE));
            assert_eq!(map.set_flag(USER_MIN, 3 * PAGE_SIZE, VmaFlags::LOCKED, true), Err(VmError::NoMem));
            assert_eq!(map, before);
        }
    }

    #[test]
    fn shared_identity_and_offsets_control_merging_and_aliases() {
        let mut map = VmaMap::new();
        let a = USER_MIN;
        let first = Backing::SharedAnon { object_id: 1, offset: 0 };
        let second = Backing::SharedAnon { object_id: 2, offset: 0 };
        let left = Vma {
            start: a,
            end: a + PAGE_SIZE,
            prot: Prot::READ,
            backing: first,
            flags: VmaFlags::NONE,
            stack: StackRole::None,
        };
        let right =
            Vma { start: a + PAGE_SIZE, end: a + 2 * PAGE_SIZE, backing: second.advance(PAGE_SIZE).unwrap(), ..left };
        assert!(!left.can_merge_with(&right)); // contiguous offsets still need the same object
        map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ, first).unwrap();
        map.map(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::READ, second).unwrap();
        assert_eq!(map.len(), 2);
        map.remap_in_place(a, 0, a + 8 * PAGE_SIZE, 2 * PAGE_SIZE, StackBounds::EMPTY).unwrap();
        assert_eq!(map.find(a + PAGE_SIZE).unwrap().backing, second);
        assert_eq!(map.find(a + 8 * PAGE_SIZE).unwrap().backing, first);
        map.map(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::READ, first).unwrap();
        assert_eq!(map.find(a).unwrap().len(), PAGE_SIZE); // discontiguous offsets
        map.map(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::READ, first.advance(PAGE_SIZE).unwrap()).unwrap();
        assert_eq!(map.find(a).unwrap().len(), 2 * PAGE_SIZE);
        map.remap_in_place(a, 2 * PAGE_SIZE, a, PAGE_SIZE, StackBounds::EMPTY).unwrap();
        map.remap_in_place(a, PAGE_SIZE, a, 2 * PAGE_SIZE, StackBounds::EMPTY).unwrap();
        map.remap_in_place(a, 2 * PAGE_SIZE, a + 16 * PAGE_SIZE, 4 * PAGE_SIZE, StackBounds::EMPTY).unwrap();
        assert_eq!(map.find(a + 16 * PAGE_SIZE).unwrap().backing, first);
    }

    #[test]
    fn remap_validates_live_source_and_offset_overflow_before_mutation() {
        let mut map = VmaMap::new();
        let a = USER_MIN;
        map.map_anon(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ).unwrap();
        map.map_anon(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::WRITE).unwrap();
        let before = map.clone();
        for (start, len) in [(a, 2 * PAGE_SIZE), (a + 3 * PAGE_SIZE, PAGE_SIZE)] {
            assert_eq!(
                map.remap_in_place(start, len, a + 8 * PAGE_SIZE, PAGE_SIZE, StackBounds::EMPTY),
                Err(VmError::InvalidRange)
            );
            assert_eq!(map, before);
        }
        for backing in [
            Backing::File(FileMapping {
                open_id: 0,
                file_id: 1,
                offset: u64::MAX - 2 * PAGE_SIZE + 1,
                shared: true,
                may_write: true,
            }),
            Backing::SharedAnon { object_id: 1, offset: u64::MAX - 2 * PAGE_SIZE + 1 },
        ] {
            map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ, backing).unwrap();
            let before = map.clone();
            assert_eq!(
                map.remap_in_place(a, PAGE_SIZE, a + 8 * PAGE_SIZE, 2 * PAGE_SIZE, StackBounds::EMPTY),
                Err(VmError::InvalidRange)
            );
            assert_eq!(map, before);
        }
    }
}
