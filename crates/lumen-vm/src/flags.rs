//! VMA inheritance and memory-lock accounting.

use super::*;

/// Attributes preserved by VMA splits and remapping.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmaFlags(u8);

impl VmaFlags {
    pub const NONE: Self = Self(0);
    pub const DONTFORK: Self = Self(1);
    pub const LOCKED: Self = Self(2);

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
    /// Looks up the live source and validates single-VMA coverage and offsets
    /// before mutation. The caller retires replaced PTEs.
    pub fn remap_to(&mut self, old_start: u64, old_len: u64, dest: u64, new_len: u64) -> Result<Vec<Vma>, VmError> {
        let mapped = self.validate_remap(old_start, old_len, dest, new_len)?;
        let end = mapped.end;
        if old_len != 0 {
            self.unmap(old_start, old_len)?;
        }
        let replaced = self.unmap_range_unchecked(dest, end);
        self.insert_and_merge(mapped);
        Ok(replaced)
    }
    /// Validate a remap without cloning or mutating the VMA tree.
    pub fn validate_remap(&self, old_start: u64, old_len: u64, dest: u64, new_len: u64) -> Result<Vma, VmError> {
        validate_user_range(dest, new_len)?;
        let source = *self.find(old_start).ok_or(VmError::InvalidRange)?;
        let delta = old_start.checked_sub(source.start).ok_or(VmError::InvalidRange)?;
        if old_start >= source.end || old_start.checked_add(old_len).is_none_or(|end| end > source.end) {
            return Err(VmError::InvalidRange);
        }
        let backing = source.backing.advance(delta).ok_or(VmError::InvalidRange)?;
        if let Some(offset) = backing.offset() {
            offset.checked_add(new_len).ok_or(VmError::InvalidRange)?;
        }
        Ok(Vma {
            start: dest,
            end: dest + new_len,
            prot: source.prot,
            backing,
            flags: source.flags,
            is_stack: source.is_stack,
        })
    }
    /// Commit a validated remap without cloning the tree or allocating range lists.
    /// B-tree node insertion still uses the allocator's infallible API.
    pub fn remap_in_place(&mut self, old: u64, old_len: u64, dest: u64, new_len: u64) -> Result<(), VmError> {
        let mapped = self.validate_remap(old, old_len, dest, new_len)?;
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
    /// all other attributes. A hole leaves the map unchanged.
    pub fn set_flag(&mut self, start: u64, len: u64, flag: VmaFlags, enabled: bool) -> Result<(), VmError> {
        if len == 0 {
            return Ok(());
        }
        let end = validate_user_range(start, align_up_page(len).ok_or(VmError::InvalidRange)?)?;
        if !self.covers(start, end) {
            return Err(VmError::NoMem);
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
        map.map_stack(a, 3 * p, Prot::READ).unwrap();
        map.set_flag(a + p, p, VmaFlags::LOCKED, true).unwrap();
        assert_eq!(map.iter().count(), 3);
        assert!(map.iter().all(|v| v.is_stack));
        let middle = *map.find(a + p).unwrap();
        assert!(middle.flags.contains(VmaFlags::LOCKED));
        let ordinary = Vma { is_stack: false, ..*map.find(a + 2 * p).unwrap() };
        assert!(!map.find(a).unwrap().can_merge_with(&Vma { start: a + p, end: a + 2 * p, ..ordinary }));
        map.remap_to(a + p, p, USER_MIN, p).unwrap();
        let moved = map.find(USER_MIN).unwrap();
        assert!(moved.is_stack && moved.flags.contains(VmaFlags::LOCKED));
        let child = map.fork_map();
        assert!(child.find(USER_MIN).unwrap().is_stack);
        assert!(!child.find(USER_MIN).unwrap().flags.contains(VmaFlags::LOCKED));
        assert!(map.find(USER_MIN).unwrap().flags.contains(VmaFlags::LOCKED));
    }

    #[test]
    fn flags_split_preserve_offsets_and_fork_clears_locks() {
        let mut map = VmaMap::new();
        let base = USER_MIN;
        let file = FileMapping { file_id: 17, offset: 2 * PAGE_SIZE, shared: true, may_write: true };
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
        let file = FileMapping { file_id: 596, offset: 3 * PAGE_SIZE, shared: true, may_write: true };
        map.map_file(MapPlace::Fixed(a), 4 * PAGE_SIZE, Prot::READ, file).unwrap();
        map.set_flag(a, 4 * PAGE_SIZE, VmaFlags::LOCKED, true).unwrap();
        map.map_fixed_noreplace(b, 4 * PAGE_SIZE, Prot::READ).unwrap();
        let removed = map.remap_to(a + PAGE_SIZE, 2 * PAGE_SIZE, b + PAGE_SIZE, PAGE_SIZE).unwrap();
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
        map.remap_in_place(source.start, 0, b + 8 * PAGE_SIZE, PAGE_SIZE).unwrap();
        assert_eq!(map.find(source.start), Some(&source));
        assert_eq!(map.find(b + 8 * PAGE_SIZE).unwrap().backing, source.backing);
        let before = map.clone();
        assert_eq!(
            map.remap_in_place(source.start + 4 * PAGE_SIZE, PAGE_SIZE, b, PAGE_SIZE),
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
            is_stack: false,
        };
        let right =
            Vma { start: a + PAGE_SIZE, end: a + 2 * PAGE_SIZE, backing: second.advance(PAGE_SIZE).unwrap(), ..left };
        assert!(!left.can_merge_with(&right)); // contiguous offsets still need the same object
        map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ, first).unwrap();
        map.map(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::READ, second).unwrap();
        assert_eq!(map.len(), 2);
        map.remap_in_place(a, 0, a + 8 * PAGE_SIZE, 2 * PAGE_SIZE).unwrap();
        assert_eq!(map.find(a + PAGE_SIZE).unwrap().backing, second);
        assert_eq!(map.find(a + 8 * PAGE_SIZE).unwrap().backing, first);
        map.map(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::READ, first).unwrap();
        assert_eq!(map.find(a).unwrap().len(), PAGE_SIZE); // discontiguous offsets
        map.map(MapPlace::Fixed(a + PAGE_SIZE), PAGE_SIZE, Prot::READ, first.advance(PAGE_SIZE).unwrap()).unwrap();
        assert_eq!(map.find(a).unwrap().len(), 2 * PAGE_SIZE);
        map.remap_in_place(a, 2 * PAGE_SIZE, a, PAGE_SIZE).unwrap();
        map.remap_in_place(a, PAGE_SIZE, a, 2 * PAGE_SIZE).unwrap();
        map.remap_in_place(a, 2 * PAGE_SIZE, a + 16 * PAGE_SIZE, 4 * PAGE_SIZE).unwrap();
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
            assert_eq!(map.remap_in_place(start, len, a + 8 * PAGE_SIZE, PAGE_SIZE), Err(VmError::InvalidRange));
            assert_eq!(map, before);
        }
        for backing in [
            Backing::File(FileMapping {
                file_id: 1,
                offset: u64::MAX - 2 * PAGE_SIZE + 1,
                shared: true,
                may_write: true,
            }),
            Backing::SharedAnon { object_id: 1, offset: u64::MAX - 2 * PAGE_SIZE + 1 },
        ] {
            map.map(MapPlace::Fixed(a), PAGE_SIZE, Prot::READ, backing).unwrap();
            let before = map.clone();
            assert_eq!(map.remap_in_place(a, PAGE_SIZE, a + 8 * PAGE_SIZE, 2 * PAGE_SIZE), Err(VmError::InvalidRange));
            assert_eq!(map, before);
        }
    }
}
