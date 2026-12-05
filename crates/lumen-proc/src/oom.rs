//! Allocation-free OOM badness ordering, including process eligibility.

/// A process's resident footprint and monotonic creation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub pid: u32,
    pub order: u64,
    pub rss: u64,
    pub tables: u64,
    pub init: bool,
    pub zombie: bool,
    pub vfork_sharing: bool,
}

/// Pick the largest RSS plus page-table footprint; ties favor the newest task.
/// Zero-footprint candidates cannot free memory and are ignored. No allocation.
pub fn choose_victim(candidates: impl Iterator<Item = Candidate>) -> Option<u32> {
    candidates
        .filter(|c| !c.init && !c.zombie && !c.vfork_sharing && (c.rss != 0 || c.tables != 0))
        .max_by_key(|c| (u128::from(c.rss) + u128::from(c.tables), c.order))
        .map(|c| c.pid)
}

/// Apply the memory-budget boundary before the unchanged badness ordering.
/// `None` is global OOM and may select any eligible address space.
pub fn choose_victim_in_scope<'a, T: 'a>(
    scope: Option<&alloc::sync::Arc<T>>,
    candidates: impl Iterator<Item = (Candidate, Option<&'a alloc::sync::Arc<T>>)>,
) -> Option<u32> {
    choose_victim(
        candidates
            .filter(|(_, budget)| {
                scope.is_none_or(|scope| budget.is_some_and(|budget| alloc::sync::Arc::ptr_eq(scope, budget)))
            })
            .map(|(candidate, _)| candidate),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_scope_excludes_larger_outsiders_and_keeps_tie_order() {
        let a = Candidate { pid: 2, order: 1, rss: 10, tables: 2, init: false, zombie: false, vfork_sharing: false };
        let b = Candidate { pid: 3, order: 2, rss: 9, tables: 3, ..a };
        let outside = Candidate { pid: 4, order: 3, rss: 1000, ..a };
        let other = Candidate { pid: 5, order: 4, rss: 2000, ..a };
        let one = alloc::sync::Arc::new(7);
        let two = alloc::sync::Arc::new(7); // Equal diagnostic ids never confer membership.
        let missing = alloc::sync::Arc::new(9);
        let candidates = [(a, Some(&one)), (b, Some(&one)), (outside, None), (other, Some(&two))];
        for reversed in [false, true] {
            let mut c = candidates;
            if reversed {
                c.reverse();
            }
            assert_eq!(choose_victim_in_scope(Some(&one), c.into_iter()), Some(3));
            assert_eq!(choose_victim_in_scope(Some(&two), c.into_iter()), Some(5));
            assert_eq!(choose_victim_in_scope(Some(&missing), c.into_iter()), None);
            assert_eq!(choose_victim_in_scope(None, c.into_iter()), Some(5));
        }
    }

    #[test]
    fn largest_footprint_includes_tables() {
        let a = Candidate { pid: 2, order: 10, rss: 100, tables: 1, init: false, zombie: false, vfork_sharing: false };
        let b = Candidate { pid: 3, order: 9, rss: 90, tables: 12, ..a };
        for candidates in [[a, b], [b, a]] {
            assert_eq!(choose_victim(candidates.into_iter()), Some(3));
        }
        let huge = Candidate { rss: u64::MAX, tables: 2, ..a };
        assert_eq!(choose_victim([huge, b].into_iter()), Some(2));
        let smaller_newer = Candidate { pid: 4, rss: u64::MAX, tables: 1, order: huge.order + 1, ..huge };
        assert_eq!(choose_victim([huge, smaller_newer].into_iter()), Some(2));
    }

    #[test]
    fn ties_follow_creation_order_not_pid_or_iteration() {
        let older =
            Candidate { pid: 30000, order: 8, rss: 4, tables: 2, init: false, zombie: false, vfork_sharing: false };
        let newer = Candidate { pid: 2, order: 9, rss: 3, tables: 3, ..older };
        for candidates in [[older, newer], [newer, older]] {
            assert_eq!(choose_victim(candidates.into_iter()), Some(2));
        }
    }

    #[test]
    fn no_nonzero_candidate() {
        assert_eq!(choose_victim(core::iter::empty()), None);
        let empty =
            Candidate { pid: 2, order: 10, rss: 0, tables: 0, init: false, zombie: false, vfork_sharing: false };
        assert_eq!(choose_victim([empty].into_iter()), None);
        assert_eq!(choose_victim([empty, Candidate { tables: 1, ..empty }].into_iter()), Some(2));
    }
    #[test]
    fn ineligible_candidates_cannot_win() {
        let eligible =
            Candidate { pid: 2, order: 1, rss: 1, tables: 0, init: false, zombie: false, vfork_sharing: false };
        let excluded_vfork = Candidate { pid: 3, order: 2, vfork_sharing: true, ..eligible };
        for excluded in [Candidate { init: true, ..eligible }, Candidate { zombie: true, ..eligible }, excluded_vfork] {
            let excluded = Candidate { pid: 3, order: 99, rss: 100, ..excluded };
            assert_eq!(choose_victim([excluded].into_iter()), None);
            assert_eq!(choose_victim([eligible, excluded].into_iter()), Some(2));
        }
        // Once its parent no longer shares the space, a vfork child is eligible.
        assert_eq!(
            choose_victim([eligible, Candidate { vfork_sharing: false, ..excluded_vfork }].into_iter()),
            Some(3)
        );
    }
}
