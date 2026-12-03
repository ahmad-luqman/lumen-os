//! Allocation-free OOM badness ordering, after the kernel filters ineligible tasks.

/// A process's resident footprint and monotonic creation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub pid: u32,
    pub order: u64,
    pub rss: u64,
    pub tables: u64,
}

/// Pick the largest RSS plus page-table footprint; ties favor the newest task.
/// Zero-footprint candidates cannot free memory and are ignored. No allocation.
pub fn choose_victim(candidates: impl Iterator<Item = Candidate>) -> Option<u32> {
    candidates
        .filter(|c| c.rss != 0 || c.tables != 0)
        .max_by_key(|c| (u128::from(c.rss) + u128::from(c.tables), c.order))
        .map(|c| c.pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn largest_footprint_includes_tables() {
        let a = Candidate { pid: 2, order: 10, rss: 100, tables: 1 };
        let b = Candidate { pid: 3, order: 9, rss: 90, tables: 12 };
        for candidates in [[a, b], [b, a]] {
            assert_eq!(choose_victim(candidates.into_iter()), Some(3));
        }
        let huge = Candidate { rss: u64::MAX, tables: 2, ..a };
        assert_eq!(choose_victim([huge, b].into_iter()), Some(2));
    }

    #[test]
    fn ties_follow_creation_order_not_pid_or_iteration() {
        let older = Candidate { pid: 30000, order: 8, rss: 4, tables: 2 };
        let newer = Candidate { pid: 2, order: 9, rss: 3, tables: 3 };
        for candidates in [[older, newer], [newer, older]] {
            assert_eq!(choose_victim(candidates.into_iter()), Some(2));
        }
    }

    #[test]
    fn no_nonzero_candidate() {
        assert_eq!(choose_victim(core::iter::empty()), None);
        let empty = Candidate { pid: 2, order: 10, rss: 0, tables: 0 };
        assert_eq!(choose_victim([empty].into_iter()), None);
        assert_eq!(choose_victim([empty, Candidate { tables: 1, ..empty }].into_iter()), Some(2));
    }
}
