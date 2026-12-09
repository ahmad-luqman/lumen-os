//! Allocation-free subsurface tree bounds and premultiplied ARGB arithmetic.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeError {
    Cycle,
    Count,
    Depth,
}

/// Validate adding `child -> parent` to a forest of unique child/parent edges.
/// Includes both detached trees; the root is depth zero, with at most four edges.
/// The caller must reject an already-parented child before installing the link.
pub fn check_link(edges: &[(u32, u32)], child: u32, parent: u32) -> Result<(), TreeError> {
    let mut root = parent;
    for _ in 0..=edges.len() {
        if root == child {
            return Err(TreeError::Cycle);
        }
        match edges.iter().find(|e| e.0 == root) {
            Some(&(_, p)) => root = p,
            None => break,
        }
    }
    // No heap growth, even if a malformed forest is supplied.
    let mut todo = [(0, 0); 17];
    todo[0] = (root, 0);
    let (mut used, mut count) = (1, 1);
    while used != 0 {
        used -= 1;
        let (node, depth) = todo[used];
        for &(c, p) in edges.iter().chain(core::iter::once(&(child, parent))) {
            if p != node {
                continue;
            }
            if depth == 4 {
                return Err(TreeError::Depth);
            }
            count += 1;
            if count > 17 {
                return Err(TreeError::Count);
            }
            todo[used] = (c, depth + 1);
            used += 1;
        }
    }
    Ok(())
}

/// Premultiplied ARGB over an opaque RGB destination, rounded to nearest.
/// Invalid channels greater than alpha saturate instead of overflowing.
pub fn over(src: u32, dst: u32) -> u32 {
    let inverse = 255 - (src >> 24);
    let mut pixel = 0;
    for shift in [0, 8, 16] {
        let channel = ((src >> shift) & 255) + ((((dst >> shift) & 255) * inverse + 127) / 255);
        pixel |= channel.min(255) << shift;
    }
    pixel
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn detached_tree_join_checks_count_depth_and_cycles() {
        let mut star: Vec<_> = (2..=16).map(|c| (c, 1)).collect();
        assert_eq!(check_link(&star, 17, 1), Ok(()));
        star.push((17, 1));
        assert_eq!(check_link(&star, 18, 1), Err(TreeError::Count));
        assert_eq!(check_link(&star, 1, 20), Err(TreeError::Count));
        let chain = [(2, 1), (3, 2), (4, 3)];
        assert_eq!(check_link(&chain, 5, 4), Ok(()));
        let chain = [(2, 1), (3, 2), (4, 3), (5, 4)];
        assert_eq!(check_link(&chain, 1, 6), Err(TreeError::Depth));
        assert_eq!(check_link(&chain, 1, 5), Err(TreeError::Cycle));
        assert_eq!(check_link(&[], 1, 1), Err(TreeError::Cycle));
    }

    #[test]
    fn premultiplied_blend_matches_channel_model() {
        for alpha in 0..=255u32 {
            for dst in 0..=255u32 {
                // Independent channel model, for transparent, saturated and partial colour.
                for src in [0, alpha / 2, alpha] {
                    let source = (alpha << 24) | (src * 0x010101);
                    let target = dst * 0x010101;
                    let expected = (src + (dst * (255 - alpha) + 127) / 255) * 0x010101;
                    assert_eq!(over(source, target), expected);
                }
            }
        }
        assert_eq!(over(0x80008000, 0xff0000), 0x7f8000);
        assert_eq!(over(0x80008000, 0xff), 0x00807f);
        assert_eq!(over(0x00ffffff, 0xffffff), 0xffffff);
    }
}
