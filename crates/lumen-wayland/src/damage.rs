//! Surface-clipped damage with bounded storage and conservative overflow merging.
use alloc::vec::Vec;
/// Rectangles retained before collapse, matching ARCHITECTURE §11 W1 and desktop damage.
pub const MAX_RECTS: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}
impl Rect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self { x, y, width, height }
    }
    pub fn is_empty(self) -> bool {
        self.width <= 0 || self.height <= 0
    }
    /// Intersect with [0,width) x [0,height). Widen before adding signed values.
    pub fn clip(self, size: (i32, i32)) -> Self {
        if self.is_empty() || size.0 <= 0 || size.1 <= 0 {
            return Self::default();
        }
        let x = self.x.max(0);
        let y = self.y.max(0);
        let right = (i64::from(self.x) + i64::from(self.width)).min(i64::from(size.0));
        let bottom = (i64::from(self.y) + i64::from(self.height)).min(i64::from(size.1));
        if right <= i64::from(x) || bottom <= i64::from(y) {
            return Self::default();
        }
        Self::new(x, y, (right - i64::from(x)) as i32, (bottom - i64::from(y)) as i32)
    }
    // Both operands have already been clipped to the same positive i32 extent.
    fn union(self, other: Self) -> Self {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let right = (self.x + self.width).max(other.x + other.width);
        let bottom = (self.y + self.height).max(other.y + other.height);
        Self::new(x, y, right - x, bottom - y)
    }
}

/// At most 32 rectangles; the 33rd collapses them to a bounding box. Once
/// collapsed, subsequent additions extend that box until clear. Every stored
/// rectangle is clipped before it can be handed to a pixel-copy routine.
#[derive(Debug)]
pub struct Region {
    size: (i32, i32),
    rects: Vec<Rect>,
    collapsed: bool,
}
impl Region {
    pub fn new(size: (i32, i32)) -> Self {
        Self { size, rects: Vec::with_capacity(MAX_RECTS), collapsed: false }
    }
    pub fn rectangles(&self) -> &[Rect] {
        &self.rects
    }
    pub fn clear(&mut self) {
        self.rects.clear();
        self.collapsed = false;
    }
    pub fn add(&mut self, rect: Rect) {
        let rect = rect.clip(self.size);
        if rect.is_empty() {
            return;
        }
        if self.collapsed {
            self.rects[0] = self.rects[0].union(rect);
        } else if self.rects.len() < MAX_RECTS {
            self.rects.push(rect);
        } else {
            let bounds = self.rects.iter().copied().fold(rect, Rect::union);
            self.rects.clear();
            self.rects.push(bounds);
            self.collapsed = true;
        }
    }
}
