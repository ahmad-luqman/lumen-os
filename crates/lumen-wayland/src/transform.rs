//! Inverse wl_output transforms from buffer damage into surface coordinates.
use crate::{
    ProtocolError,
    damage::Rect,
    tables::{WlOutputTransform, WlSurfaceError},
};
use alloc::format;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransformError {
    Scale(i32),
    Transform(i32),
    Size { scale: i32, size: (i32, i32) },
}
impl TransformError {
    /// Scale/transform texts match weston 14; invalid_size is Lumen's own text.
    pub fn protocol_error(self, surface_id: u32) -> ProtocolError {
        let (code, message) = match self {
            Self::Scale(scale) => (
                WlSurfaceError::InvalidScale as u32,
                format!("buffer scale must be at least one ('{scale}' specified)"),
            ),
            Self::Transform(transform) => (
                WlSurfaceError::InvalidTransform as u32,
                format!("buffer transform must be a valid transform ('{transform}' specified)"),
            ),
            Self::Size { scale, size: (w, h) } => {
                (WlSurfaceError::InvalidSize as u32, format!("buffer size {w}x{h} is not a multiple of scale {scale}"))
            }
        };
        ProtocolError { interface: "wl_surface", object_id: surface_id, code, message }
    }
}

pub fn check_scale(scale: i32) -> Result<(), TransformError> {
    if scale > 0 { Ok(()) } else { Err(TransformError::Scale(scale)) }
}
pub fn check_transform(transform: i32) -> Result<WlOutputTransform, TransformError> {
    WlOutputTransform::from_u32(transform as u32).ok_or(TransformError::Transform(transform))
}
pub fn check_size(scale: i32, size: (i32, i32)) -> Result<(), TransformError> {
    check_scale(scale)?;
    if size.0 <= 0 || size.1 <= 0 || size.0 % scale != 0 || size.1 % scale != 0 {
        Err(TransformError::Size { scale, size })
    } else {
        Ok(())
    }
}

/// Clip to the buffer, apply the inverse transform (as wl_surface.attach
/// specifies), divide by scale and round outwards so no damaged pixel is lost.
/// Rotation swaps the surface dimensions; invalid commit sizes return an error.
pub fn to_surface(
    rect: Rect,
    transform: WlOutputTransform,
    scale: i32,
    buffer_size: (i32, i32),
) -> Result<Rect, TransformError> {
    check_size(scale, buffer_size)?;
    let r = rect.clip(buffer_size);
    if r.is_empty() {
        return Ok(Rect::default());
    }
    let (w, h) = buffer_size;
    let (x2, y2) = (r.x + r.width, r.y + r.height);
    let r = match transform {
        WlOutputTransform::Normal => r,
        WlOutputTransform::Value90 => Rect::new(h - y2, r.x, r.height, r.width),
        WlOutputTransform::Value180 => Rect::new(w - x2, h - y2, r.width, r.height),
        WlOutputTransform::Value270 => Rect::new(r.y, w - x2, r.height, r.width),
        WlOutputTransform::Flipped => Rect::new(w - x2, r.y, r.width, r.height),
        WlOutputTransform::Flipped90 => Rect::new(r.y, r.x, r.height, r.width),
        WlOutputTransform::Flipped180 => Rect::new(r.x, h - y2, r.width, r.height),
        WlOutputTransform::Flipped270 => Rect::new(h - y2, w - x2, r.height, r.width),
    };
    let x = r.x / scale;
    let y = r.y / scale;
    let ceil = |edge: i32| edge / scale + i32::from(edge % scale != 0);
    Ok(Rect::new(x, y, ceil(r.x + r.width) - x, ceil(r.y + r.height) - y))
}
