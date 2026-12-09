//! Validated, immutable ranges in a wl_shm pool; only ARGB8888/XRGB8888.
use crate::{ProtocolError, tables::WlShmError};
use alloc::format;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    Format(u32),
    Stride { width: i32, height: i32, stride: i32 },
}
impl LayoutError {
    /// libwayland posts wl_shm's error enum on the wl_shm_pool resource.
    pub fn protocol_error(self, pool_id: u32) -> ProtocolError {
        let (code, message) = match self {
            Self::Format(format) => (WlShmError::InvalidFormat as u32, format!("invalid format 0x{format:x}")),
            Self::Stride { width, height, stride } => (
                WlShmError::InvalidStride as u32,
                format!("invalid width, height or stride ({width}x{height}, {})", stride as u32),
            ),
        };
        ProtocolError { interface: "wl_shm_pool", object_id: pool_id, code, message }
    }
}

/// All rows, including the final row's padding, lie within the advertised pool.
/// Fields are private so callers cannot bypass new's arithmetic checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferLayout {
    offset: u64,
    width: u32,
    height: u32,
    stride: u32,
    format: u32,
    end: u64,
}
impl BufferLayout {
    pub fn new(
        pool_size: u64,
        offset: i32,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
    ) -> Result<Self, LayoutError> {
        if format > 1 {
            return Err(LayoutError::Format(format));
        }
        let error = LayoutError::Stride { width, height, stride };
        if offset < 0 || width <= 0 || height <= 0 || stride <= 0 {
            return Err(error);
        }
        // Lumen departs (ARCHITECTURE §11 W1): stride must cover width * 4 bytes.
        if width.checked_mul(4).is_none_or(|minimum| stride < minimum) {
            return Err(error);
        }
        // libwayland requires stride * height to fit a signed 32-bit integer.
        let length = stride.checked_mul(height).ok_or(error)? as u64;
        let end = (offset as u64).checked_add(length).ok_or(error)?;
        if end > pool_size {
            return Err(error);
        }
        Ok(Self {
            offset: offset as u64,
            width: width as u32,
            height: height as u32,
            stride: stride as u32,
            format,
            end,
        })
    }
    pub fn offset(self) -> u64 {
        self.offset
    }
    pub fn width(self) -> u32 {
        self.width
    }
    pub fn height(self) -> u32 {
        self.height
    }
    pub fn stride(self) -> u32 {
        self.stride
    }
    pub fn format(self) -> u32 {
        self.format
    }
    pub fn end(self) -> u64 {
        self.end
    }
    /// Offset of a valid pixel row; None when row >= height.
    pub fn row_offset(self, row: u32) -> Option<u64> {
        if row >= self.height {
            return None;
        }
        self.offset.checked_add(u64::from(row).checked_mul(u64::from(self.stride))?)
    }
}
