use std::io;

#[cfg(any(target_os = "linux", test))]
mod input;
pub mod rfb;
#[cfg(target_os = "linux")]
pub mod x11;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub const MAX_PIXELS: usize = 16 * 1024 * 1024;
pub const MAX_CLIPBOARD: usize = 262_144;

pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Debug)]
struct OperationError {
    operation: &'static str,
    error: Box<dyn std::error::Error + Send + Sync>,
}
impl std::fmt::Display for OperationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.operation)
    }
}
impl std::error::Error for OperationError {}

pub fn operation_error(
    operation: &'static str,
    error: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(OperationError { operation, error })
}

/// Fixed diagnostic categories only: never log clipboard, frame data, X11
/// request contents or peer-provided strings when an individual session ends.
pub fn session_error(error: &(dyn std::error::Error + Send + Sync + 'static)) -> String {
    if let Some(error) = error.downcast_ref::<OperationError>() {
        return format!(
            "{}:{}",
            error.operation,
            session_error(error.error.as_ref())
        );
    }
    if error.is::<image::ImageError>() {
        return "image_encoding_error".into();
    }
    if error.is::<std::str::Utf8Error>() {
        return "invalid_clipboard_utf8".into();
    }
    #[cfg(target_os = "linux")]
    if let Some(error) = error.downcast_ref::<x11rb::errors::ReplyOrIdError>() {
        return match error {
            x11rb::errors::ReplyOrIdError::X11Error(error) => format!(
                "x11_error_{}_request_{}_{}",
                error.error_code, error.major_opcode, error.minor_opcode
            ),
            x11rb::errors::ReplyOrIdError::ConnectionError(_) => "x11_connection_error".into(),
            x11rb::errors::ReplyOrIdError::IdsExhausted => "x11_ids_exhausted".into(),
        };
    }
    #[cfg(target_os = "linux")]
    if let Some(error) = error.downcast_ref::<x11rb::errors::ReplyError>() {
        return match error {
            x11rb::errors::ReplyError::X11Error(error) => format!(
                "x11_error_{}_request_{}_{}",
                error.error_code, error.major_opcode, error.minor_opcode
            ),
            x11rb::errors::ReplyError::ConnectionError(_) => "x11_connection_error".into(),
        };
    }
    #[cfg(target_os = "linux")]
    if error.is::<x11rb::errors::ConnectionError>() {
        return "x11_connection_error".into();
    }
    if let Some(error) = error.downcast_ref::<io::Error>() {
        return match error.to_string().as_str() {
            "unsupported RFB message" => "unsupported_rfb_message",
            "overlapping update requests" => "overlapping_update_requests",
            "unsupported clipboard action" => "unsupported_clipboard_action",
            "unnegotiated extended clipboard" => "unnegotiated_extended_clipboard",
            "unsupported RFB pixel format" => "unsupported_pixel_format",
            "invalid RFB colour mask" => "invalid_colour_mask",
            "capture rectangle outside display bounds" => "invalid_capture_rectangle",
            "stalled desktop peer" => "stalled_desktop_peer",
            "desktop input backlog limit" => "desktop_input_backlog_limit",
            "invalid X11 cursor image" => "invalid_x11_cursor_image",
            "invalid X11 cursor hotspot" => "invalid_x11_cursor_hotspot",
            _ => "desktop_io_error",
        }
        .into();
    }
    "desktop_backend_error".into()
}

// Adapted from RustDesk's would_block_if_equal. See ../NOTICE and LICENSE.
pub fn would_block_if_equal(old: &mut Vec<u8>, bytes: &[u8]) -> io::Result<()> {
    if bytes == &old[..] {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    old.resize(bytes.len(), 0);
    old.copy_from_slice(bytes);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl Rect {
    pub fn validate(self, width: u16, height: u16) -> io::Result<usize> {
        let pixels = usize::from(self.width) * usize::from(self.height);
        if self.width == 0
            || self.height == 0
            || pixels > MAX_PIXELS
            || u32::from(self.x) + u32::from(self.width) > u32::from(width)
            || u32::from(self.y) + u32::from(self.height) > u32::from(height)
        {
            return Err(invalid("capture rectangle outside display bounds"));
        }
        Ok(pixels)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirtyRegion {
    /// No pixel changes since the previous capture.
    Unchanged,
    /// Only this sub-rectangle (contained within the requested rect) changed.
    Region(Rect),
    /// Dirty bounds are unknown or a full refresh is required.
    Full,
}

pub trait Desktop {
    fn dimensions(&mut self) -> Result<(u16, u16)>;
    fn capture(&mut self, rect: Rect) -> Result<Vec<u8>>;
    fn key(&mut self, down: bool, keysym: u32) -> Result<()>;
    fn pointer(&mut self, mask: u8, x: u16, y: u16) -> Result<()>;
    fn set_clipboard(&mut self, text: String) -> Result<()>;
    fn clipboard_changed(&mut self) -> Result<Option<String>>;
    fn cursor(&mut self) -> Result<Option<Cursor>> {
        Ok(None)
    }
    /// A local pixel-change hint, not a liveness or authorization decision.
    /// Unsupported backends keep capturing normally. Call only when a complete
    /// previous frame exists; cursor/input/clipboard polling stays independent.
    fn frame_changed(&mut self) -> Result<bool> {
        Ok(true)
    }
    /// Optional dirty-region hint for incremental captures. Backends that only
    /// implement `frame_changed` retain full-or-unchanged capture behavior.
    fn dirty_region(&mut self, _rect: Rect) -> Result<DirtyRegion> {
        Ok(if self.frame_changed()? {
            DirtyRegion::Full
        } else {
            DirtyRegion::Unchanged
        })
    }
    /// An independent, local-only capture connection. Expensive pixel reads
    /// and encoding must not keep a pressed key down in the input loop.
    /// Backends without concurrency retain the synchronous test path.
    fn frame_source(&self) -> Result<Option<Box<dyn Desktop + Send>>> {
        Ok(None)
    }
}

#[derive(Clone)]
pub struct Cursor {
    pub serial: u32,
    pub x: u16,
    pub y: u16,
    pub hot_x: u16,
    pub hot_y: u16,
    pub width: u16,
    pub height: u16,
    pub bgra: Vec<u8>,
    pub mask: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_errors_cannot_emit_peer_or_clipboard_content() {
        assert_eq!(
            session_error(&invalid("unsupported RFB message")),
            "unsupported_rfb_message"
        );
        let peer_error = io::Error::other("synthetic secret or remote packet contents");
        assert_eq!(session_error(&peer_error), "desktop_io_error");
    }

    #[test]
    fn unchanged_frames_back_off_and_geometry_changes_reset() {
        let mut old = Vec::new();
        would_block_if_equal(&mut old, &[1, 2, 3]).unwrap();
        assert_eq!(
            would_block_if_equal(&mut old, &[1, 2, 3])
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        would_block_if_equal(&mut old, &[1, 2]).unwrap();
        assert_eq!(old, [1, 2]);
    }

    #[test]
    fn rectangles_cannot_overflow_or_escape_requested_display() {
        let rect = Rect {
            x: 120,
            y: 120,
            width: 40,
            height: 40,
        };
        assert_eq!(rect.validate(800, 600).unwrap(), 1600);
        assert!(Rect {
            x: u16::MAX,
            ..rect
        }
        .validate(800, 600)
        .is_err());
        assert!(Rect { width: 0, ..rect }.validate(800, 600).is_err());
    }
}
