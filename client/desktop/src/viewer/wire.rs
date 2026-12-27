//! Bounded RFB 3.8 client for the owner-only local IPC stream.
//! The device agent, not this decoder, performs authorization and physical-NIC
//! DTLS transport. No TCP listener, no relay, no network fallback.
use eframe::egui::{Color32, ColorImage};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use std::io::{self, Read, Write};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

/// Measured application stream bytes, not invented bandwidth/UDP statistics.
#[derive(Default)]
pub struct Counters {
    pub received: AtomicU64,
    pub sent: AtomicU64,
}
pub struct Counted<T> {
    pub inner: T,
    pub counters: Arc<Counters>,
}
impl<T: Read> Read for Counted<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(bytes)?;
        self.counters
            .received
            .fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }
}
impl<T: Write> Write for Counted<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(bytes)?;
        self.counters
            .sent
            .fetch_add(count as u64, Ordering::Relaxed);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub const MAX_PIXELS: usize = 16_777_216;
pub const MAX_CLIPBOARD: usize = 262_144;
pub const EXT_CLIP: i32 = 0xc0a1e5ceu32 as i32;
const TEXT: u32 = 1;
const CAPS: u32 = 1 << 24;
const REQUEST: u32 = 1 << 25;
const NOTIFY: u32 = 1 << 27;
const PROVIDE: u32 = 1 << 28;
const PIXEL: [u8; 16] = [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "远控画面格式不兼容")
}
fn exact<const N: usize>(stream: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn word(stream: &mut impl Read) -> io::Result<u16> {
    Ok(u16::from_be_bytes(exact(stream)?))
}
fn integer(stream: &mut impl Read) -> io::Result<u32> {
    Ok(u32::from_be_bytes(exact(stream)?))
}
fn dimensions(width: u16, height: u16) -> io::Result<usize> {
    let count = usize::from(width) * usize::from(height);
    if count == 0 || count > MAX_PIXELS {
        return Err(invalid());
    }
    Ok(count)
}
pub struct TilePatch {
    pub pos: [usize; 2],
    pub image: ColorImage,
}

pub struct Frame {
    pub image: ColorImage,
    pub dirty_tiles: Vec<TilePatch>,
    pub resized: bool,
    pub cursor: Option<(ColorImage, [u16; 2])>,
    pub cursor_pos: Option<[u16; 2]>,
    pub sequence: u64,
    pub image_changed: bool,
}
impl Frame {
    pub fn new(width: u16, height: u16) -> io::Result<Self> {
        dimensions(width, height)?;
        Ok(Self {
            image: ColorImage::filled([usize::from(width), usize::from(height)], Color32::BLACK),
            dirty_tiles: Vec::new(),
            resized: true,
            cursor: None,
            cursor_pos: None,
            sequence: 0,
            image_changed: true,
        })
    }
}
pub enum ServerMessage {
    Updated,
    Clipboard(String),
    ClipboardAvailable,
    Bell,
}
pub fn handshake(stream: &mut (impl Read + Write)) -> io::Result<Frame> {
    if exact::<12>(stream)? != *b"RFB 003.008\n" {
        return Err(invalid());
    }
    stream.write_all(b"RFB 003.008\n")?;
    let count = usize::from(exact::<1>(stream)?[0]);
    if count == 0 || count > 32 {
        return Err(invalid());
    }
    let mut choices = vec![0; count];
    stream.read_exact(&mut choices)?;
    if !choices.contains(&1) {
        return Err(invalid());
    }
    stream.write_all(&[1])?;
    if integer(stream)? != 0 {
        return Err(invalid());
    }
    stream.write_all(&[1])?;
    let width = word(stream)?;
    let height = word(stream)?;
    let pixel = exact::<16>(stream)?;
    let name_length = integer(stream)?;
    if name_length > 4096 {
        return Err(invalid());
    }
    let mut name = vec![0; name_length as usize];
    stream.read_exact(&mut name)?;
    // Explicit format makes raw decoding deterministic, independent of host.
    let mut format = vec![0, 0, 0, 0];
    format.extend(PIXEL);
    stream.write_all(&format)?;
    if pixel[0] != 32 && pixel[0] != 16 {
        return Err(invalid());
    }
    stream.write_all(&encodings(7))?;
    stream.write_all(&update(width, height, false))?;
    Frame::new(width, height)
}
pub fn encodings(quality: u8) -> Vec<u8> {
    let values = [
        7i32,
        0,
        -239,
        -225,
        -223,
        EXT_CLIP,
        -32 + i32::from(quality.min(9)),
    ];
    let mut bytes = vec![2, 0];
    bytes.extend((values.len() as u16).to_be_bytes());
    for value in values {
        bytes.extend(value.to_be_bytes());
    }
    bytes
}
pub fn update(width: u16, height: u16, incremental: bool) -> Vec<u8> {
    let mut bytes = vec![3, u8::from(incremental), 0, 0, 0, 0];
    bytes.extend(width.to_be_bytes());
    bytes.extend(height.to_be_bytes());
    bytes
}
pub fn key(symbol: u32, pressed: bool) -> Vec<u8> {
    let mut bytes = vec![4, u8::from(pressed), 0, 0];
    bytes.extend(symbol.to_be_bytes());
    bytes
}
pub fn pointer(position: [u16; 2], mask: u8) -> Vec<u8> {
    let mut bytes = vec![5, mask];
    for value in position {
        bytes.extend(value.to_be_bytes());
    }
    bytes
}
pub fn clip_request() -> Vec<u8> {
    extended(REQUEST | TEXT, &[])
}
fn extended(flags: u32, extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![6, 0, 0, 0];
    bytes.extend((-((4 + extra.len()) as i32)).to_be_bytes());
    bytes.extend(flags.to_be_bytes());
    bytes.extend(extra);
    bytes
}
pub fn clipboard(text: &str) -> io::Result<Vec<u8>> {
    if text.len() > MAX_CLIPBOARD || text.contains('\0') {
        return Err(invalid());
    }
    let mut compressor = ZlibEncoder::new(Vec::new(), Compression::fast());
    compressor.write_all(&((text.len() + 1) as u32).to_be_bytes())?;
    compressor.write_all(text.as_bytes())?;
    compressor.write_all(&[0])?;
    Ok(extended(PROVIDE | TEXT, &compressor.finish()?))
}
fn compact(stream: &mut impl Read) -> io::Result<usize> {
    let first = exact::<1>(stream)?[0];
    let mut length = usize::from(first & 127);
    if first & 128 != 0 {
        let second = exact::<1>(stream)?[0];
        length |= usize::from(second & 127) << 7;
        if second & 128 != 0 {
            length |= usize::from(exact::<1>(stream)?[0]) << 14;
        }
    }
    Ok(length)
}
fn bgra(bytes: &[u8]) -> Vec<Color32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| Color32::from_rgb(p[2], p[1], p[0]))
        .collect()
}
fn decode_jpeg_tile(width: u16, height: u16, bytes: Vec<u8>) -> io::Result<Vec<Color32>> {
    let mut decoder =
        image::ImageReader::with_format(std::io::Cursor::new(bytes), image::ImageFormat::Jpeg);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(u32::from(width));
    limits.max_image_height = Some(u32::from(height));
    limits.max_alloc = Some(32 * 1024 * 1024);
    decoder.limits(limits);
    let image = decoder.decode().map_err(|_| invalid())?.into_rgb8();
    if image.dimensions() != (u32::from(width), u32::from(height)) {
        return Err(invalid());
    }
    Ok(image
        .pixels()
        .map(|p| Color32::from_rgb(p[0], p[1], p[2]))
        .collect())
}

fn apply_tile(frame: &mut Frame, x: u16, y: u16, width: u16, height: u16, pixels: Vec<Color32>) {
    let fw = frame.image.size[0];
    let w = usize::from(width);
    let h = usize::from(height);
    for row in 0..h {
        let start = (usize::from(y) + row) * fw + usize::from(x);
        let source = row * w;
        frame.image.pixels[start..start + w].copy_from_slice(&pixels[source..source + w]);
    }
    frame.dirty_tiles.push(TilePatch {
        pos: [usize::from(x), usize::from(y)],
        image: ColorImage::new([w, h], pixels),
    });
}

fn flush_jpeg_batch(
    frame: &mut Frame,
    batch: &mut Vec<(u16, u16, u16, u16, Vec<u8>)>,
) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let items = std::mem::take(batch);
    if items.len() <= 4 {
        for (x, y, width, height, bytes) in items {
            let pixels = decode_jpeg_tile(width, height, bytes)?;
            apply_tile(frame, x, y, width, height, pixels);
        }
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(2, 8)
        .min(items.len());
    let chunk_size = items.len().div_ceil(workers);
    let mut chunks = Vec::with_capacity(workers);
    let mut iter = items.into_iter();
    loop {
        let chunk: Vec<_> = iter.by_ref().take(chunk_size).collect();
        if chunk.is_empty() {
            break;
        }
        chunks.push(chunk);
    }
    let decoded_chunks: io::Result<Vec<Vec<(u16, u16, u16, u16, Vec<Color32>)>>> =
        std::thread::scope(|scope| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| {
                    scope.spawn(move || -> io::Result<Vec<(u16, u16, u16, u16, Vec<Color32>)>> {
                        let mut out = Vec::with_capacity(chunk.len());
                        for (x, y, width, height, bytes) in chunk {
                            let pixels = decode_jpeg_tile(width, height, bytes)?;
                            out.push((x, y, width, height, pixels));
                        }
                        Ok(out)
                    })
                })
                .collect();
            let mut results = Vec::with_capacity(handles.len());
            for handle in handles {
                results.push(handle.join().map_err(|_| invalid())??);
            }
            Ok(results)
        });
    for chunk in decoded_chunks? {
        for (x, y, width, height, pixels) in chunk {
            apply_tile(frame, x, y, width, height, pixels);
        }
    }
    Ok(())
}

pub fn read_message(stream: &mut impl Read, frame: &mut Frame) -> io::Result<ServerMessage> {
    read_message_with_ack(stream, frame, |_| Ok(()))
}

pub fn read_message_with_ack(
    stream: &mut impl Read,
    frame: &mut Frame,
    mut on_wire_read: impl FnMut([usize; 2]) -> io::Result<()>,
) -> io::Result<ServerMessage> {
    match exact::<1>(stream)?[0] {
        0 => {
            frame.image_changed = false;
            frame.dirty_tiles.clear();
            frame.resized = false;
            exact::<1>(stream)?;
            let count = word(stream)?;
            if count > 8192 {
                return Err(invalid());
            }
            let mut pixels_processed = 0usize;
            let mut jpeg_batch: Vec<(u16, u16, u16, u16, Vec<u8>)> = Vec::new();
            for _ in 0..count {
                let x = word(stream)?;
                let y = word(stream)?;
                let width = word(stream)?;
                let height = word(stream)?;
                let encoding = integer(stream)? as i32;
                if encoding != 7 {
                    flush_jpeg_batch(frame, &mut jpeg_batch)?;
                }
                match encoding {
                    -223 => {
                        let cursor = frame.cursor.take();
                        let pos = frame.cursor_pos;
                        let sequence = frame.sequence;
                        *frame = Frame::new(width, height)?;
                        frame.cursor = cursor;
                        frame.cursor_pos = pos;
                        frame.sequence = sequence;
                        frame.resized = true;
                    }
                    -239 => {
                        if width == 0 || height == 0 {
                            frame.cursor = None;
                            continue;
                        }
                        if width > 256 || height > 256 || x >= width || y >= height {
                            return Err(invalid());
                        }
                        let mut bytes = vec![0; dimensions(width, height)? * 4];
                        stream.read_exact(&mut bytes)?;
                        let stride = usize::from(width).div_ceil(8);
                        let mut mask = vec![0; stride * usize::from(height)];
                        stream.read_exact(&mut mask)?;
                        let mut pixels = bgra(&bytes);
                        for row in 0..usize::from(height) {
                            for column in 0..usize::from(width) {
                                if mask[row * stride + column / 8] & (128 >> (column % 8)) == 0 {
                                    pixels[row * usize::from(width) + column] =
                                        Color32::TRANSPARENT;
                                }
                            }
                        }
                        frame.cursor = Some((
                            ColorImage::new([usize::from(width), usize::from(height)], pixels),
                            [x, y],
                        ));
                    }
                    -225 => {
                        frame.cursor_pos = Some([x, y]);
                    }
                    0 | 7 => {
                        frame.image_changed = true;
                        let size = dimensions(width, height)?;
                        pixels_processed =
                            pixels_processed.checked_add(size).ok_or_else(invalid)?;
                        if pixels_processed > MAX_PIXELS * 2 {
                            return Err(invalid());
                        }
                        let fw = frame.image.size[0];
                        let fh = frame.image.size[1];
                        if usize::from(x) + usize::from(width) > fw
                            || usize::from(y) + usize::from(height) > fh
                        {
                            return Err(invalid());
                        }
                        if encoding == 0 {
                            let mut bytes = vec![0; size * 4];
                            stream.read_exact(&mut bytes)?;
                            let pixels = bgra(&bytes);
                            apply_tile(frame, x, y, width, height, pixels);
                        } else {
                            if exact::<1>(stream)?[0] & 0xf0 != 0x90 {
                                return Err(invalid());
                            }
                            let length = compact(stream)?;
                            if length == 0 || length > 4 * 1024 * 1024 {
                                return Err(invalid());
                            }
                            let mut bytes = vec![0; length];
                            stream.read_exact(&mut bytes)?;
                            jpeg_batch.push((x, y, width, height, bytes));
                        }
                    }
                    _ => return Err(invalid()),
                }
            }
            // Request the next incremental frame as soon as all compressed bytes
            // have left the socket, overlapping remote capture with local CPU
            // JPEG decoding while keeping strictly one frame in flight on wire.
            on_wire_read(frame.image.size)?;
            flush_jpeg_batch(frame, &mut jpeg_batch)?;
            if count != 0 {
                frame.sequence = frame.sequence.wrapping_add(1);
            }
            Ok(ServerMessage::Updated)
        }
        2 => Ok(ServerMessage::Bell),
        3 => {
            exact::<3>(stream)?;
            let length = integer(stream)? as i32;
            let amount = length.checked_abs().ok_or_else(invalid)? as usize;
            if amount > MAX_CLIPBOARD + 4096 {
                return Err(invalid());
            }
            let mut bytes = vec![0; amount];
            stream.read_exact(&mut bytes)?;
            if length >= 0 {
                return Ok(ServerMessage::Clipboard(
                    bytes.into_iter().map(char::from).collect(),
                ));
            }
            if bytes.len() < 4 {
                return Err(invalid());
            }
            let flags = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| invalid())?);
            // Capabilities contain multiple actions by definition. Every other
            // extended message must have exactly one action; never accept a
            // peer's ambiguous notify/provide packet as trusted clipboard data.
            if flags & CAPS != 0 {
                if bytes.len() != 8 || flags & 0xffff != TEXT {
                    return Err(invalid());
                }
                return Ok(ServerMessage::Bell);
            }
            if (flags & 0xff000000).count_ones() != 1 {
                return Err(invalid());
            }
            if flags & NOTIFY != 0 && flags & TEXT != 0 {
                if bytes.len() != 4 {
                    return Err(invalid());
                }
                return Ok(ServerMessage::ClipboardAvailable);
            }
            if flags & PROVIDE != 0 && flags & 0xffff == TEXT {
                let mut decoder = ZlibDecoder::new(&bytes[4..]).take((MAX_CLIPBOARD + 5) as u64);
                let mut value = Vec::new();
                decoder.read_to_end(&mut value)?;
                if value.len() < 5 || value.len() > MAX_CLIPBOARD + 5 {
                    return Err(invalid());
                }
                let size =
                    u32::from_be_bytes(value[..4].try_into().map_err(|_| invalid())?) as usize;
                if size == 0 || size != value.len() - 4 || value.last() != Some(&0) {
                    return Err(invalid());
                }
                let text =
                    String::from_utf8(value[4..value.len() - 1].to_vec()).map_err(|_| invalid())?;
                if text.contains('\0') {
                    return Err(invalid());
                }
                return Ok(ServerMessage::Clipboard(text.replace("\r\n", "\n")));
            }
            Ok(ServerMessage::Bell)
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unbounded_frame_and_clipboard_inputs() {
        assert!(Frame::new(0, 100).is_err());
        assert!(Frame::new(65535, 65535).is_err());
        assert!(clipboard(&"a".repeat(MAX_CLIPBOARD + 1)).is_err());
        let mut frame = Frame::new(10, 10).unwrap();
        let bad = [3, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff];
        assert!(read_message(&mut bad.as_slice(), &mut frame).is_err());
        let mut update = vec![0, 0, 0, 1];
        update.extend([9u16, 9, 2, 2].into_iter().flat_map(u16::to_be_bytes));
        update.extend(0i32.to_be_bytes());
        assert!(read_message(&mut update.as_slice(), &mut frame).is_err());
    }
    #[test]
    fn raw_cursor_resize_and_unicode_clipboard_round_trip() {
        let mut frame = Frame::new(2, 1).unwrap();
        let mut message = vec![0, 0, 0, 1];
        message.extend([0u16, 0, 2, 1].into_iter().flat_map(u16::to_be_bytes));
        message.extend(0i32.to_be_bytes());
        message.extend([1, 2, 3, 0, 4, 5, 6, 0]);
        assert!(matches!(
            read_message(&mut message.as_slice(), &mut frame).unwrap(),
            ServerMessage::Updated
        ));
        assert_eq!(frame.image.pixels[0], Color32::from_rgb(3, 2, 1));
        let mut text = clipboard("中文\ntext 🐱").unwrap();
        text[0] = 3;
        assert!(
            matches!(read_message(&mut text.as_slice(),&mut frame).unwrap(),ServerMessage::Clipboard(t) if t=="中文\ntext 🐱")
        );
        let mut cursor = vec![0, 0, 0, 1];
        cursor.extend([0u16, 0, 1, 1].into_iter().flat_map(u16::to_be_bytes));
        cursor.extend((-239i32).to_be_bytes());
        cursor.extend([1, 2, 3, 0, 128]);
        read_message(&mut cursor.as_slice(), &mut frame).unwrap();
        assert!(frame.cursor.is_some());
    }

    #[test]
    fn real_capture_encoder_matches_native_decoder_input_and_utf8_clipboard() {
        use remote_link_capture::{rfb::Session, Cursor, Desktop, Rect, Result};
        use std::{cell::RefCell, rc::Rc};
        #[derive(Default)]
        struct Input {
            keys: Vec<(bool, u32)>,
            pointers: Vec<(u8, u16, u16)>,
            clipboard: String,
            changed: Option<String>,
        }
        struct Screen(Rc<RefCell<Input>>);
        impl Desktop for Screen {
            fn dimensions(&mut self) -> Result<(u16, u16)> {
                Ok((320, 200))
            }
            fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
                Ok([20, 80, 180, 0].repeat(rect.validate(320, 200)?))
            }
            fn key(&mut self, down: bool, key: u32) -> Result<()> {
                self.0.borrow_mut().keys.push((down, key));
                Ok(())
            }
            fn pointer(&mut self, mask: u8, x: u16, y: u16) -> Result<()> {
                self.0.borrow_mut().pointers.push((mask, x, y));
                Ok(())
            }
            fn set_clipboard(&mut self, text: String) -> Result<()> {
                self.0.borrow_mut().clipboard = text;
                Ok(())
            }
            fn clipboard_changed(&mut self) -> Result<Option<String>> {
                Ok(self.0.borrow_mut().changed.take())
            }
            fn cursor(&mut self) -> Result<Option<Cursor>> {
                Ok(Some(Cursor {
                    serial: 1,
                    x: 40,
                    y: 60,
                    hot_x: 0,
                    hot_y: 0,
                    width: 1,
                    height: 1,
                    bgra: vec![1, 2, 3, 0],
                    mask: vec![128],
                }))
            }
        }
        let input = Rc::new(RefCell::new(Input::default()));
        let mut capture = Session::new(Screen(input.clone()), (320, 200)).unwrap();
        let mut frame = Frame::new(320, 200).unwrap();
        capture.handle(&encodings(7)).unwrap();
        read_message(&mut capture.output.as_slice(), &mut frame).unwrap();
        capture.output.clear();
        capture.handle(&update(320, 200, false)).unwrap();
        capture.tick().unwrap();
        assert!(
            capture.output.len() < 320 * 200 * 4 / 4,
            "real JPEG compression"
        );
        assert!(matches!(
            read_message(&mut capture.output.as_slice(), &mut frame).unwrap(),
            ServerMessage::Updated
        ));
        let pixel = frame.image.pixels[100];
        assert!(
            pixel.r().abs_diff(180) < 4 && pixel.g().abs_diff(80) < 4 && pixel.b().abs_diff(20) < 4
        );
        assert_eq!(frame.cursor_pos, Some([40, 60]));
        assert_eq!(
            frame.cursor.as_ref().unwrap().0.pixels[0],
            Color32::from_rgb(3, 2, 1)
        );
        capture.handle(&key(0xffe3, true)).unwrap();
        capture.handle(&key(0xffe3, false)).unwrap();
        capture.handle(&pointer([34, 56], 1)).unwrap();
        capture.handle(&pointer([34, 56], 0)).unwrap();
        capture
            .handle(&clipboard("中文 🐱\n本地到远端").unwrap())
            .unwrap();
        assert_eq!(input.borrow().clipboard, "中文 🐱\n本地到远端");
        assert_eq!(input.borrow().keys, [(true, 0xffe3), (false, 0xffe3)]);
        assert_eq!(input.borrow().pointers, [(1, 34, 56), (0, 34, 56)]);
        capture.output.clear();
        input.borrow_mut().changed = Some("远端到本地\n剪贴板 🐱".into());
        capture.tick().unwrap();
        assert!(matches!(
            read_message(&mut capture.output.as_slice(), &mut frame).unwrap(),
            ServerMessage::ClipboardAvailable
        ));
        capture.output.clear();
        capture.handle(&clip_request()).unwrap();
        assert!(
            matches!(read_message(&mut capture.output.as_slice(), &mut frame).unwrap(), ServerMessage::Clipboard(text) if text == "远端到本地\n剪贴板 🐱")
        );
    }

    #[test]
    fn clipboard_rejects_ambiguous_actions_and_embedded_nuls() {
        let mut frame = Frame::new(2, 1).unwrap();
        let mut packet = extended(PROVIDE | NOTIFY | TEXT, &[]);
        packet[0] = 3;
        assert!(read_message(&mut packet.as_slice(), &mut frame).is_err());
        assert!(clipboard("hidden\0text").is_err());
    }

    #[test]
    fn idle_and_cursor_only_updates_never_require_a_desktop_texture_upload() {
        let mut frame = Frame::new(320, 200).unwrap();
        let pixels = frame.image.pixels.clone();
        let idle = [0u8; 4];
        assert!(matches!(
            read_message(&mut idle.as_slice(), &mut frame).unwrap(),
            ServerMessage::Updated
        ));
        assert_eq!(frame.sequence, 0);
        assert!(!frame.image_changed);
        let mut cursor = vec![0, 0, 0, 1];
        for word in [100u16, 110, 0, 0] {
            cursor.extend(word.to_be_bytes());
        }
        cursor.extend((-225i32).to_be_bytes());
        read_message(&mut cursor.as_slice(), &mut frame).unwrap();
        assert_eq!(frame.sequence, 1);
        assert_eq!(frame.cursor_pos, Some([100, 110]));
        assert!(!frame.image_changed);
        assert_eq!(frame.image.pixels, pixels);
        read_message(&mut idle.as_slice(), &mut frame).unwrap();
        assert_eq!(frame.sequence, 1);
    }
}
