use crate::{
    invalid, operation_error, would_block_if_equal, Cursor, Desktop, DirtyRegion, Rect, Result,
    MAX_CLIPBOARD, MAX_PIXELS,
};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use image::{codecs::jpeg::JpegEncoder, ExtendedColorType};
use std::{
    io::{self, Read, Write},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const EXTENDED_CLIPBOARD: i32 = 0xc0a1e5ceu32 as i32;
const RICH_CURSOR: i32 = -239;
const POINTER_POS: i32 = -225;
const TEXT: u32 = 1;
const CAPS: u32 = 1 << 24;
const REQUEST: u32 = 1 << 25;
const PEEK: u32 = 1 << 26;
const NOTIFY: u32 = 1 << 27;
const PROVIDE: u32 = 1 << 28;
const MAX_OUTPUT: usize = MAX_PIXELS * 4 + MAX_CLIPBOARD + 65536;
const PIXEL_FORMAT: [u8; 16] = [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];

fn u16be(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
fn u32be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

#[derive(Clone, Copy)]
struct PixelFormat {
    bytes: usize,
    big_endian: bool,
    maximum: [u32; 3],
    shift: [u8; 3],
}

impl PixelFormat {
    fn parse(value: &[u8]) -> io::Result<Self> {
        if value.len() != 16
            || !matches!(value[0], 16 | 32)
            || value[1] > value[0]
            || value[2] > 1
            || value[3] != 1
        {
            return Err(invalid("unsupported RFB pixel format"));
        }
        let maximum = [
            u32::from(u16be(&value[4..])),
            u32::from(u16be(&value[6..])),
            u32::from(u16be(&value[8..])),
        ];
        let shift = [value[10], value[11], value[12]];
        let mut used = 0u64;
        for index in 0..3 {
            if maximum[index] == 0
                || !(maximum[index] + 1).is_power_of_two()
                || shift[index] >= value[0]
            {
                return Err(invalid("invalid RFB colour mask"));
            }
            let mask = u64::from(maximum[index]) << shift[index];
            if mask >= (1u64 << value[0]) || used & mask != 0 {
                return Err(invalid("overlapping RFB colour masks"));
            }
            used |= mask;
        }
        Ok(Self {
            bytes: usize::from(value[0] / 8),
            big_endian: value[2] != 0,
            maximum,
            shift,
        })
    }

    fn raw(self, bgra: &[u8], target: &mut Vec<u8>) {
        for pixel in bgra.as_chunks::<4>().0 {
            let mut value = 0u32;
            for (index, channel) in [pixel[2], pixel[1], pixel[0]].into_iter().enumerate() {
                value |=
                    ((u32::from(channel) * self.maximum[index] + 127) / 255) << self.shift[index];
            }
            let bytes = if self.big_endian {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            let start = if self.big_endian { 4 - self.bytes } else { 0 };
            target.extend_from_slice(&bytes[start..start + self.bytes]);
        }
    }
}

pub fn message_size(bytes: &[u8]) -> io::Result<Option<usize>> {
    let Some(kind) = bytes.first() else {
        return Ok(None);
    };
    let size = match kind {
        0 => 20,
        2 => {
            if bytes.len() < 4 {
                return Ok(None);
            }
            let count = usize::from(u16be(&bytes[2..]));
            if count > 256 {
                return Err(invalid("too many RFB encodings"));
            }
            4 + count * 4
        }
        3 => 10,
        4 => 8,
        5 => 6,
        6 => {
            if bytes.len() < 8 {
                return Ok(None);
            }
            let length = (u32be(&bytes[4..]) as i32)
                .checked_abs()
                .ok_or_else(|| invalid("invalid clipboard length"))?
                as usize;
            if length > MAX_CLIPBOARD + 4096 {
                return Err(invalid("clipboard message too large"));
            }
            8 + length
        }
        _ => return Err(invalid("unsupported RFB message")),
    };
    Ok((bytes.len() >= size).then_some(size))
}

pub fn handshake<S: Read + Write, D: Desktop>(
    stream: &mut S,
    desktop: &mut D,
) -> Result<(u16, u16)> {
    stream.write_all(b"RFB 003.008\n")?;
    let mut version = [0; 12];
    stream.read_exact(&mut version)?;
    if &version != b"RFB 003.008\n" {
        return Err(invalid("RFB 3.8 required").into());
    }
    // None is permitted ONLY inside the owner-checked Unix socket. The agent
    // authenticates the remote desktop grant and carries this over DTLS P2P.
    stream.write_all(&[1, 1])?;
    let mut choice = [0];
    stream.read_exact(&mut choice)?;
    if choice != [1] {
        return Err(invalid("invalid RFB security selection").into());
    }
    stream.write_all(&[0; 4])?;
    stream.read_exact(&mut choice)?;
    let (width, height) = desktop.dimensions()?;
    Rect {
        x: 0,
        y: 0,
        width,
        height,
    }
    .validate(width, height)?;
    stream.write_all(&width.to_be_bytes())?;
    stream.write_all(&height.to_be_bytes())?;
    stream.write_all(&PIXEL_FORMAT)?;
    stream.write_all(&11u32.to_be_bytes())?;
    stream.write_all(b"Remote Link")?;
    Ok((width, height))
}

struct FrameJob {
    rect: Rect,
    dimensions: (u16, u16),
    incremental: bool,
    poll_cursor: bool,
    generation: u64,
    pixel: PixelFormat,
    quality: Option<u8>,
    previous: Vec<u8>,
}
struct Frame {
    job: FrameJob,
    dimensions: (u16, u16),
    pixels: Vec<u8>,
    unchanged: bool,
    encoded: Vec<u8>,
    cursor: Option<Option<Cursor>>,
    capture_elapsed: Duration,
    tile_count: usize,
}
impl FrameJob {
    fn poll_cursor_if_needed(
        poll_cursor: bool,
        source: &mut dyn Desktop,
    ) -> Result<Option<Option<Cursor>>> {
        if !poll_cursor {
            return Ok(None);
        }
        source
            .cursor()
            .map(Some)
            .map_err(|error| operation_error("cursor_shape", error))
    }

    fn run(mut self, source: &mut dyn Desktop) -> Result<Frame> {
        let started = Instant::now();
        let dimensions = source.dimensions()?;
        if dimensions != self.dimensions {
            self.previous.clear();
            return Ok(Frame {
                job: self,
                dimensions,
                pixels: Vec::new(),
                unchanged: false,
                encoded: Vec::new(),
                cursor: None,
                capture_elapsed: started.elapsed(),
                tile_count: 0,
            });
        }
        let expected_len = self.rect.validate(dimensions.0, dimensions.1)? * 4;
        if self.incremental && self.previous.len() == expected_len {
            match source.dirty_region(self.rect)? {
                DirtyRegion::Unchanged => {
                    // Move, do not clone, the last frame. Static desktops still return
                    // to the session loop for cursor updates and the bounded idle reply.
                    let cursor = Self::poll_cursor_if_needed(self.poll_cursor, source)?;
                    let pixels = std::mem::take(&mut self.previous);
                    return Ok(Frame {
                        job: self,
                        dimensions,
                        pixels,
                        unchanged: true,
                        encoded: Vec::new(),
                        cursor,
                        capture_elapsed: started.elapsed(),
                        tile_count: 0,
                    });
                }
                DirtyRegion::Region(dirty) => {
                    return self.run_dirty_region(source, dimensions, dirty, started);
                }
                DirtyRegion::Full => {}
            }
        }
        let pixels = source
            .capture(self.rect)
            .map_err(|error| operation_error("capture_frame", error))?;
        if pixels.len() != expected_len {
            return Err(invalid("invalid capture buffer").into());
        }
        let cursor = Self::poll_cursor_if_needed(self.poll_cursor, source)?;
        let unchanged = pixels == self.previous;
        let (encoded, tile_count) = if self.incremental && unchanged {
            (Vec::new(), 0)
        } else if let Some(quality) = self.quality {
            jpeg_update_with_count(self.rect, &pixels, &self.previous, quality)?
        } else {
            let mut output = vec![0, 0, 0, 1];
            rectangle_header(&mut output, self.rect, 0);
            self.pixel.raw(&pixels, &mut output);
            (output, 1)
        };
        // Do not retain two raw previous frames inside the pending result.
        self.previous.clear();
        self.previous.shrink_to_fit();
        Ok(Frame {
            job: self,
            dimensions,
            pixels,
            unchanged,
            encoded,
            cursor,
            capture_elapsed: started.elapsed(),
            tile_count,
        })
    }

    fn run_dirty_region(
        mut self,
        source: &mut dyn Desktop,
        dimensions: (u16, u16),
        dirty: Rect,
        started: Instant,
    ) -> Result<Frame> {
        let rect = self.rect;
        if dirty.x < rect.x
            || dirty.y < rect.y
            || u32::from(dirty.x) + u32::from(dirty.width)
                > u32::from(rect.x) + u32::from(rect.width)
            || u32::from(dirty.y) + u32::from(dirty.height)
                > u32::from(rect.y) + u32::from(rect.height)
        {
            return Err(invalid("capture rectangle outside display bounds").into());
        }
        let sub_pixels = source
            .capture(dirty)
            .map_err(|error| operation_error("capture_frame", error))?;
        if sub_pixels.len() != dirty.validate(dimensions.0, dimensions.1)? * 4 {
            return Err(invalid("invalid capture buffer").into());
        }
        let cursor = Self::poll_cursor_if_needed(self.poll_cursor, source)?;
        let rel_x = usize::from(dirty.x - rect.x);
        let rel_y = usize::from(dirty.y - rect.y);
        let dirty_w = usize::from(dirty.width);
        let dirty_h = usize::from(dirty.height);
        let full_stride = usize::from(rect.width) * 4;
        let sub_stride = dirty_w * 4;
        let tile_x0 = (rel_x / 128) * 128;
        let tile_y0 = (rel_y / 128) * 128;
        let tile_x1 = (rel_x + dirty_w).min(usize::from(rect.width));
        let tile_y1 = (rel_y + dirty_h).min(usize::from(rect.height));

        let mut changed_tiles = Vec::new();
        for top in (tile_y0..tile_y1).step_by(128) {
            let height = 128.min(usize::from(rect.height) - top);
            let iy0 = top.max(rel_y);
            let iy1 = (top + height).min(rel_y + dirty_h);
            for left in (tile_x0..tile_x1).step_by(128) {
                let width = 128.min(usize::from(rect.width) - left);
                let ix0 = left.max(rel_x);
                let ix1 = (left + width).min(rel_x + dirty_w);
                let changed = (iy0..iy1).any(|row| {
                    let prev_start = row * full_stride + ix0 * 4;
                    let prev_end = row * full_stride + ix1 * 4;
                    let sub_start = (row - rel_y) * sub_stride + (ix0 - rel_x) * 4;
                    let sub_end = (row - rel_y) * sub_stride + (ix1 - rel_x) * 4;
                    self.previous[prev_start..prev_end] != sub_pixels[sub_start..sub_end]
                });
                if changed {
                    changed_tiles.push((left as u16, top as u16, width as u16, height as u16));
                }
            }
        }
        if changed_tiles.is_empty() {
            let pixels = std::mem::take(&mut self.previous);
            return Ok(Frame {
                job: self,
                dimensions,
                pixels,
                unchanged: true,
                encoded: Vec::new(),
                cursor,
                capture_elapsed: started.elapsed(),
                tile_count: 0,
            });
        }
        for row in 0..dirty_h {
            let dst_start = (rel_y + row) * full_stride + rel_x * 4;
            let src_start = row * sub_stride;
            self.previous[dst_start..dst_start + sub_stride]
                .copy_from_slice(&sub_pixels[src_start..src_start + sub_stride]);
        }
        let (encoded, tile_count) = if let Some(quality) = self.quality {
            (
                encode_jpeg_tiles(rect, &self.previous, &changed_tiles, quality)?,
                changed_tiles.len(),
            )
        } else {
            let mut output = vec![0, 0, 0, 1];
            rectangle_header(&mut output, dirty, 0);
            self.pixel.raw(&sub_pixels, &mut output);
            (output, 1)
        };
        let pixels = std::mem::take(&mut self.previous);
        Ok(Frame {
            job: self,
            dimensions,
            pixels,
            unchanged: false,
            encoded,
            cursor,
            capture_elapsed: started.elapsed(),
            tile_count,
        })
    }
}

/// One outstanding job/result, not a frame queue. The owner-checked socket
/// reader/input/clipboard loop remains live during capture and JPEG encoding.
struct FrameWorker {
    jobs: Option<SyncSender<FrameJob>>,
    results: Option<Receiver<Result<Frame>>>,
    thread: Option<JoinHandle<()>>,
    started: Option<Instant>,
}
impl FrameWorker {
    fn new(mut source: Box<dyn Desktop + Send>) -> Result<Self> {
        let (jobs, requests) = mpsc::sync_channel::<FrameJob>(1);
        let (results, replies) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("remote-link-frame".into())
            .spawn(move || {
                while let Ok(job) = requests.recv() {
                    if results.send(job.run(source.as_mut())).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            jobs: Some(jobs),
            results: Some(replies),
            thread: Some(thread),
            started: None,
        })
    }
    fn submit(&mut self, job: FrameJob) -> Result<()> {
        if self.started.is_some() {
            return Err(invalid("desktop output backpressure limit").into());
        }
        self.jobs
            .as_ref()
            .ok_or_else(|| invalid("desktop frame worker closed"))?
            .try_send(job)
            .map_err(|_| invalid("desktop frame worker unavailable"))?;
        self.started = Some(Instant::now());
        Ok(())
    }
    fn poll(&mut self) -> Result<Option<Frame>> {
        match self
            .results
            .as_ref()
            .ok_or_else(|| invalid("desktop frame worker closed"))?
            .try_recv()
        {
            Ok(result) => {
                self.started = None;
                result.map(Some)
            }
            Err(TryRecvError::Empty) => {
                if self
                    .started
                    .is_some_and(|at| at.elapsed() > Duration::from_secs(60))
                {
                    return Err(invalid("stalled desktop peer").into());
                }
                Ok(None)
            }
            Err(TryRecvError::Disconnected) => {
                Err(invalid("desktop frame worker unavailable").into())
            }
        }
    }
}
impl Drop for FrameWorker {
    fn drop(&mut self) {
        // Disconnect both channels before joining: a completed frame cannot
        // block the worker on a receiver that will never drain its result.
        self.jobs.take();
        self.results.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub struct Session<D: Desktop> {
    desktop: D,
    frame_worker: Option<FrameWorker>,
    format_generation: u64,
    dimensions: (u16, u16),
    pixel: PixelFormat,
    encodings: Vec<i32>,
    request: Option<(Rect, bool)>,
    previous_rect: Option<Rect>,
    previous: Vec<u8>,
    cursor_serial: Option<Option<u32>>,
    cursor_position: Option<(u16, u16)>,
    clipboard: String,
    read_only: bool,
    last_frame: Instant,
    last_sent: Instant,
    last_activity: Instant,
    last_cursor_poll: Instant,
    last_capture_elapsed: Duration,
    heavy_motion_frames: u8,
    needs_crisp_refresh: bool,
    last_motion_at: Instant,
    pub output: Vec<u8>,
}

impl<D: Desktop> Session<D> {
    pub fn new(desktop: D, dimensions: (u16, u16)) -> Result<Self> {
        let frame_worker = desktop.frame_source()?.map(FrameWorker::new).transpose()?;
        let now = Instant::now();
        Ok(Self {
            desktop,
            frame_worker,
            format_generation: 0,
            dimensions,
            pixel: PixelFormat::parse(&PIXEL_FORMAT)?,
            encodings: Vec::new(),
            request: None,
            previous_rect: None,
            previous: Vec::new(),
            cursor_serial: None,
            cursor_position: None,
            clipboard: String::new(),
            read_only: false,
            last_frame: now - Duration::from_secs(1),
            last_sent: now,
            last_activity: now,
            last_cursor_poll: now - Duration::from_secs(1),
            last_capture_elapsed: Duration::ZERO,
            heavy_motion_frames: 0,
            needs_crisp_refresh: false,
            last_motion_at: now - Duration::from_secs(1),
            output: Vec::new(),
        })
    }

    fn base_jpeg_quality(&self) -> Option<u8> {
        self.encodings
            .contains(&7)
            .then(|| {
                self.encodings
                    .iter()
                    .find(|encoding| (-32..=-23).contains(*encoding))
                    .map(|encoding| (encoding + 32) as u8)
            })
            .flatten()
    }

    fn frame_interval(&self) -> Duration {
        let idle = self.last_activity.elapsed();
        let base = if idle < Duration::from_millis(500) {
            Duration::from_millis(16)
        } else if idle < Duration::from_secs(2) {
            Duration::from_millis(33)
        } else {
            Duration::from_millis(50)
        };
        if self.last_capture_elapsed > Duration::from_millis(80) {
            base.max(
                (self.last_capture_elapsed / 4)
                    .clamp(Duration::from_millis(24), Duration::from_millis(60)),
            )
        } else {
            base
        }
    }

    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    fn queue(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_OUTPUT.saturating_sub(self.output.len()) {
            return Err(invalid("desktop output backpressure limit").into());
        }
        self.output.extend_from_slice(bytes);
        Ok(())
    }

    fn extended(&mut self, flags: u32, extra: &[u8]) -> Result<()> {
        let length = i32::try_from(4 + extra.len())?;
        let mut message = vec![3, 0, 0, 0];
        message.extend_from_slice(&(-length).to_be_bytes());
        message.extend_from_slice(&flags.to_be_bytes());
        message.extend_from_slice(extra);
        self.queue(&message)
    }

    fn notify_clipboard(&mut self) -> Result<()> {
        if self.encodings.contains(&EXTENDED_CLIPBOARD) {
            self.extended(NOTIFY | TEXT, &[])
        } else {
            let bytes: Vec<u8> = self
                .clipboard
                .chars()
                .map(|char| u8::try_from(u32::from(char)).unwrap_or(b'?'))
                .collect();
            let mut message = vec![3, 0, 0, 0];
            message.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            message.extend(bytes);
            self.queue(&message)
        }
    }

    fn cut_text(&mut self, message: &[u8]) -> Result<()> {
        let length = u32be(&message[4..]) as i32;
        if length >= 0 {
            if length as usize > MAX_CLIPBOARD {
                return Err(invalid("clipboard too large").into());
            }
            let text: String = message[8..].iter().map(|byte| char::from(*byte)).collect();
            self.clipboard = text.clone();
            return self.desktop.set_clipboard(text);
        }
        if !self.encodings.contains(&EXTENDED_CLIPBOARD) || message.len() < 12 {
            return Err(invalid("unnegotiated extended clipboard").into());
        }
        let flags = u32be(&message[8..]);
        if flags & CAPS != 0 {
            return Ok(());
        }
        if (flags & 0xff000000).count_ones() != 1 {
            return Err(invalid("invalid clipboard action").into());
        }
        match flags & 0xff000000 {
            NOTIFY if flags & TEXT != 0 => self.extended(REQUEST | TEXT, &[]),
            REQUEST if flags & TEXT != 0 => {
                let text = self.clipboard.replace('\n', "\r\n");
                if text.len() + 1 > MAX_CLIPBOARD {
                    return Ok(());
                }
                let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
                encoder.write_all(&((text.len() + 1) as u32).to_be_bytes())?;
                encoder.write_all(text.as_bytes())?;
                encoder.write_all(&[0])?;
                self.extended(PROVIDE | TEXT, &encoder.finish()?)
            }
            PEEK => self.notify_clipboard(),
            PROVIDE if flags & 0xffff == TEXT => {
                let mut decoded = Vec::new();
                ZlibDecoder::new(&message[12..])
                    .take((MAX_CLIPBOARD + 5) as u64)
                    .read_to_end(&mut decoded)?;
                if decoded.len() < 5 || decoded.len() > MAX_CLIPBOARD + 4 {
                    return Err(invalid("clipboard decompression limit").into());
                }
                let size = u32be(&decoded) as usize;
                if size == 0 || size != decoded.len() - 4 || decoded.last() != Some(&0) {
                    return Err(invalid("malformed UTF-8 clipboard").into());
                }
                let text =
                    std::str::from_utf8(&decoded[4..decoded.len() - 1])?.replace("\r\n", "\n");
                self.clipboard = text.clone();
                self.desktop.set_clipboard(text)
            }
            NOTIFY => Ok(()),
            _ => Err(invalid("unsupported clipboard action").into()),
        }
    }

    pub fn handle(&mut self, message: &[u8]) -> Result<()> {
        if message_size(message)? != Some(message.len()) {
            return Err(invalid("incomplete RFB message").into());
        }
        match message[0] {
            0 => {
                self.pixel = PixelFormat::parse(&message[4..])?;
                self.format_generation += 1;
                self.previous.clear();
                self.cursor_serial = None;
                self.heavy_motion_frames = 0;
                self.needs_crisp_refresh = false;
            }
            2 => {
                self.format_generation += 1;
                self.encodings = message[4..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|value| u32be(value) as i32)
                    .collect();
                if !self.read_only && self.encodings.contains(&EXTENDED_CLIPBOARD) {
                    self.extended(
                        CAPS | TEXT | REQUEST | PEEK | NOTIFY | PROVIDE,
                        &0u32.to_be_bytes(),
                    )?;
                }
                self.previous.clear();
                self.cursor_serial = None;
                self.cursor_position = None;
                self.heavy_motion_frames = 0;
                self.needs_crisp_refresh = false;
            }
            3 => {
                let rect = Rect {
                    x: u16be(&message[2..]),
                    y: u16be(&message[4..]),
                    width: u16be(&message[6..]),
                    height: u16be(&message[8..]),
                };
                if message[1] > 1 {
                    return Err(invalid("invalid incremental request").into());
                }
                if message[1] == 0 {
                    self.last_activity = Instant::now();
                }
                rect.validate(self.dimensions.0, self.dimensions.1)?;
                // A single outstanding update provides backpressure instead of
                // an unbounded frame queue when the WAN is slower than capture.
                if let Some((previous, incremental)) = self.request {
                    // RFB permits multiple outstanding update requests. The
                    // viewer can change its viewport before our next frame.
                    // Coalesce into one bounded rectangle, never terminate an
                    // authorized desktop because it resized/scrolled.
                    let x = previous.x.min(rect.x);
                    let y = previous.y.min(rect.y);
                    let right = (u32::from(previous.x) + u32::from(previous.width))
                        .max(u32::from(rect.x) + u32::from(rect.width));
                    let bottom = (u32::from(previous.y) + u32::from(previous.height))
                        .max(u32::from(rect.y) + u32::from(rect.height));
                    let merged = Rect {
                        x,
                        y,
                        width: (right - u32::from(x)) as u16,
                        height: (bottom - u32::from(y)) as u16,
                    };
                    merged.validate(self.dimensions.0, self.dimensions.1)?;
                    self.request =
                        Some((merged, previous == rect && incremental && message[1] != 0));
                } else {
                    self.request = Some((rect, message[1] != 0));
                }
            }
            4 => {
                if self.read_only {
                    return Err(invalid("read-only session rejects keyboard input").into());
                }
                if message[1] > 1 {
                    return Err(invalid("invalid key state").into());
                }
                self.last_activity = Instant::now();
                self.desktop.key(message[1] != 0, u32be(&message[4..]))?;
            }
            5 => {
                if self.read_only {
                    return Err(invalid("read-only session rejects pointer input").into());
                }
                self.last_activity = Instant::now();
                self.desktop
                    .pointer(message[1], u16be(&message[2..]), u16be(&message[4..]))?;
            }
            6 => {
                if self.read_only {
                    return Err(invalid("read-only session rejects clipboard access").into());
                }
                self.cut_text(message)?;
            }
            _ => return Err(invalid("unsupported message").into()),
        }
        Ok(())
    }

    pub fn tick(&mut self) -> Result<()> {
        if let Some(text) = (!self.read_only)
            .then(|| {
                self.desktop
                    .clipboard_changed()
                    .map_err(|error| operation_error("clipboard_poll", error))
            })
            .transpose()?
            .flatten()
        {
            if text.len() <= MAX_CLIPBOARD && text != self.clipboard {
                self.clipboard = text;
                self.notify_clipboard()?;
            }
        }
        if !self.output.is_empty() {
            return Ok(());
        }
        if self.frame_worker.is_some() {
            return self.tick_async_frame();
        }
        if self.last_frame.elapsed() < self.frame_interval() {
            return Ok(());
        }
        let Some((rect, incremental)) = self.request else {
            return Ok(());
        };
        self.last_frame = Instant::now();
        let dimensions = self.desktop.dimensions()?;
        if dimensions != self.dimensions {
            if !self.encodings.contains(&-223) {
                return Err(invalid("viewer cannot resize desktop").into());
            }
            self.dimensions = dimensions;
            Rect {
                x: 0,
                y: 0,
                width: dimensions.0,
                height: dimensions.1,
            }
            .validate(dimensions.0, dimensions.1)?;
            let mut update = vec![0, 0, 0, 1];
            rectangle_header(
                &mut update,
                Rect {
                    x: 0,
                    y: 0,
                    width: dimensions.0,
                    height: dimensions.1,
                },
                -223,
            );
            self.queue(&update)?;
            self.previous.clear();
            self.request = None;
            return Ok(());
        }
        let cursor = self.cursor_update()?;
        let pixels = self
            .desktop
            .capture(rect)
            .map_err(|error| operation_error("capture_frame", error))?;
        if pixels.len() != rect.validate(dimensions.0, dimensions.1)? * 4 {
            return Err(invalid("invalid capture buffer").into());
        }
        let same_rect = self.previous_rect == Some(rect);
        let unchanged = same_rect && pixels == self.previous;
        if incremental && unchanged {
            if u16be(&cursor[2..]) == 0 && self.last_sent.elapsed() < Duration::from_secs(1) {
                return Ok(());
            }
            self.queue(&cursor)?;
        } else {
            let quality = self
                .encodings
                .iter()
                .find(|encoding| (-32..=-23).contains(*encoding))
                .map(|encoding| (encoding + 32) as u8);
            let mut output = if self.encodings.contains(&7) && quality.is_some() {
                jpeg_update(
                    rect,
                    &pixels,
                    if same_rect && incremental {
                        &self.previous
                    } else {
                        &[]
                    },
                    quality.unwrap_or(7),
                )?
            } else {
                let mut output = vec![0, 0, 0, 1];
                rectangle_header(&mut output, rect, 0);
                self.pixel.raw(&pixels, &mut output);
                output
            };
            let rectangles = u16be(&output[2..])
                .checked_add(u16be(&cursor[2..]))
                .ok_or_else(|| invalid("too many update rectangles"))?;
            output[2..4].copy_from_slice(&rectangles.to_be_bytes());
            output.extend_from_slice(&cursor[4..]);
            self.queue(&output)?;
            if !same_rect {
                self.previous.clear();
            }
            if !unchanged {
                would_block_if_equal(&mut self.previous, &pixels)?;
            }
            self.previous_rect = Some(rect);
        }
        self.last_sent = Instant::now();
        self.request = None;
        Ok(())
    }

    fn tick_async_frame(&mut self) -> Result<()> {
        if let Some(frame) = self.frame_worker.as_mut().unwrap().poll()? {
            let rect = frame.job.rect;
            if frame.job.generation != self.format_generation {
                // Never send a frame encoded with a superseded pixel format.
                if self.request.is_none() {
                    self.request = Some((rect, false));
                }
                self.previous.clear();
                self.last_capture_elapsed = Duration::ZERO;
            } else if frame.dimensions != self.dimensions {
                self.resize_frame(frame.dimensions)?;
                return Ok(());
            } else {
                self.last_capture_elapsed = frame.capture_elapsed;
                self.last_frame = Instant::now();
                let base_quality = self.base_jpeg_quality();
                if !frame.unchanged && frame.tile_count >= 48 {
                    self.heavy_motion_frames = self.heavy_motion_frames.saturating_add(1);
                    self.last_motion_at = Instant::now();
                } else if frame.unchanged || frame.tile_count < 24 {
                    self.heavy_motion_frames = 0;
                }
                if !frame.unchanged {
                    if let (Some(job_q), Some(base_q)) = (frame.job.quality, base_quality) {
                        if job_q < base_q {
                            self.needs_crisp_refresh = true;
                        } else if !frame.job.incremental {
                            self.needs_crisp_refresh = false;
                        }
                    }
                }
                let cursor = match frame.cursor {
                    Some(cursor) => self.encode_cursor_update(cursor)?,
                    None => vec![0; 4],
                };
                self.previous = frame.pixels;
                self.previous_rect = Some(rect);
                let replied = if frame.job.incremental && frame.unchanged {
                    if u16be(&cursor[2..]) == 0 && self.last_sent.elapsed() < Duration::from_secs(1)
                    {
                        false
                    } else {
                        self.queue(&cursor)?;
                        true
                    }
                } else {
                    self.last_activity = Instant::now();
                    let mut output = frame.encoded;
                    let rectangles = u16be(&output[2..])
                        .checked_add(u16be(&cursor[2..]))
                        .ok_or_else(|| invalid("too many update rectangles"))?;
                    output[2..4].copy_from_slice(&rectangles.to_be_bytes());
                    output.extend_from_slice(&cursor[4..]);
                    self.queue(&output)?;
                    true
                };
                if replied {
                    self.last_sent = Instant::now();
                } else if self.request.is_none() {
                    // Keep the outstanding incremental request until change
                    // or the bounded idle reply. No unsolicited frame stream.
                    self.request = Some((rect, true));
                }
            }
        }
        if !self.output.is_empty() {
            return Ok(());
        }
        if self.frame_worker.as_ref().unwrap().started.is_some() {
            // While the capture worker is waiting on a heavily loaded GPU,
            // emit a 1-byte RFB Bell liveness pulse so a healthy P2P link does
            // not falsely trigger the viewer's "连接中断，等待恢复" banner.
            if self.last_sent.elapsed() >= Duration::from_secs(2) {
                self.queue(&[2])?;
                self.last_sent = Instant::now();
            }
            return Ok(());
        }
        if self.last_frame.elapsed() < self.frame_interval() {
            return Ok(());
        }
        let Some((rect, incremental)) = self.request else {
            return Ok(());
        };
        // FrameJob::run() queries source.dimensions() on the worker connection
        // and reports any display resize back through frame.dimensions; avoid
        // a redundant synchronous GetGeometry RPC on every idle tick.
        let dimensions = self.dimensions;
        let same_rect = self.previous_rect == Some(rect);
        let base_quality = self.base_jpeg_quality();
        let crisp_refresh = self.needs_crisp_refresh
            && self.heavy_motion_frames == 0
            && self.last_motion_at.elapsed() >= Duration::from_millis(500)
            && self.last_activity.elapsed() >= Duration::from_millis(350);
        let effective_incremental = incremental && !crisp_refresh;
        let effective_quality = base_quality.map(|quality| {
            if !crisp_refresh && self.heavy_motion_frames >= 2 && quality > 3 {
                quality.saturating_sub(3).max(3)
            } else {
                quality
            }
        });
        let wants_cursor =
            self.encodings.contains(&RICH_CURSOR) || self.encodings.contains(&POINTER_POS);
        let poll_cursor = wants_cursor
            && (self.cursor_serial.is_none()
                || self.last_cursor_poll.elapsed() >= Duration::from_millis(80));
        if poll_cursor {
            self.last_cursor_poll = Instant::now();
        }
        let job = FrameJob {
            rect,
            dimensions,
            incremental: effective_incremental,
            poll_cursor,
            generation: self.format_generation,
            pixel: self.pixel,
            quality: effective_quality,
            previous: if same_rect && effective_incremental {
                std::mem::take(&mut self.previous)
            } else {
                self.previous.clear();
                Vec::new()
            },
        };
        self.frame_worker.as_mut().unwrap().submit(job)?;
        self.last_frame = Instant::now();
        self.request = None;
        Ok(())
    }

    fn resize_frame(&mut self, dimensions: (u16, u16)) -> Result<()> {
        if !self.encodings.contains(&-223) {
            return Err(invalid("viewer cannot resize desktop").into());
        }
        Rect {
            x: 0,
            y: 0,
            width: dimensions.0,
            height: dimensions.1,
        }
        .validate(dimensions.0, dimensions.1)?;
        self.dimensions = dimensions;
        let mut update = vec![0, 0, 0, 1];
        rectangle_header(
            &mut update,
            Rect {
                x: 0,
                y: 0,
                width: dimensions.0,
                height: dimensions.1,
            },
            -223,
        );
        self.queue(&update)?;
        self.previous.clear();
        self.previous_rect = None;
        self.request = None;
        self.heavy_motion_frames = 0;
        self.needs_crisp_refresh = false;
        Ok(())
    }

    fn cursor_update(&mut self) -> Result<Vec<u8>> {
        let shape = self.encodings.contains(&RICH_CURSOR);
        let position = self.encodings.contains(&POINTER_POS);
        if !shape && !position {
            return Ok(vec![0; 4]);
        }
        let cursor = self
            .desktop
            .cursor()
            .map_err(|error| operation_error("cursor_shape", error))?;
        self.encode_cursor_update(cursor)
    }

    fn encode_cursor_update(&mut self, cursor: Option<Cursor>) -> Result<Vec<u8>> {
        let mut output = vec![0; 4];
        let shape = self.encodings.contains(&RICH_CURSOR);
        let position = self.encodings.contains(&POINTER_POS);
        if !shape && !position {
            return Ok(output);
        }
        let serial = cursor.as_ref().map(|cursor| cursor.serial);
        let mut count = 0u16;
        if let Some(cursor) = &cursor {
            validate_cursor(cursor)?;
        }
        // X11 GetImage deliberately excludes the hardware cursor. Send its
        // shape separately so the viewer can draw it locally without a WAN
        // round trip for every mouse movement or recapturing desktop tiles.
        if shape && self.cursor_serial != Some(serial) {
            let rect = cursor.as_ref().map_or(
                Rect {
                    x: 0,
                    y: 0,
                    width: 0,
                    height: 0,
                },
                |cursor| Rect {
                    x: cursor.hot_x,
                    y: cursor.hot_y,
                    width: cursor.width,
                    height: cursor.height,
                },
            );
            rectangle_header(&mut output, rect, RICH_CURSOR);
            if let Some(cursor) = &cursor {
                self.pixel.raw(&cursor.bgra, &mut output);
                output.extend_from_slice(&cursor.mask);
            }
            self.cursor_serial = Some(serial);
            count += 1;
        }
        if position {
            if let Some(cursor) = cursor {
                let point = (
                    cursor.x.min(self.dimensions.0 - 1),
                    cursor.y.min(self.dimensions.1 - 1),
                );
                if self.cursor_position != Some(point) {
                    rectangle_header(
                        &mut output,
                        Rect {
                            x: point.0,
                            y: point.1,
                            width: 0,
                            height: 0,
                        },
                        POINTER_POS,
                    );
                    self.cursor_position = Some(point);
                    count += 1;
                }
            }
        }
        output[2..4].copy_from_slice(&count.to_be_bytes());
        Ok(output)
    }
}

fn validate_cursor(cursor: &Cursor) -> io::Result<()> {
    if cursor.width == 0
        || cursor.height == 0
        || cursor.width > 256
        || cursor.height > 256
        || cursor.hot_x >= cursor.width
        || cursor.hot_y >= cursor.height
        || cursor.bgra.len() != usize::from(cursor.width) * usize::from(cursor.height) * 4
        || cursor.mask.len() != usize::from(cursor.width).div_ceil(8) * usize::from(cursor.height)
    {
        return Err(invalid("invalid cursor shape"));
    }
    Ok(())
}

fn rectangle_header(target: &mut Vec<u8>, rect: Rect, encoding: i32) {
    for value in [rect.x, rect.y, rect.width, rect.height] {
        target.extend_from_slice(&value.to_be_bytes());
    }
    target.extend_from_slice(&encoding.to_be_bytes());
}

fn compact_length(target: &mut Vec<u8>, length: usize) -> io::Result<()> {
    if length > 0x3fffff {
        return Err(invalid("JPEG tile too large"));
    }
    target.push(((length & 127) as u8) | if length > 127 { 128 } else { 0 });
    if length > 127 {
        target.push((((length >> 7) & 127) as u8) | if length > 16383 { 128 } else { 0 });
    }
    if length > 16383 {
        target.push((length >> 14) as u8);
    }
    Ok(())
}

fn jpeg_quality_level(quality: u8) -> u8 {
    match quality {
        0..=1 => 25,
        2 => 32,
        3 => 38,
        4 => 45,
        5 => 52,
        6 => 58,
        7 => 65,
        8 => 75,
        _ => 85,
    }
}

/// Merge contiguous changed 128x128 tiles into up to 512x256 macro-rectangles
/// on large updates (>= 16 changed tiles). Eliminates ~175 KiB of duplicated
/// JPEG headers on 3440x1440 screens and keeps partial GPU uploads bounded
/// without ever adding unchanged pixels or altering sparse tile updates.
fn merge_changed_tiles(tiles: &[(u16, u16, u16, u16)]) -> Vec<(u16, u16, u16, u16)> {
    if tiles.len() < 16 {
        return tiles.to_vec();
    }
    let mut horiz: Vec<(u16, u16, u16, u16)> = Vec::with_capacity(tiles.len() / 2);
    for &(left, top, width, height) in tiles {
        if let Some(last) = horiz.last_mut() {
            if last.1 == top
                && last.3 == height
                && u32::from(last.0) + u32::from(last.2) == u32::from(left)
                && u32::from(last.2) + u32::from(width) <= 512
            {
                last.2 += width;
                continue;
            }
        }
        horiz.push((left, top, width, height));
    }
    let mut merged: Vec<(u16, u16, u16, u16)> = Vec::with_capacity(horiz.len());
    let mut used = vec![false; horiz.len()];
    for i in 0..horiz.len() {
        if used[i] {
            continue;
        }
        let (left, top, width, mut height) = horiz[i];
        used[i] = true;
        for j in (i + 1)..horiz.len() {
            if used[j] {
                continue;
            }
            let (nl, nt, nw, nh) = horiz[j];
            if nt > top.saturating_add(height) {
                break;
            }
            if nl == left
                && nw == width
                && u32::from(top) + u32::from(height) == u32::from(nt)
                && u32::from(height) + u32::from(nh) <= 256
            {
                height += nh;
                used[j] = true;
            }
        }
        merged.push((left, top, width, height));
    }
    merged
}

fn encode_single_tile(
    rect: Rect,
    bgra: &[u8],
    tile: (u16, u16, u16, u16),
    quality: u8,
    rgb: &mut Vec<u8>,
) -> Result<(Rect, Vec<u8>)> {
    let (left, top, width, height) = tile;
    let stride = usize::from(rect.width) * 4;
    rgb.clear();
    rgb.reserve(usize::from(width) * usize::from(height) * 3);
    for row in top..top + height {
        let start = usize::from(row) * stride + usize::from(left) * 4;
        let end = start + usize::from(width) * 4;
        for pixel in bgra[start..end].as_chunks::<4>().0 {
            rgb.extend([pixel[2], pixel[1], pixel[0]]);
        }
    }
    let mut jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut jpeg, jpeg_quality_level(quality)).encode(
        rgb,
        u32::from(width),
        u32::from(height),
        ExtendedColorType::Rgb8,
    )?;
    Ok((
        Rect {
            x: rect.x + left,
            y: rect.y + top,
            width,
            height,
        },
        jpeg,
    ))
}

fn encode_jpeg_tiles(
    rect: Rect,
    bgra: &[u8],
    tiles: &[(u16, u16, u16, u16)],
    quality: u8,
) -> Result<Vec<u8>> {
    let effective_tiles = merge_changed_tiles(tiles);
    let tiles = effective_tiles.as_slice();
    let mut result = vec![0; 4];
    let mut count = 0u16;
    let encoded_tiles: Vec<(Rect, Vec<u8>)> = if tiles.len() <= 4 {
        let mut rgb = Vec::with_capacity(128 * 128 * 3);
        let mut out = Vec::with_capacity(tiles.len());
        for &tile in tiles {
            out.push(encode_single_tile(rect, bgra, tile, quality, &mut rgb)?);
        }
        out
    } else {
        let workers = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4)
            .clamp(2, 8)
            .min(tiles.len());
        let chunk_size = tiles.len().div_ceil(workers);
        let chunks: Result<Vec<Vec<(Rect, Vec<u8>)>>> = thread::scope(|scope| {
            let handles: Vec<_> = tiles
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || -> Result<Vec<(Rect, Vec<u8>)>> {
                        let mut rgb = Vec::with_capacity(128 * 128 * 3);
                        let mut out = Vec::with_capacity(chunk.len());
                        for &tile in chunk {
                            out.push(encode_single_tile(rect, bgra, tile, quality, &mut rgb)?);
                        }
                        Ok(out)
                    })
                })
                .collect();
            let mut merged = Vec::with_capacity(handles.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| invalid("jpeg tile worker panicked"))??;
                merged.push(part);
            }
            Ok(merged)
        });
        chunks?.into_iter().flatten().collect()
    };
    for (tile_rect, jpeg) in encoded_tiles {
        rectangle_header(&mut result, tile_rect, 7);
        result.push(0x90);
        compact_length(&mut result, jpeg.len())?;
        result.extend(jpeg);
        count = count
            .checked_add(1)
            .ok_or_else(|| invalid("too many tiles"))?;
    }
    result[2..4].copy_from_slice(&count.to_be_bytes());
    Ok(result)
}

fn jpeg_update_with_count(
    rect: Rect,
    bgra: &[u8],
    previous: &[u8],
    quality: u8,
) -> Result<(Vec<u8>, usize)> {
    let stride = usize::from(rect.width) * 4;
    let mut tiles = Vec::new();
    for top in (0..rect.height).step_by(128) {
        for left in (0..rect.width).step_by(128) {
            let width = 128.min(rect.width - left);
            let height = 128.min(rect.height - top);
            let changed = previous.len() != bgra.len()
                || (top..top + height).any(|row| {
                    let start = usize::from(row) * stride + usize::from(left) * 4;
                    let end = start + usize::from(width) * 4;
                    bgra[start..end] != previous[start..end]
                });
            if changed {
                tiles.push((left, top, width, height));
            }
        }
    }
    let tile_count = tiles.len();
    Ok((encode_jpeg_tiles(rect, bgra, &tiles, quality)?, tile_count))
}

fn jpeg_update(rect: Rect, bgra: &[u8], previous: &[u8], quality: u8) -> Result<Vec<u8>> {
    Ok(jpeg_update_with_count(rect, bgra, previous, quality)?.0)
}

#[cfg(target_os = "linux")]
pub fn serve(stream: std::os::unix::net::UnixStream, desktop: impl Desktop) -> Result<()> {
    serve_with_access(stream, desktop, false)
}

#[cfg(target_os = "linux")]
pub fn serve_with_access(
    mut stream: std::os::unix::net::UnixStream,
    mut desktop: impl Desktop,
    read_only: bool,
) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let dimensions = handshake(&mut stream, &mut desktop)?;
    stream.set_nonblocking(true)?;
    let mut session = Session::new(desktop, dimensions)?;
    if read_only {
        session = session.read_only();
    }
    let mut input = Vec::new();
    let mut buffer = [0; 16384];
    let mut written = 0;
    let mut last_progress = Instant::now();
    loop {
        for _ in 0..32 {
            match stream.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(length) => {
                    input.extend_from_slice(&buffer[..length]);
                    last_progress = Instant::now();
                    if input.len() > MAX_CLIPBOARD + 65536 {
                        return Err(invalid("RFB input limit").into());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        for _ in 0..128 {
            let Some(size) = message_size(&input)? else {
                break;
            };
            session.handle(&input[..size])?;
            input.drain(..size);
        }
        if input.len() > MAX_CLIPBOARD + 65536 {
            return Err(invalid("RFB input limit").into());
        }
        // A pending incremental request on an unchanged desktop is healthy
        // idle, not a stalled peer. Data-channel heartbeats own peer liveness.
        if input.is_empty() && session.output.is_empty() {
            last_progress = Instant::now();
        }
        session.tick()?;
        while written < session.output.len() {
            match stream.write(&session.output[written..]) {
                Ok(0) => return Ok(()),
                Ok(length) => {
                    written += length;
                    last_progress = Instant::now();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        if written == session.output.len() && !session.output.is_empty() {
            session.output.clear();
            written = 0;
        }
        if desktop_backlog_stalled(
            !input.is_empty(),
            written < session.output.len(),
            last_progress.elapsed(),
        ) {
            return Err(invalid("stalled desktop peer").into());
        }
        let pending_io = !input.is_empty() || written < session.output.len();
        let active = session
            .frame_worker
            .as_ref()
            .is_some_and(|worker| worker.started.is_some());
        let sleep_ms = if pending_io {
            1
        } else if active || session.last_activity.elapsed() < Duration::from_secs(1) {
            3
        } else {
            8
        };
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }
}

fn desktop_backlog_stalled(input_pending: bool, output_pending: bool, elapsed: Duration) -> bool {
    (input_pending || output_pending) && elapsed > Duration::from_secs(30)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    };

    struct DamageScreen {
        changed: bool,
        captures: usize,
    }

    impl Desktop for DamageScreen {
        fn dimensions(&mut self) -> Result<(u16, u16)> {
            Ok((800, 600))
        }
        fn frame_changed(&mut self) -> Result<bool> {
            Ok(self.changed)
        }
        fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
            self.captures += 1;
            Ok([self.captures as u8, 42, 75, 0].repeat(rect.validate(800, 600)?))
        }
        fn key(&mut self, _: bool, _: u32) -> Result<()> {
            Ok(())
        }
        fn pointer(&mut self, _: u8, _: u16, _: u16) -> Result<()> {
            Ok(())
        }
        fn set_clipboard(&mut self, _: String) -> Result<()> {
            Ok(())
        }
        fn clipboard_changed(&mut self) -> Result<Option<String>> {
            Ok(None)
        }
    }

    #[test]
    fn unchanged_damage_reuses_frame_but_never_skips_initial_or_forced_updates() {
        let mut screen = DamageScreen {
            changed: false,
            captures: 0,
        };
        let job = |previous, incremental| FrameJob {
            rect: Rect {
                x: 0,
                y: 0,
                width: 16,
                height: 16,
            },
            dimensions: (800, 600),
            incremental,
            poll_cursor: false,
            generation: 0,
            pixel: PixelFormat::parse(&PIXEL_FORMAT).unwrap(),
            quality: Some(7),
            previous,
        };
        let first = job(Vec::new(), true).run(&mut screen).unwrap();
        assert_eq!(screen.captures, 1, "no previous frame always captures");
        let storage = first.pixels.as_ptr();
        let idle = job(first.pixels, true).run(&mut screen).unwrap();
        assert_eq!(screen.captures, 1);
        assert!(idle.unchanged && idle.encoded.is_empty());
        assert_eq!(idle.pixels.as_ptr(), storage, "no full-screen idle clone");
        let forced = job(idle.pixels, false).run(&mut screen).unwrap();
        assert_eq!(screen.captures, 2, "quality/full refresh is never skipped");
        assert!(!forced.encoded.is_empty());
        screen.changed = true;
        let changed = job(forced.pixels, true).run(&mut screen).unwrap();
        assert_eq!(screen.captures, 3);
        assert!(!changed.unchanged && !changed.encoded.is_empty());
    }

    #[test]
    fn dirty_region_captures_only_subrect_and_patches_previous_in_place() {
        struct RegionScreen {
            dirty: DirtyRegion,
            captured: Vec<Rect>,
            fill: [u8; 4],
        }
        impl Desktop for RegionScreen {
            fn dimensions(&mut self) -> Result<(u16, u16)> {
                Ok((512, 256))
            }
            fn dirty_region(&mut self, _rect: Rect) -> Result<DirtyRegion> {
                Ok(self.dirty)
            }
            fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
                self.captured.push(rect);
                Ok(self.fill.repeat(rect.validate(512, 256)?))
            }
            fn key(&mut self, _: bool, _: u32) -> Result<()> {
                Ok(())
            }
            fn pointer(&mut self, _: u8, _: u16, _: u16) -> Result<()> {
                Ok(())
            }
            fn set_clipboard(&mut self, _: String) -> Result<()> {
                Ok(())
            }
            fn clipboard_changed(&mut self) -> Result<Option<String>> {
                Ok(None)
            }
        }
        let full = Rect {
            x: 0,
            y: 0,
            width: 512,
            height: 256,
        };
        let sub = Rect {
            x: 260,
            y: 130,
            width: 20,
            height: 20,
        };
        let mut screen = RegionScreen {
            dirty: DirtyRegion::Full,
            captured: Vec::new(),
            fill: [10, 20, 30, 0],
        };
        let first = FrameJob {
            rect: full,
            dimensions: (512, 256),
            incremental: false,
            poll_cursor: false,
            generation: 0,
            pixel: PixelFormat::parse(&PIXEL_FORMAT).unwrap(),
            quality: Some(7),
            previous: Vec::new(),
        }
        .run(&mut screen)
        .unwrap();
        assert_eq!(screen.captured, vec![full]);
        assert_eq!(u16be(&first.encoded[2..]), 8); // 4x2 tiles, parallel path (>4 tiles)

        let storage = first.pixels.as_ptr();
        screen.dirty = DirtyRegion::Region(sub);
        screen.fill = [200, 150, 100, 0];
        let patched = FrameJob {
            rect: full,
            dimensions: (512, 256),
            incremental: true,
            poll_cursor: false,
            generation: 0,
            pixel: PixelFormat::parse(&PIXEL_FORMAT).unwrap(),
            quality: Some(7),
            previous: first.pixels,
        }
        .run(&mut screen)
        .unwrap();
        assert_eq!(screen.captured, vec![full, sub]);
        assert_eq!(
            patched.pixels.as_ptr(),
            storage,
            "dirty patch mutates previous buffer in place"
        );
        assert!(!patched.unchanged);
        assert_eq!(u16be(&patched.encoded[2..]), 1);
        assert_eq!(
            (u16be(&patched.encoded[4..]), u16be(&patched.encoded[6..])),
            (256, 128)
        );
        let idx = (130 * 512 + 260) * 4;
        assert_eq!(&patched.pixels[idx..idx + 4], &[200, 150, 100, 0]);
        assert_eq!(&patched.pixels[0..4], &[10, 20, 30, 0]);
    }

    #[test]
    fn sparse_pixel_change_encodes_only_its_tile_and_retains_partial_edges() {
        let rect = Rect {
            x: 13,
            y: 19,
            width: 257,
            height: 129,
        };
        let before = [20, 40, 60, 0].repeat(257 * 129);
        assert_eq!(
            u16be(&jpeg_update(rect, &before, &before, 7).unwrap()[2..]),
            0
        );
        let mut after = before.clone();
        after[(257 * 129 - 1) * 4] = 90;
        let encoded = jpeg_update(rect, &after, &before, 7).unwrap();
        assert_eq!(u16be(&encoded[2..]), 1);
        assert_eq!((u16be(&encoded[4..]), u16be(&encoded[6..])), (269, 147));
        assert_eq!((u16be(&encoded[8..]), u16be(&encoded[10..])), (1, 1));
        assert_eq!(u16be(&jpeg_update(rect, &after, &[], 7).unwrap()[2..]), 6);
    }

    struct SlowFrame {
        entered: SyncSender<()>,
        release: Arc<Mutex<Receiver<()>>>,
        first: Arc<AtomicBool>,
        keys: Arc<AtomicUsize>,
    }
    impl Desktop for SlowFrame {
        fn dimensions(&mut self) -> Result<(u16, u16)> {
            Ok((800, 600))
        }
        fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
            if self.first.swap(false, Ordering::SeqCst) {
                self.entered.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
            }
            Ok([255, 0, 0, 0].repeat(rect.validate(800, 600)?))
        }
        fn key(&mut self, _: bool, _: u32) -> Result<()> {
            self.keys.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn pointer(&mut self, _: u8, _: u16, _: u16) -> Result<()> {
            Ok(())
        }
        fn set_clipboard(&mut self, _: String) -> Result<()> {
            Ok(())
        }
        fn clipboard_changed(&mut self) -> Result<Option<String>> {
            Ok(None)
        }
        fn frame_source(&self) -> Result<Option<Box<dyn Desktop + Send>>> {
            Ok(Some(Box::new(Self {
                entered: self.entered.clone(),
                release: self.release.clone(),
                first: self.first.clone(),
                keys: self.keys.clone(),
            })))
        }
    }
    #[test]
    fn slow_frame_does_not_block_key_up_or_queue_frames_and_stale_formats_are_discarded() {
        let (entered, ready) = mpsc::sync_channel(1);
        let (release, gate) = mpsc::sync_channel(1);
        let keys = Arc::new(AtomicUsize::new(0));
        let source = SlowFrame {
            entered,
            release: Arc::new(Mutex::new(gate)),
            first: Arc::new(AtomicBool::new(true)),
            keys: keys.clone(),
        };
        let mut session = Session::new(source, (800, 600)).unwrap();
        session
            .handle(&[3, 0, 0, 120, 0, 120, 0, 40, 0, 40])
            .unwrap();
        session.tick().unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..20 {
            session.handle(&[4, 1, 0, 0, 0, 0, 0, 97]).unwrap();
            session.handle(&[4, 0, 0, 0, 0, 0, 0, 97]).unwrap();
            session.tick().unwrap();
        }
        assert_eq!(
            keys.load(Ordering::SeqCst),
            40,
            "key-up processed while frame is still blocked"
        );
        assert!(session.output.is_empty());
        assert!(
            ready.try_recv().is_err(),
            "one outstanding frame, not a capture queue"
        );
        session
            .handle(&[
                0, 0, 0, 0, 16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0,
            ])
            .unwrap();
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while session.output.is_empty() && Instant::now() < deadline {
            session.last_frame -= Duration::from_millis(50);
            session.tick().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            session.output.len(),
            16 + 40 * 40 * 2,
            "no old 32-bit frame after format changed"
        );
        assert_eq!(&session.output[16..18], &[31, 0]);
    }

    #[derive(Default)]
    struct Screen {
        text: String,
        cursor: Option<Cursor>,
        keys: usize,
        pointers: usize,
        clipboard_polls: usize,
    }
    #[test]
    fn healthy_idle_desktops_are_not_disconnected_but_backlogs_are_bounded() {
        assert!(!desktop_backlog_stalled(
            false,
            false,
            Duration::from_secs(3600)
        ));
        assert!(desktop_backlog_stalled(
            false,
            true,
            Duration::from_secs(31)
        ));
        assert!(desktop_backlog_stalled(
            true,
            false,
            Duration::from_secs(31)
        ));
        assert!(!desktop_backlog_stalled(true, true, Duration::from_secs(1)));
    }
    #[test]
    fn viewer_viewport_requests_coalesce_without_ending_desktop() {
        let mut session = Session::new(Screen::default(), (800, 600)).unwrap();
        session.handle(&[3, 1, 0, 0, 0, 0, 0, 80, 0, 60]).unwrap();
        session.handle(&[3, 1, 0, 60, 0, 40, 0, 80, 0, 60]).unwrap();
        assert_eq!(
            session.request,
            Some((
                Rect {
                    x: 0,
                    y: 0,
                    width: 140,
                    height: 100
                },
                false
            ))
        );
        session.tick().unwrap();
        assert!(session.request.is_none());
        assert!(!session.output.is_empty());
    }
    impl Desktop for Screen {
        fn dimensions(&mut self) -> Result<(u16, u16)> {
            Ok((800, 600))
        }
        fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
            Ok([255, 0, 0, 0].repeat(rect.validate(800, 600)?))
        }
        fn key(&mut self, _: bool, _: u32) -> Result<()> {
            self.keys += 1;
            Ok(())
        }
        fn pointer(&mut self, _: u8, _: u16, _: u16) -> Result<()> {
            self.pointers += 1;
            Ok(())
        }
        fn set_clipboard(&mut self, text: String) -> Result<()> {
            self.text = text;
            Ok(())
        }
        fn clipboard_changed(&mut self) -> Result<Option<String>> {
            self.clipboard_polls += 1;
            Ok(None)
        }
        fn cursor(&mut self) -> Result<Option<Cursor>> {
            Ok(self.cursor.clone())
        }
    }

    #[test]
    fn read_only_capture_renders_but_refuses_crafted_input_and_never_reads_the_host_clipboard() {
        let mut session = Session::new(Screen::default(), (800, 600))
            .unwrap()
            .read_only();
        let mut encodings = vec![2, 0, 0, 2];
        encodings.extend_from_slice(&EXTENDED_CLIPBOARD.to_be_bytes());
        encodings.extend_from_slice(&0i32.to_be_bytes());
        session.handle(&encodings).unwrap();
        assert!(
            session.output.is_empty(),
            "view grant must not advertise clipboard access"
        );
        session.handle(&[3, 0, 0, 0, 0, 0, 0, 10, 0, 10]).unwrap();
        session.tick().unwrap();
        assert!(session.output.len() >= 16 + 10 * 10 * 4);
        for message in [
            vec![4, 1, 0, 0, 0, 0, 0, b'x'],
            vec![5, 1, 0, 20, 0, 20],
            vec![6, 0, 0, 0, 0, 0, 0, 1, b'x'],
        ] {
            assert!(session.handle(&message).is_err());
        }
        assert_eq!(session.desktop.keys, 0);
        assert_eq!(session.desktop.pointers, 0);
        assert_eq!(session.desktop.clipboard_polls, 0);
        assert!(session.desktop.text.is_empty());
    }

    fn test_cursor() -> Cursor {
        Cursor {
            serial: 1,
            x: 40,
            y: 60,
            hot_x: 8,
            hot_y: 1,
            width: 9,
            height: 2,
            bgra: [255, 0, 0, 0].repeat(18),
            mask: vec![0x80, 0x80, 0xff, 0x80],
        }
    }

    fn cursor_session() -> Session<Screen> {
        let screen = Screen {
            cursor: Some(test_cursor()),
            ..Screen::default()
        };
        let mut session = Session::new(screen, (800, 600)).unwrap();
        let mut encodings = vec![2, 0, 0, 2];
        encodings.extend_from_slice(&RICH_CURSOR.to_be_bytes());
        encodings.extend_from_slice(&POINTER_POS.to_be_bytes());
        session.handle(&encodings).unwrap();
        session
    }

    fn next_cursor_frame(session: &mut Session<Screen>, incremental: bool) {
        session.output.clear();
        session.last_frame -= Duration::from_secs(1);
        session
            .handle(&[3, u8::from(incremental), 0, 120, 0, 120, 0, 40, 0, 40])
            .unwrap();
        session.tick().unwrap();
    }

    #[test]
    fn cursor_shape_hotspot_mask_and_position_are_negotiated_and_bounded() {
        let mut session = cursor_session();
        next_cursor_frame(&mut session, false);
        assert_eq!(u16be(&session.output[2..]), 3);
        let shape = 16 + 40 * 40 * 4;
        assert_eq!(&session.output[shape..shape + 8], &[0, 8, 0, 1, 0, 9, 0, 2]);
        assert_eq!(u32be(&session.output[shape + 8..]) as i32, RICH_CURSOR);
        assert_eq!(
            &session.output[shape + 12..shape + 84],
            &[255, 0, 0, 0].repeat(18)
        );
        assert_eq!(
            &session.output[shape + 84..shape + 88],
            &[0x80, 0x80, 0xff, 0x80]
        );
        assert_eq!(
            &session.output[shape + 88..shape + 96],
            &[0, 40, 0, 60, 0, 0, 0, 0]
        );
        assert_eq!(u32be(&session.output[shape + 96..]) as i32, POINTER_POS);
        assert_eq!(session.output.len(), shape + 100);
        next_cursor_frame(&mut session, true);
        assert!(session.output.is_empty());
    }

    #[test]
    fn cursor_updates_immediately_when_desktop_is_unchanged_and_caches_shape() {
        let mut session = cursor_session();
        next_cursor_frame(&mut session, false);
        session.desktop.cursor.as_mut().unwrap().x = 70;
        next_cursor_frame(&mut session, true);
        assert_eq!(u16be(&session.output[2..]), 1);
        assert_eq!(u32be(&session.output[12..]) as i32, POINTER_POS);
        assert_eq!(u16be(&session.output[4..]), 70);
        session.desktop.cursor.as_mut().unwrap().serial = 2;
        next_cursor_frame(&mut session, true);
        assert_eq!(u16be(&session.output[2..]), 1);
        assert_eq!(u32be(&session.output[12..]) as i32, RICH_CURSOR);
        session.desktop.cursor = None;
        next_cursor_frame(&mut session, true);
        assert_eq!(&session.output[..12], &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(session.output.len(), 16);
        next_cursor_frame(&mut session, true);
        assert!(session.output.is_empty());
        session.desktop.cursor = Some(test_cursor());
        next_cursor_frame(&mut session, true);
        assert_eq!(u16be(&session.output[2..]), 2);
    }

    #[test]
    fn cursor_resends_for_new_pixel_format_and_does_not_leak_to_raw_only_viewers() {
        let mut session = cursor_session();
        next_cursor_frame(&mut session, false);
        session
            .handle(&[
                0, 0, 0, 0, 16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0,
            ])
            .unwrap();
        next_cursor_frame(&mut session, true);
        assert_eq!(u16be(&session.output[2..]), 2);
        let shape = 16 + 40 * 40 * 2;
        assert_eq!(u32be(&session.output[shape + 8..]) as i32, RICH_CURSOR);
        assert_eq!(&session.output[shape + 12..shape + 48], &[31, 0].repeat(18));
        assert_eq!(session.output.len(), shape + 12 + 36 + 4);
        session.handle(&[2, 0, 0, 1, 0, 0, 0, 0]).unwrap();
        next_cursor_frame(&mut session, true);
        assert_eq!(u16be(&session.output[2..]), 1);
        assert_eq!(session.output.len(), 16 + 40 * 40 * 2);
    }

    #[test]
    fn invalid_cursor_buffers_and_hotspots_are_rejected_and_position_is_clamped() {
        let mut cursor = test_cursor();
        cursor.mask.pop();
        assert!(validate_cursor(&cursor).is_err());
        cursor = test_cursor();
        cursor.bgra.pop();
        assert!(validate_cursor(&cursor).is_err());
        cursor = test_cursor();
        cursor.hot_x = cursor.width;
        assert!(validate_cursor(&cursor).is_err());
        cursor = test_cursor();
        cursor.width = 257;
        assert!(validate_cursor(&cursor).is_err());
        let mut session = cursor_session();
        next_cursor_frame(&mut session, false);
        let cursor = session.desktop.cursor.as_mut().unwrap();
        cursor.x = u16::MAX;
        cursor.y = u16::MAX;
        next_cursor_frame(&mut session, true);
        assert_eq!(&session.output[4..8], &[3, 31, 2, 87]); // 799, 599
    }

    #[test]
    fn rejects_clipboard_overflow_unknown_messages_and_malformed_pixels() {
        let mut message = vec![6, 0, 0, 0];
        message.extend_from_slice(&i32::MIN.to_be_bytes());
        assert!(message_size(&message).is_err());
        assert!(message_size(&[255]).is_err());
        let mut pixel = PIXEL_FORMAT;
        pixel[10] = 32;
        assert!(PixelFormat::parse(&pixel).is_err());
    }

    #[test]
    fn raw_probe_only_contains_requested_rectangle_and_unchanged_frames_back_off() {
        let mut session = Session::new(Screen::default(), (800, 600)).unwrap();
        let request = [3, 0, 0, 120, 0, 120, 0, 40, 0, 40];
        session.handle(&request).unwrap();
        session.tick().unwrap();
        assert_eq!(session.output.len(), 16 + 40 * 40 * 4);
        assert_eq!(&session.output[4..12], &request[2..]);
        session.output.clear();
        let mut request = request;
        request[1] = 1;
        session.handle(&request).unwrap();
        session.last_frame -= Duration::from_secs(1);
        session.tick().unwrap();
        assert!(session.output.is_empty());
    }

    #[test]
    fn jpeg_only_transmits_changed_tiles() {
        let rect = Rect {
            x: 0,
            y: 0,
            width: 256,
            height: 128,
        };
        let previous = vec![0; 256 * 128 * 4];
        let mut pixels = previous.clone();
        pixels[0] = 255;
        let update = jpeg_update(rect, &pixels, &previous, 7).unwrap();
        assert_eq!(u16be(&update[2..]), 1);
        assert_eq!(u32be(&update[12..]) as i32, 7);
        assert_eq!(update[16], 0x90);
        assert_eq!(
            u16be(&jpeg_update(rect, &previous, &previous, 7).unwrap()[2..]),
            0
        );
    }

    #[test]
    fn utf8_clipboard_roundtrips_and_rejects_decompression_bombs() {
        let mut session = Session::new(Screen::default(), (800, 600)).unwrap();
        session.encodings.push(EXTENDED_CLIPBOARD);
        let text = "中文复制\nRemote Link";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder
            .write_all(&((text.len() + 1) as u32).to_be_bytes())
            .unwrap();
        encoder.write_all(text.as_bytes()).unwrap();
        encoder.write_all(&[0]).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut message = vec![6, 0, 0, 0];
        message.extend_from_slice(&(-(4 + compressed.len() as i32)).to_be_bytes());
        message.extend_from_slice(&(PROVIDE | TEXT).to_be_bytes());
        message.extend(compressed);
        session.handle(&message).unwrap();
        assert_eq!(session.desktop.text, text);
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&vec![0; MAX_CLIPBOARD + 10]).unwrap();
        let compressed = encoder.finish().unwrap();
        message.truncate(4);
        message.extend_from_slice(&(-(4 + compressed.len() as i32)).to_be_bytes());
        message.extend_from_slice(&(PROVIDE | TEXT).to_be_bytes());
        message.extend(compressed);
        assert!(session.handle(&message).is_err());
    }

    #[test]
    fn async_cursor_polls_on_worker_thread_and_never_on_input_thread() {
        struct AsyncCursorScreen {
            is_worker: bool,
            main_cursor_calls: Arc<AtomicUsize>,
            worker_cursor_calls: Arc<AtomicUsize>,
            cursor: Arc<Mutex<Option<Cursor>>>,
        }
        impl Desktop for AsyncCursorScreen {
            fn dimensions(&mut self) -> Result<(u16, u16)> {
                Ok((128, 128))
            }
            fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
                Ok([10, 20, 30, 0].repeat(rect.validate(128, 128)?))
            }
            fn key(&mut self, _: bool, _: u32) -> Result<()> {
                Ok(())
            }
            fn pointer(&mut self, _: u8, _: u16, _: u16) -> Result<()> {
                Ok(())
            }
            fn set_clipboard(&mut self, _: String) -> Result<()> {
                Ok(())
            }
            fn clipboard_changed(&mut self) -> Result<Option<String>> {
                Ok(None)
            }
            fn cursor(&mut self) -> Result<Option<Cursor>> {
                if self.is_worker {
                    self.worker_cursor_calls.fetch_add(1, Ordering::SeqCst);
                } else {
                    self.main_cursor_calls.fetch_add(1, Ordering::SeqCst);
                }
                Ok(self.cursor.lock().unwrap().clone())
            }
            fn frame_source(&self) -> Result<Option<Box<dyn Desktop + Send>>> {
                Ok(Some(Box::new(Self {
                    is_worker: true,
                    main_cursor_calls: self.main_cursor_calls.clone(),
                    worker_cursor_calls: self.worker_cursor_calls.clone(),
                    cursor: self.cursor.clone(),
                })))
            }
        }
        let main_calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::new(AtomicUsize::new(0));
        let cursor = Arc::new(Mutex::new(Some(test_cursor())));
        let mut session = Session::new(
            AsyncCursorScreen {
                is_worker: false,
                main_cursor_calls: main_calls.clone(),
                worker_cursor_calls: worker_calls.clone(),
                cursor,
            },
            (128, 128),
        )
        .unwrap();
        let mut encodings = vec![2, 0, 0, 2];
        encodings.extend_from_slice(&RICH_CURSOR.to_be_bytes());
        encodings.extend_from_slice(&POINTER_POS.to_be_bytes());
        session.handle(&encodings).unwrap();
        session.handle(&[3, 0, 0, 0, 0, 0, 0, 128, 0, 128]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while session.output.is_empty() && Instant::now() < deadline {
            session.tick().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(u16be(&session.output[2..]), 3); // raw rect + RICH_CURSOR + POINTER_POS
        assert_eq!(main_calls.load(Ordering::SeqCst), 0);
        assert!(worker_calls.load(Ordering::SeqCst) >= 1);
    }

    #[test]
    fn adaptive_frame_interval_backs_off_under_slow_xorg_capture() {
        let mut session = Session::new(Screen::default(), (800, 600)).unwrap();
        session.last_activity = Instant::now();
        session.last_capture_elapsed = Duration::from_millis(5);
        assert_eq!(session.frame_interval(), Duration::from_millis(16));
        session.last_capture_elapsed = Duration::from_millis(160);
        assert_eq!(session.frame_interval(), Duration::from_millis(40));
        session.last_capture_elapsed = Duration::from_millis(500);
        assert_eq!(session.frame_interval(), Duration::from_millis(60));
    }

    #[test]
    fn merge_changed_tiles_coalesces_large_updates_and_preserves_sparse_tiles() {
        // Sparse (<16 tiles) remains untouched.
        let sparse = vec![(0, 0, 128, 128), (128, 0, 128, 128)];
        assert_eq!(merge_changed_tiles(&sparse), sparse);

        // Full 3440x1440 (27x12 = 324 tiles) merges cleanly into 7x6 = 42 rects.
        let mut full = Vec::new();
        for top in (0u16..1440).step_by(128) {
            for left in (0u16..3440).step_by(128) {
                full.push((left, top, 128.min(3440 - left), 128.min(1440 - top)));
            }
        }
        assert_eq!(full.len(), 324);
        let merged = merge_changed_tiles(&full);
        assert_eq!(merged.len(), 42);
        let area: u64 = merged.iter().map(|&(_, _, w, h)| u64::from(w) * u64::from(h)).sum();
        assert_eq!(area, 3440u64 * 1440);
    }

    #[test]
    fn slow_capture_emits_bell_keepalive_without_dropping_pending_frame() {
        let (entered, ready) = mpsc::sync_channel(1);
        let (release, gate) = mpsc::sync_channel(1);
        let source = SlowFrame {
            entered,
            release: Arc::new(Mutex::new(gate)),
            first: Arc::new(AtomicBool::new(true)),
            keys: Arc::new(AtomicUsize::new(0)),
        };
        let mut session = Session::new(source, (800, 600)).unwrap();
        session.handle(&[3, 0, 0, 0, 0, 0, 0, 40, 0, 40]).unwrap();
        session.tick().unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        // Simulate 2.5s elapsed while worker is blocked on GPU readback.
        session.last_sent = Instant::now() - Duration::from_millis(2500);
        session.tick().unwrap();
        assert_eq!(session.output, vec![2], "1-byte RFB Bell liveness pulse");
        session.output.clear();
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while session.output.is_empty() && Instant::now() < deadline {
            session.tick().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(session.output[0], 0, "actual framebuffer update still arrives");
        assert_eq!(session.output.len(), 16 + 40 * 40 * 4);
    }

    #[test]
    fn dynamic_motion_quality_steps_down_during_scroll_and_refreshes_crisp_on_settle() {
        struct MotionScreen {
            frame_id: Arc<AtomicUsize>,
            moving: Arc<AtomicBool>,
        }
        impl Desktop for MotionScreen {
            fn dimensions(&mut self) -> Result<(u16, u16)> {
                Ok((1280, 768)) // 10 x 6 = 60 tiles
            }
            fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
                let id = if self.moving.load(Ordering::SeqCst) {
                    self.frame_id.fetch_add(1, Ordering::SeqCst) + 1
                } else {
                    self.frame_id.load(Ordering::SeqCst)
                };
                let count = rect.validate(1280, 768)?;
                // Textured gradient pattern so JPEG size clearly depends on quality.
                let mut buf = Vec::with_capacity(count * 4);
                for idx in 0..count {
                    let x = (idx % usize::from(rect.width)) as u8;
                    let y = (idx / usize::from(rect.width)) as u8;
                    let v = x.wrapping_mul(13).wrapping_add(y.wrapping_mul(29)).wrapping_add((id * 37) as u8);
                    buf.extend_from_slice(&[v, v ^ 0x55, v.wrapping_mul(3), 0]);
                }
                Ok(buf)
            }
            fn key(&mut self, _: bool, _: u32) -> Result<()> {
                Ok(())
            }
            fn pointer(&mut self, _: u8, _: u16, _: u16) -> Result<()> {
                Ok(())
            }
            fn set_clipboard(&mut self, _: String) -> Result<()> {
                Ok(())
            }
            fn clipboard_changed(&mut self) -> Result<Option<String>> {
                Ok(None)
            }
            fn frame_source(&self) -> Result<Option<Box<dyn Desktop + Send>>> {
                Ok(Some(Box::new(Self {
                    frame_id: self.frame_id.clone(),
                    moving: self.moving.clone(),
                })))
            }
        }
        let moving = Arc::new(AtomicBool::new(true));
        let mut session = Session::new(
            MotionScreen {
                frame_id: Arc::new(AtomicUsize::new(0)),
                moving: moving.clone(),
            },
            (1280, 768),
        )
        .unwrap();
        // Negotiate Tight (7) + quality 7 (-25).
        let mut encodings = vec![2, 0, 0, 2];
        encodings.extend_from_slice(&7i32.to_be_bytes());
        encodings.extend_from_slice(&(-25i32).to_be_bytes());
        session.handle(&encodings).unwrap();

        let mut sizes = Vec::new();
        for incremental in [0u8, 1, 1] {
            session.output.clear();
            session.last_frame = Instant::now() - Duration::from_secs(1);
            session
                .handle(&[3, incremental, 0, 0, 0, 0, 5, 0, 3, 0])
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while session.output.is_empty() && Instant::now() < deadline {
                session.tick().unwrap();
                thread::sleep(Duration::from_millis(1));
            }
            assert!(!session.output.is_empty());
            sizes.push(session.output.len());
        }
        // Frame 3 ran with stepped-down motion quality (smaller than Frame 1) and armed crisp refresh.
        assert!(sizes[2] < sizes[0], "motion quality should shrink frame: {sizes:?}");
        assert!(session.needs_crisp_refresh);

        // Stop motion: next incremental frame detects settle, then after 250ms triggers crisp full refresh.
        moving.store(false, Ordering::SeqCst);
        session.output.clear();
        session.last_frame = Instant::now() - Duration::from_secs(1);
        session.handle(&[3, 1, 0, 0, 0, 0, 5, 0, 3, 0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while session.heavy_motion_frames > 0 && Instant::now() < deadline {
            session.tick().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(session.heavy_motion_frames, 0);
        assert!(session.needs_crisp_refresh);

        session.last_motion_at = Instant::now() - Duration::from_millis(600);
        session.last_activity = Instant::now() - Duration::from_millis(600);
        session.last_frame = Instant::now() - Duration::from_secs(1);
        let deadline = Instant::now() + Duration::from_secs(3);
        while session.output.is_empty() && Instant::now() < deadline {
            session.tick().unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(!session.needs_crisp_refresh);
        assert!(
            session.output.len() > sizes[2],
            "crisp settle refresh should restore full quality ({} vs {})",
            session.output.len(),
            sizes[2]
        );
    }
}
