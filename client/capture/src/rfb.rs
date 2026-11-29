use crate::{
    invalid, operation_error, would_block_if_equal, Cursor, Desktop, Rect, Result, MAX_CLIPBOARD,
    MAX_PIXELS,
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
}
impl FrameJob {
    fn run(mut self, source: &mut dyn Desktop) -> Result<Frame> {
        let dimensions = source.dimensions()?;
        if dimensions != self.dimensions {
            self.previous.clear();
            return Ok(Frame {
                job: self,
                dimensions,
                pixels: Vec::new(),
                unchanged: false,
                encoded: Vec::new(),
            });
        }
        if self.incremental
            && self.previous.len() == self.rect.validate(dimensions.0, dimensions.1)? * 4
            && !source.frame_changed()?
        {
            // Move, do not clone, the last frame. Static desktops still return
            // to the session loop for cursor updates and the bounded idle reply.
            let pixels = std::mem::take(&mut self.previous);
            return Ok(Frame {
                job: self,
                dimensions,
                pixels,
                unchanged: true,
                encoded: Vec::new(),
            });
        }
        let pixels = source
            .capture(self.rect)
            .map_err(|error| operation_error("capture_frame", error))?;
        if pixels.len() != self.rect.validate(dimensions.0, dimensions.1)? * 4 {
            return Err(invalid("invalid capture buffer").into());
        }
        let unchanged = pixels == self.previous;
        let encoded = if self.incremental && unchanged {
            Vec::new()
        } else if let Some(quality) = self.quality {
            jpeg_update(self.rect, &pixels, &self.previous, quality)?
        } else {
            let mut output = vec![0, 0, 0, 1];
            rectangle_header(&mut output, self.rect, 0);
            self.pixel.raw(&pixels, &mut output);
            output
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
                    .is_some_and(|at| at.elapsed() > Duration::from_secs(30))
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
    pub output: Vec<u8>,
}

impl<D: Desktop> Session<D> {
    pub fn new(desktop: D, dimensions: (u16, u16)) -> Result<Self> {
        let frame_worker = desktop.frame_source()?.map(FrameWorker::new).transpose()?;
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
            last_frame: Instant::now() - Duration::from_secs(1),
            last_sent: Instant::now(),
            output: Vec::new(),
        })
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
                self.desktop.key(message[1] != 0, u32be(&message[4..]))?;
            }
            5 => {
                if self.read_only {
                    return Err(invalid("read-only session rejects pointer input").into());
                }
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
        if !self.output.is_empty() || self.last_frame.elapsed() < Duration::from_millis(50) {
            return Ok(());
        }
        if self.frame_worker.is_some() {
            return self.tick_async_frame();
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
            } else if frame.dimensions != self.dimensions {
                self.resize_frame(frame.dimensions)?;
                return Ok(());
            } else {
                let cursor = self.cursor_update()?;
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
        if !self.output.is_empty() || self.frame_worker.as_ref().unwrap().started.is_some() {
            return Ok(());
        }
        let Some((rect, incremental)) = self.request else {
            return Ok(());
        };
        let dimensions = self.desktop.dimensions()?;
        if dimensions != self.dimensions {
            self.resize_frame(dimensions)?;
            return Ok(());
        }
        let same_rect = self.previous_rect == Some(rect);
        let job = FrameJob {
            rect,
            dimensions,
            incremental,
            generation: self.format_generation,
            pixel: self.pixel,
            quality: self
                .encodings
                .contains(&7)
                .then(|| {
                    self.encodings
                        .iter()
                        .find(|encoding| (-32..=-23).contains(*encoding))
                        .map(|encoding| (encoding + 32) as u8)
                })
                .flatten(),
            previous: if same_rect && incremental {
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
        Ok(())
    }

    fn cursor_update(&mut self) -> Result<Vec<u8>> {
        let mut output = vec![0; 4];
        let shape = self.encodings.contains(&RICH_CURSOR);
        let position = self.encodings.contains(&POINTER_POS);
        if !shape && !position {
            return Ok(output);
        }
        let cursor = self
            .desktop
            .cursor()
            .map_err(|error| operation_error("cursor_shape", error))?;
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

fn jpeg_update(rect: Rect, bgra: &[u8], previous: &[u8], quality: u8) -> Result<Vec<u8>> {
    let mut result = vec![0; 4];
    let mut count = 0u16;
    let stride = usize::from(rect.width) * 4;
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
            if !changed {
                continue;
            }
            // A blinking caret must not allocate/convert RGB for every other
            // tile of a large screen. Encode only the tiles that changed.
            let mut rgb = Vec::with_capacity(usize::from(width) * usize::from(height) * 3);
            for row in top..top + height {
                let start = usize::from(row) * stride + usize::from(left) * 4;
                let end = start + usize::from(width) * 4;
                for pixel in bgra[start..end].as_chunks::<4>().0 {
                    rgb.extend([pixel[2], pixel[1], pixel[0]]);
                }
            }
            let mut jpeg = Vec::new();
            JpegEncoder::new_with_quality(&mut jpeg, 35 + quality.min(9) * 6).encode(
                &rgb,
                u32::from(width),
                u32::from(height),
                ExtendedColorType::Rgb8,
            )?;
            rectangle_header(
                &mut result,
                Rect {
                    x: rect.x + left,
                    y: rect.y + top,
                    width,
                    height,
                },
                7,
            );
            result.push(0x90);
            compact_length(&mut result, jpeg.len())?;
            result.extend(jpeg);
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid("too many tiles"))?;
        }
    }
    result[2..4].copy_from_slice(&count.to_be_bytes());
    Ok(result)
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
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(length) => {
                input.extend_from_slice(&buffer[..length]);
                last_progress = Instant::now();
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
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
        if written < session.output.len() {
            match stream.write(&session.output[written..]) {
                Ok(0) => return Ok(()),
                Ok(length) => {
                    written += length;
                    last_progress = Instant::now();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
            }
            if written == session.output.len() {
                session.output.clear();
                written = 0;
            }
        }
        if desktop_backlog_stalled(
            !input.is_empty(),
            written < session.output.len(),
            last_progress.elapsed(),
        ) {
            return Err(invalid("stalled desktop peer").into());
        }
        std::thread::sleep(Duration::from_millis(4));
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
}
