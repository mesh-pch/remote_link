use crate::{
    input::{Input, InputQueue},
    invalid, Cursor, Desktop, DirtyRegion, Rect, Result, MAX_CLIPBOARD,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::File,
    os::unix::{fs::FileExt, net::UnixStream},
    time::{Duration, Instant},
};
use x11rb::{
    connection::Connection,
    protocol::{
        damage::{ConnectionExt as _, ReportLevel},
        shm::ConnectionExt as _,
        xfixes::ConnectionExt as _,
        xproto::*,
        xtest::ConnectionExt as _,
        Event,
    },
    rust_connection::{DefaultStream, RustConnection},
    wrapper::ConnectionExt as _,
};

struct ShmBuffer {
    seg: u32,
    file: File,
    capacity: usize,
}

pub fn local_display(value: &str) -> Result<(u16, usize)> {
    let value = value
        .strip_prefix(':')
        .or_else(|| value.strip_prefix("unix:"))
        .ok_or_else(|| invalid("capture requires a local Unix X11 display"))?;
    let (number, screen) = value.split_once('.').unwrap_or((value, "0"));
    if number.is_empty()
        || !number.bytes().all(|byte| byte.is_ascii_digit())
        || screen.is_empty()
        || !screen.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid("invalid local display").into());
    }
    Ok((number.parse()?, screen.parse()?))
}

struct Atoms {
    clipboard: Atom,
    utf8: Atom,
    targets: Atom,
    property: Atom,
}

const SCRATCH_KEYCODES: usize = 8;

fn valid_keysym(keysym: u32) -> bool {
    if keysym == 0 || keysym > 0x1fff_ffff {
        return false;
    }
    if (keysym & 0xff00_0000) == 0x0100_0000 {
        return char::from_u32(keysym & 0x00ff_ffff).is_some();
    }
    true
}

struct KeyMapper {
    minimum_keycode: u8,
    keysyms_per_keycode: u8,
    keysyms: Vec<u32>,
    shift_keycode: u8,
    shifted: usize,
    pressed: BTreeMap<u32, (u8, bool)>,
    scratch_codes: Vec<u8>,
    scratch_next: usize,
}

impl KeyMapper {
    fn new(minimum_keycode: u8, keysyms_per_keycode: u8, keysyms: Vec<u32>) -> Result<Self> {
        if keysyms_per_keycode == 0 {
            return Err(invalid("empty X11 key mapping").into());
        }
        let width = usize::from(keysyms_per_keycode);
        let shift_keycode = keysyms
            .chunks(width)
            .enumerate()
            .find_map(|(index, symbols)| {
                u8::try_from(usize::from(minimum_keycode) + index)
                    .ok()
                    .filter(|_| symbols.contains(&0xffe1))
            })
            .ok_or_else(|| invalid("X11 shift mapping missing"))?;
        let scratch_codes = keysyms
            .chunks(width)
            .enumerate()
            .rev()
            .filter_map(|(index, symbols)| {
                let code = u8::try_from(usize::from(minimum_keycode) + index).ok()?;
                (code != shift_keycode && symbols.iter().all(|&symbol| symbol == 0)).then_some(code)
            })
            .take(SCRATCH_KEYCODES)
            .collect();
        Ok(Self {
            minimum_keycode,
            keysyms_per_keycode,
            keysyms,
            shift_keycode,
            shifted: 0,
            pressed: BTreeMap::new(),
            scratch_codes,
            scratch_next: 0,
        })
    }

    fn update_mapping(&mut self, keysyms_per_keycode: u8, keysyms: Vec<u32>) {
        if keysyms_per_keycode == 0 {
            return;
        }
        let width = usize::from(keysyms_per_keycode);
        self.keysyms_per_keycode = keysyms_per_keycode;
        self.keysyms = keysyms;
        if let Some(code) = self
            .keysyms
            .chunks(width)
            .enumerate()
            .find_map(|(index, symbols)| {
                let code = u8::try_from(usize::from(self.minimum_keycode) + index).ok()?;
                (!self.scratch_codes.contains(&code) && symbols.contains(&0xffe1)).then_some(code)
            })
        {
            self.shift_keycode = code;
        }
        self.scratch_codes.retain(|&code| code != self.shift_keycode);
        if self.scratch_codes.len() < SCRATCH_KEYCODES {
            for (index, symbols) in self.keysyms.chunks(width).enumerate().rev() {
                if self.scratch_codes.len() >= SCRATCH_KEYCODES {
                    break;
                }
                if let Ok(code) = u8::try_from(usize::from(self.minimum_keycode) + index) {
                    if code != self.shift_keycode
                        && !self.scratch_codes.contains(&code)
                        && symbols.iter().all(|&symbol| symbol == 0)
                    {
                        self.scratch_codes.push(code);
                    }
                }
            }
        }
        if self.scratch_codes.is_empty() {
            self.scratch_next = 0;
        } else {
            self.scratch_next %= self.scratch_codes.len();
        }
    }

    fn find_static(&self, keysym: u32) -> Option<(u8, bool)> {
        // Core X11 columns >= 2 require Mode_switch/XKB group or Level-3 state
        // whose column layout varies across servers; unmapped and Level-3
        // keysyms bind an unused scratch keycode directly so XTest emits them.
        let width = usize::from(self.keysyms_per_keycode);
        for column in 0..width.min(2) {
            for (index, symbols) in self.keysyms.chunks(width).enumerate() {
                let Ok(code) = u8::try_from(usize::from(self.minimum_keycode) + index) else {
                    continue;
                };
                if self.scratch_codes.contains(&code) {
                    continue;
                }
                if symbols.get(column) == Some(&keysym) {
                    return Some((code, column == 1));
                }
            }
        }
        None
    }

    fn allocate_scratch(&mut self) -> Option<u8> {
        let len = self.scratch_codes.len();
        for offset in 0..len {
            let index = (self.scratch_next + offset) % len;
            let code = self.scratch_codes[index];
            if !self.pressed.values().any(|(pressed, _)| *pressed == code) {
                self.scratch_next = (index + 1) % len;
                return Some(code);
            }
        }
        None
    }

    fn scratch_syms(&self, keysym: u32) -> Vec<u32> {
        vec![keysym; usize::from(self.keysyms_per_keycode)]
    }

    fn plan_key(&mut self, down: bool, keysym: u32) -> Vec<Input> {
        let mut events = Vec::new();
        if !valid_keysym(keysym) {
            return events;
        }
        if !down {
            if let Some((code, shifted)) = self.pressed.remove(&keysym) {
                events.push(Input::Key {
                    code,
                    down: false,
                    keysym: None,
                });
                if shifted {
                    self.shifted = self.shifted.saturating_sub(1);
                    if self.shifted == 0 {
                        events.push(Input::Key {
                            code: self.shift_keycode,
                            down: false,
                            keysym: None,
                        });
                    }
                }
            }
        } else if let Some((code, _)) = self.pressed.get(&keysym) {
            events.push(Input::Key {
                code: *code,
                down: true,
                keysym: None,
            });
        } else if let Some((code, needs_shift)) = self.find_static(keysym) {
            let shifted = needs_shift
                && !self
                    .pressed
                    .values()
                    .any(|(code, _)| *code == self.shift_keycode);
            if shifted {
                events.push(Input::Key {
                    code: self.shift_keycode,
                    down: true,
                    keysym: None,
                });
                self.shifted += 1;
            }
            events.push(Input::Key {
                code,
                down: true,
                keysym: None,
            });
            self.pressed.insert(keysym, (code, shifted));
        } else if let Some(code) = self.allocate_scratch() {
            events.push(Input::Key {
                code,
                down: true,
                keysym: Some(keysym),
            });
            self.pressed.insert(keysym, (code, false));
        }
        events
    }
}

pub struct Capture {
    connection: RustConnection,
    root: Window,
    visual: Visualtype,
    window: Window,
    atoms: Atoms,
    clipboard: String,
    clipboard_owner: Window,
    selection_pending: bool,
    selection_at: Instant,
    clipboard_at: Instant,
    keys: KeyMapper,
    dirty_scratch: BTreeSet<u8>,
    scratch_bound: BTreeMap<u8, u32>,
    pending_self_mapping_notifies: usize,
    input: InputQueue,
    held_keys: BTreeSet<u8>,
    buttons: u8,
    last_input: Instant,
    damage: Option<u32>,
    dirty_area: Option<Rect>,
    damage_precleared: bool,
    shm_supported: bool,
    shm: Option<ShmBuffer>,
    last_capture: Instant,
    last_full_capture: Instant,
    cached_dimensions: Option<((u16, u16), Instant)>,
}

impl Capture {
    pub fn new() -> Result<Self> {
        let display = env::var("DISPLAY")?;
        let (number, screen_number) = local_display(&display)?;
        let stream = UnixStream::connect(format!("/tmp/.X11-unix/X{number}"))?;
        let (stream, (family, address)) = DefaultStream::from_unix_stream(stream)?;
        let (auth_name, auth_data) = x11rb_protocol::xauth::get_auth(family, &address, number)?
            .ok_or_else(|| invalid("local X11 authorization missing"))?;
        let connection = RustConnection::connect_to_stream_with_auth_info(
            stream,
            screen_number,
            auth_name,
            auth_data,
        )?;
        let setup = connection.setup();
        let screen = setup
            .roots
            .get(screen_number)
            .ok_or_else(|| invalid("X11 screen not found"))?;
        let root = screen.root;
        let visual = screen
            .allowed_depths
            .iter()
            .flat_map(|depth| &depth.visuals)
            .find(|visual| visual.visual_id == screen.root_visual)
            .copied()
            .ok_or_else(|| invalid("unsupported root visual"))?;
        if visual.class != VisualClass::TRUE_COLOR {
            return Err(invalid("true colour X11 required").into());
        }
        let minimum_keycode = setup.min_keycode;
        let mapping = connection
            .get_keyboard_mapping(minimum_keycode, setup.max_keycode - minimum_keycode + 1)?
            .reply()?;
        let keys = KeyMapper::new(minimum_keycode, mapping.keysyms_per_keycode, mapping.keysyms)?;
        connection.xtest_get_version(2, 2)?.reply()?;
        connection.xfixes_query_version(2, 0)?.reply()?;
        let atom = |name: &[u8]| -> Result<Atom> {
            Ok(connection.intern_atom(false, name)?.reply()?.atom)
        };
        let atoms = Atoms {
            clipboard: atom(b"CLIPBOARD")?,
            utf8: atom(b"UTF8_STRING")?,
            targets: atom(b"TARGETS")?,
            property: atom(b"REMOTE_LINK_CLIPBOARD")?,
        };
        let window = connection.generate_id()?;
        connection
            .create_window(
                0,
                window,
                root,
                0,
                0,
                1,
                1,
                0,
                WindowClass::INPUT_ONLY,
                0,
                &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
            )?
            .check()?;
        connection.flush()?;
        let initial_dimensions = (screen.width_in_pixels, screen.height_in_pixels);
        let now = Instant::now();
        Ok(Self {
            connection,
            root,
            visual,
            window,
            atoms,
            clipboard: String::new(),
            clipboard_owner: 0,
            selection_pending: false,
            selection_at: now,
            clipboard_at: now - Duration::from_secs(1),
            keys,
            dirty_scratch: BTreeSet::new(),
            scratch_bound: BTreeMap::new(),
            pending_self_mapping_notifies: 0,
            input: InputQueue::default(),
            held_keys: BTreeSet::new(),
            buttons: 0,
            last_input: now - Duration::from_secs(1),
            damage: None,
            dirty_area: None,
            damage_precleared: false,
            shm_supported: false,
            shm: None,
            last_capture: now,
            last_full_capture: now,
            cached_dimensions: Some((initial_dimensions, now)),
        })
    }

    fn pointer_bounds(&mut self) -> Result<(u16, u16)> {
        if let Some((dims, at)) = self.cached_dimensions {
            if at.elapsed() < Duration::from_secs(10) {
                return Ok(dims);
            }
        }
        self.dimensions()
    }

    fn ensure_shm(&mut self, bytes: usize) -> Result<Option<u32>> {
        if !self.shm_supported || bytes == 0 {
            return Ok(None);
        }
        if let Some(shm) = &self.shm {
            if shm.capacity >= bytes {
                return Ok(Some(shm.seg));
            }
        }
        if let Some(old) = self.shm.take() {
            let _ = self.connection.shm_detach(old.seg);
        }
        // Round up to 4 MiB chunks to avoid re-attaching across varying dirty rects.
        let capacity = bytes.div_ceil(4 * 1024 * 1024) * (4 * 1024 * 1024);
        let fd = match rustix::fs::memfd_create(
            c"remote-link-shm",
            rustix::fs::MemfdFlags::CLOEXEC,
        ) {
            Ok(fd) => fd,
            Err(_) => {
                self.shm_supported = false;
                return Ok(None);
            }
        };
        if rustix::fs::ftruncate(&fd, capacity as u64).is_err() {
            self.shm_supported = false;
            return Ok(None);
        }
        let Ok(dup) = fd.try_clone() else {
            self.shm_supported = false;
            return Ok(None);
        };
        let seg = self.connection.generate_id()?;
        if self
            .connection
            .shm_attach_fd(seg, dup, false)?
            .check()
            .is_err()
        {
            self.shm_supported = false;
            return Ok(None);
        }
        self.shm = Some(ShmBuffer {
            seg,
            file: File::from(fd),
            capacity,
        });
        Ok(Some(seg))
    }

    fn drain_damage(&mut self, damage: u32, bounds: (u16, u16)) -> Result<bool> {
        let mut overflow = false;
        for count in 0..=65536usize {
            match self.connection.poll_for_event()? {
                Some(Event::DamageNotify(event)) if event.damage == damage => {
                    if count < 65536 {
                        self.dirty_area = union_damage(self.dirty_area, event.area, bounds);
                    } else {
                        overflow = true;
                        break;
                    }
                }
                Some(_) => {}
                None => break,
            }
        }
        if overflow {
            // Drain any remaining queued events so the X11 buffer cannot lag.
            while self.connection.poll_for_event()?.is_some() {}
        }
        Ok(overflow)
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) -> Result<()> {
        // XTest availability is verified at startup. Avoid synchronous XSync
        // round-trips per keystroke/click that stall 200-500ms when Xorg is busy
        // under heavy GPU load; apply_input() flushes the batch once.
        self.connection
            .xtest_fake_input(kind, detail, 0, self.root, x, y, 0)?
            .ignore_error();
        Ok(())
    }

    fn apply_input(&mut self) -> Result<()> {
        for _ in 0..64 {
            let Some(event) = self.input.pop(Instant::now()) else {
                break;
            };
            match event {
                Input::Key { code, down, keysym } => {
                    if let Some(keysym) = keysym {
                        if self.scratch_bound.get(&code) != Some(&keysym) {
                            let syms = self.keys.scratch_syms(keysym);
                            // Same-connection X11 requests execute strictly in FIFO
                            // order, so ChangeKeyboardMapping takes effect before
                            // the immediately following XTest key press without a
                            // blocking round-trip sync.
                            self.connection
                                .change_keyboard_mapping(
                                    1,
                                    code,
                                    self.keys.keysyms_per_keycode,
                                    &syms,
                                )?
                                .ignore_error();
                            self.dirty_scratch.insert(code);
                            self.scratch_bound.insert(code, keysym);
                            self.pending_self_mapping_notifies =
                                self.pending_self_mapping_notifies.saturating_add(1);
                        }
                    }
                    self.fake(
                        if down {
                            KEY_PRESS_EVENT
                        } else {
                            KEY_RELEASE_EVENT
                        },
                        code,
                        0,
                        0,
                    )?;
                    if down {
                        self.held_keys.insert(code);
                    } else {
                        self.held_keys.remove(&code);
                    }
                }
                Input::Pointer { mask, x, y } => self.apply_pointer(mask, x, y)?,
                Input::Clipboard(text) => self.apply_clipboard(text)?,
            }
        }
        self.connection.flush()?;
        Ok(())
    }

    fn apply_pointer(&mut self, mask: u8, x: u16, y: u16) -> Result<()> {
        let (width, height) = self.pointer_bounds()?;
        if width == 0 || height == 0 {
            return Ok(());
        }
        let in_bounds = x < width && y < height;
        if in_bounds {
            // High-frequency pointer motion is flushed at the end of apply_input()
            // without blocking on a per-event synchronous X11 round-trip.
            self.connection
                .xtest_fake_input(MOTION_NOTIFY_EVENT, 0, 0, self.root, x as i16, y as i16, 0)?
                .ignore_error();
        }
        // Out-of-bounds coordinates (e.g. during a display resize) still release
        // held buttons so X11 can never stay stuck with a pressed mouse button.
        let target_mask = if in_bounds { mask } else { self.buttons & mask };
        for index in 0..8 {
            if (target_mask ^ self.buttons) & (1 << index) != 0 {
                self.fake(
                    if target_mask & (1 << index) != 0 {
                        BUTTON_PRESS_EVENT
                    } else {
                        BUTTON_RELEASE_EVENT
                    },
                    index + 1,
                    0,
                    0,
                )?;
            }
        }
        self.buttons = target_mask;
        Ok(())
    }

    fn apply_clipboard(&mut self, text: String) -> Result<()> {
        self.clipboard = text;
        self.connection
            .set_selection_owner(self.window, self.atoms.clipboard, 0u32)?
            .check()?;
        self.clipboard_owner = self.window;
        self.selection_pending = false;
        Ok(())
    }

    fn selection_request(&self, event: SelectionRequestEvent) -> Result<()> {
        if event.selection != self.atoms.clipboard {
            return Ok(());
        }
        let property = if event.property == 0 {
            event.target
        } else {
            event.property
        };
        let accepted = if event.target == self.atoms.targets {
            self.connection
                .change_property32(
                    PropMode::REPLACE,
                    event.requestor,
                    property,
                    AtomEnum::ATOM,
                    &[self.atoms.targets, self.atoms.utf8, AtomEnum::STRING.into()],
                )?
                .check()
                .is_ok()
        } else if event.target == self.atoms.utf8 {
            self.connection
                .change_property8(
                    PropMode::REPLACE,
                    event.requestor,
                    property,
                    self.atoms.utf8,
                    self.clipboard.as_bytes(),
                )?
                .check()
                .is_ok()
        } else if event.target == u32::from(AtomEnum::STRING) {
            let bytes: Vec<u8> = self
                .clipboard
                .chars()
                .map(|char| u8::try_from(u32::from(char)).unwrap_or(b'?'))
                .collect();
            self.connection
                .change_property8(
                    PropMode::REPLACE,
                    event.requestor,
                    property,
                    AtomEnum::STRING,
                    &bytes,
                )?
                .check()
                .is_ok()
        } else {
            false
        };
        // The requestor can disappear while an application/window is closed.
        // That is a per-event error, not a fatal capture error.
        let reply = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: event.time,
            requestor: event.requestor,
            selection: event.selection,
            target: event.target,
            property: if accepted { property } else { 0 },
        };
        let _ = self
            .connection
            .send_event(false, event.requestor, EventMask::NO_EVENT, reply)?
            .check();
        Ok(())
    }

    fn events(&mut self) -> Result<Option<String>> {
        let mut changed = None;
        let mut mapping_changed = false;
        for _ in 0..128 {
            let Some(event) = self.connection.poll_for_event()? else {
                break;
            };
            match event {
                Event::SelectionRequest(event) => self.selection_request(event)?,
                Event::SelectionNotify(event)
                    if event.requestor == self.window
                        && event.selection == self.atoms.clipboard =>
                {
                    self.selection_pending = false;
                    if event.property == 0 {
                        continue;
                    }
                    let value = self
                        .connection
                        .get_property(
                            true,
                            self.window,
                            self.atoms.property,
                            AtomEnum::ANY,
                            0,
                            (MAX_CLIPBOARD / 4 + 1) as u32,
                        )?
                        .reply()?;
                    if value.type_ == self.atoms.utf8
                        && value.format == 8
                        && value.bytes_after == 0
                        && value.value.len() <= MAX_CLIPBOARD
                    {
                        if let Ok(text) = String::from_utf8(value.value) {
                            if text != self.clipboard {
                                self.clipboard = text.clone();
                                changed = Some(text);
                            }
                        }
                    }
                    // Large INCR selections are deliberately not accepted.
                    self.connection
                        .delete_property(self.window, self.atoms.property)?
                        .check()?;
                }
                Event::MappingNotify(_) => {
                    if self.pending_self_mapping_notifies > 0 {
                        self.pending_self_mapping_notifies -= 1;
                    } else {
                        mapping_changed = true;
                    }
                }
                _ => {}
            }
        }
        if mapping_changed {
            self.scratch_bound.clear();
            let reply = self
                .connection
                .get_keyboard_mapping(
                    self.keys.minimum_keycode,
                    self.connection.setup().max_keycode - self.keys.minimum_keycode + 1,
                )?
                .reply()?;
            self.keys
                .update_mapping(reply.keysyms_per_keycode, reply.keysyms);
        }
        Ok(changed)
    }
}

impl Desktop for Capture {
    fn frame_source(&self) -> Result<Option<Box<dyn Desktop + Send>>> {
        // Separate owner-authorized Unix X11 connection, never a remote
        // DISPLAY or a change to the user's input method/settings.
        let mut source = Self::new()?;
        if source
            .connection
            .query_extension(b"DAMAGE")?
            .reply()?
            .present
        {
            let version = source.connection.damage_query_version(1, 1)?.reply()?;
            if version.major_version == 1 {
                let damage = source.connection.generate_id()?;
                source
                    .connection
                    .damage_create(damage, source.root, ReportLevel::BOUNDING_BOX)?
                    .check()?;
                source.damage = Some(damage);
            }
        }
        if let Ok(ext) = source.connection.query_extension(b"MIT-SHM") {
            if let Ok(ext_reply) = ext.reply() {
                if ext_reply.present {
                    if let Ok(ver) = source.connection.shm_query_version() {
                        if let Ok(ver_reply) = ver.reply() {
                            if ver_reply.major_version > 1
                                || (ver_reply.major_version == 1 && ver_reply.minor_version >= 2)
                            {
                                source.shm_supported = true;
                            }
                        }
                    }
                }
            }
        }
        Ok(Some(Box::new(source)))
    }
    fn frame_changed(&mut self) -> Result<bool> {
        let Some(damage) = self.damage else {
            return Ok(true); // No DAMAGE extension: preserve normal frame rate.
        };
        let bounds = self.pointer_bounds()?;
        let overflow = self.drain_damage(damage, bounds)?;
        // Some direct-rendering drivers under-report damage. Periodically
        // sample anyway; the optimization can never freeze the framebuffer.
        Ok(overflow
            || self.dirty_area.is_some()
            || self.last_capture.elapsed() >= Duration::from_secs(5))
    }
    fn dirty_region(&mut self, rect: Rect) -> Result<DirtyRegion> {
        let Some(damage) = self.damage else {
            return Ok(DirtyRegion::Full);
        };
        let bounds = self.pointer_bounds()?;
        if self.drain_damage(damage, bounds)? {
            self.dirty_area = None;
            self.damage_precleared = false;
            return Ok(DirtyRegion::Full);
        }
        if self.dirty_area.is_none() {
            if self.last_capture.elapsed() >= Duration::from_secs(5) {
                self.damage_precleared = false;
                return Ok(DirtyRegion::Full);
            }
            return Ok(DirtyRegion::Unchanged);
        }
        // Periodically perform a full reconciliation capture so drivers that
        // under-report direct rendering damage can never leave stale pixels,
        // without forcing expensive full-screen readbacks every few seconds.
        if self.last_full_capture.elapsed() >= Duration::from_secs(30) {
            self.dirty_area = None;
            self.damage_precleared = false;
            return Ok(DirtyRegion::Full);
        }
        // Atomically clear server damage and sync before reading the final
        // DamageNotify events so no drawing prior to this barrier is missed,
        // while drawing after the barrier remains dirty for the next frame.
        self.connection
            .damage_subtract(damage, 0u32, 0u32)?
            .check()?;
        if self.drain_damage(damage, bounds)? {
            self.dirty_area = None;
            self.damage_precleared = true;
            return Ok(DirtyRegion::Full);
        }
        let Some(bbox) = self.dirty_area.take() else {
            self.damage_precleared = true;
            return Ok(DirtyRegion::Full);
        };
        let Some(clamped) = intersect_rect(bbox, rect) else {
            return Ok(DirtyRegion::Unchanged);
        };
        self.damage_precleared = true;
        let dirty_pixels = u64::from(clamped.width) * u64::from(clamped.height);
        let full_pixels = u64::from(rect.width) * u64::from(rect.height);
        if dirty_pixels * 100 >= full_pixels * 65 {
            Ok(DirtyRegion::Full)
        } else {
            Ok(DirtyRegion::Region(clamped))
        }
    }
    fn cursor(&mut self) -> Result<Option<Cursor>> {
        cursor_reply(self.connection.xfixes_get_cursor_image()?.reply())
    }
    fn dimensions(&mut self) -> Result<(u16, u16)> {
        let geometry = self.connection.get_geometry(self.root)?.reply()?;
        Rect {
            x: 0,
            y: 0,
            width: geometry.width,
            height: geometry.height,
        }
        .validate(geometry.width, geometry.height)?;
        if geometry.width > 8192 || geometry.height > 8192 {
            return Err(invalid("display exceeds capture limits").into());
        }
        let dims = (geometry.width, geometry.height);
        self.cached_dimensions = Some((dims, Instant::now()));
        Ok(dims)
    }

    fn capture(&mut self, rect: Rect) -> Result<Vec<u8>> {
        let dimensions = match self.cached_dimensions {
            Some((dims, at)) if at.elapsed() < Duration::from_millis(250) => dims,
            _ => self.dimensions()?,
        };
        let count = rect.validate(dimensions.0, dimensions.1)?;
        let precleared = std::mem::replace(&mut self.damage_precleared, false);
        if let Some(damage) = self.damage {
            if !precleared {
                // Clear BEFORE GetImage on the same FIFO X11 connection without
                // a redundant sync round-trip: drawing after this request stays
                // dirty for the next sample, including drawing during encode.
                self.connection
                    .damage_subtract(damage, 0u32, 0u32)?
                    .ignore_error();
                self.dirty_area = None;
            }
        }
        let (image_depth, image_data) = {
            let root_depth = self
                .connection
                .setup()
                .roots
                .iter()
                .find(|screen| screen.root == self.root)
                .map(|screen| screen.root_depth)
                .unwrap_or(24);
            let shm_format = self
                .connection
                .setup()
                .pixmap_formats
                .iter()
                .find(|format| format.depth == root_depth)
                .copied();
            let shm_result = if let Some(format) = shm_format {
                let row_stride = (usize::from(rect.width) * usize::from(format.bits_per_pixel))
                    .div_ceil(usize::from(format.scanline_pad))
                    * usize::from(format.scanline_pad / 8);
                let total_bytes = row_stride * usize::from(rect.height);
                // Perform a single MIT-SHM readback per frame: under 100% CUDA
                // load each shm_get_image waits on a GPU fence, so splitting a
                // frame into 12 strips multiplies fence waits by 12x (158ms vs
                // 1371ms+). One SHM readback keeps GPU stalls bounded and fast.
                if let Some(seg) = self.ensure_shm(total_bytes)? {
                    match self
                        .connection
                        .shm_get_image(
                            self.root,
                            rect.x as i16,
                            rect.y as i16,
                            rect.width,
                            rect.height,
                            u32::MAX,
                            ImageFormat::Z_PIXMAP.into(),
                            seg,
                            0,
                        )?
                        .reply()
                    {
                        Ok(reply) if reply.depth == root_depth => {
                            let mut buf = vec![0u8; total_bytes];
                            if let Some(shm) = &self.shm {
                                shm.file.read_exact_at(&mut buf, 0)?;
                                Some((reply.depth, buf))
                            } else {
                                None
                            }
                        }
                        Ok(_) | Err(_) => {
                            self.shm_supported = false;
                            if let Some(old) = self.shm.take() {
                                let _ = self.connection.shm_detach(old.seg);
                            }
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(captured) = shm_result {
                captured
            } else {
                let image = self
                    .connection
                    .get_image(
                        ImageFormat::Z_PIXMAP,
                        self.root,
                        rect.x as i16,
                        rect.y as i16,
                        rect.width,
                        rect.height,
                        u32::MAX,
                    )?
                    .reply()?;
                (image.depth, image.data)
            }
        };
        let format = self
            .connection
            .setup()
            .pixmap_formats
            .iter()
            .find(|format| format.depth == image_depth)
            .ok_or_else(|| invalid("unknown capture depth"))?;
        if !matches!(format.bits_per_pixel, 16 | 24 | 32)
            || !matches!(format.scanline_pad, 8 | 16 | 32)
        {
            return Err(invalid("unsupported X11 pixel packing").into());
        }
        let pixel_bytes = usize::from(format.bits_per_pixel / 8);
        let stride = (usize::from(rect.width) * usize::from(format.bits_per_pixel))
            .div_ceil(usize::from(format.scanline_pad))
            * usize::from(format.scanline_pad / 8);
        if image_data.len() < stride * usize::from(rect.height) {
            return Err(invalid("short X11 capture reply").into());
        }
        let big = self.connection.setup().image_byte_order == ImageOrder::MSB_FIRST;
        let now = Instant::now();
        self.last_capture = now;
        if rect.x == 0 && rect.y == 0 && rect.width == dimensions.0 && rect.height == dimensions.1 {
            self.last_full_capture = now;
        }
        // Common X11 layout is already BGRX. Avoid three integer divisions per
        // pixel and a second full-screen allocation; normalize unused X bytes
        // so padding cannot masquerade as changed screen content.
        if !big
            && pixel_bytes == 4
            && stride == usize::from(rect.width) * 4
            && (
                self.visual.blue_mask,
                self.visual.green_mask,
                self.visual.red_mask,
            ) == (0xff, 0xff00, 0xff0000)
        {
            return normalized_bgrx(image_data, count);
        }
        let mut result = Vec::with_capacity(count * 4);
        for row in image_data
            .chunks_exact(stride)
            .take(usize::from(rect.height))
        {
            for bytes in row[..usize::from(rect.width) * pixel_bytes].chunks_exact(pixel_bytes) {
                let mut value = 0u32;
                for (index, byte) in bytes.iter().enumerate() {
                    value |=
                        u32::from(*byte) << (8 * if big { pixel_bytes - index - 1 } else { index });
                }
                for mask in [
                    self.visual.blue_mask,
                    self.visual.green_mask,
                    self.visual.red_mask,
                ] {
                    if mask == 0 {
                        return Err(invalid("invalid X11 colour mask").into());
                    }
                    let shift = mask.trailing_zeros();
                    let maximum = mask >> shift;
                    result.push(
                        (u64::from((value & mask) >> shift) * 255 / u64::from(maximum)) as u8,
                    );
                }
                result.push(0);
            }
        }
        Ok(result)
    }

    fn key(&mut self, down: bool, keysym: u32) -> Result<()> {
        // XIM/fcitx may replay zero-interval XTest bursts asynchronously. Keep
        // the wire FIFO, including implicit Shift and scratch-keycode remaps,
        // without sleeping capture.
        self.last_input = Instant::now();
        let events = self.keys.plan_key(down, keysym);
        self.input.push(events)?;
        self.apply_input()
    }

    fn pointer(&mut self, mask: u8, x: u16, y: u16) -> Result<()> {
        self.last_input = Instant::now();
        self.input.push(vec![Input::Pointer { mask, x, y }])?;
        self.apply_input()
    }

    fn set_clipboard(&mut self, text: String) -> Result<()> {
        if text.len() > MAX_CLIPBOARD || text.contains('\0') {
            return Err(invalid("invalid clipboard text").into());
        }
        self.input.push(vec![Input::Clipboard(text)])?;
        self.apply_input()
    }

    fn clipboard_changed(&mut self) -> Result<Option<String>> {
        self.apply_input()?;
        let changed = self.events()?;
        if self.selection_pending && self.selection_at.elapsed() > Duration::from_secs(2) {
            self.selection_pending = false;
        }
        // Defer synchronous GetSelectionOwner RPCs while the user is actively
        // typing/clicking so clipboard polling never stalls keyboard input.
        if !self.selection_pending
            && self.last_input.elapsed() >= Duration::from_millis(500)
            && self.clipboard_at.elapsed() >= Duration::from_millis(750)
        {
            self.clipboard_at = Instant::now();
            let owner = self
                .connection
                .get_selection_owner(self.atoms.clipboard)?
                .reply()?
                .owner;
            // Some toolkits update the content without changing the selection
            // owner. A bounded local poll catches repeated copies as well.
            if owner != 0 && owner != self.window {
                self.clipboard_owner = owner;
                self.connection
                    .convert_selection(
                        self.window,
                        self.atoms.clipboard,
                        self.atoms.utf8,
                        self.atoms.property,
                        0u32,
                    )?
                    .check()?;
                self.selection_pending = true;
                self.selection_at = Instant::now();
                self.connection.flush()?;
            }
        }
        Ok(changed)
    }
}

fn union_damage(current: Option<Rect>, area: Rectangle, bounds: (u16, u16)) -> Option<Rect> {
    if area.width == 0 || area.height == 0 || bounds.0 == 0 || bounds.1 == 0 {
        return current;
    }
    let x0 = i32::from(area.x).clamp(0, i32::from(bounds.0));
    let y0 = i32::from(area.y).clamp(0, i32::from(bounds.1));
    let x1 = (i32::from(area.x) + i32::from(area.width)).clamp(0, i32::from(bounds.0));
    let y1 = (i32::from(area.y) + i32::from(area.height)).clamp(0, i32::from(bounds.1));
    if x1 <= x0 || y1 <= y0 {
        return current;
    }
    let next = Rect {
        x: x0 as u16,
        y: y0 as u16,
        width: (x1 - x0) as u16,
        height: (y1 - y0) as u16,
    };
    Some(match current {
        None => next,
        Some(prev) => {
            let left = prev.x.min(next.x);
            let top = prev.y.min(next.y);
            let right = (u32::from(prev.x) + u32::from(prev.width))
                .max(u32::from(next.x) + u32::from(next.width));
            let bottom = (u32::from(prev.y) + u32::from(prev.height))
                .max(u32::from(next.y) + u32::from(next.height));
            Rect {
                x: left,
                y: top,
                width: (right - u32::from(left)) as u16,
                height: (bottom - u32::from(top)) as u16,
            }
        }
    })
}

fn intersect_rect(a: Rect, b: Rect) -> Option<Rect> {
    let left = u32::from(a.x).max(u32::from(b.x));
    let top = u32::from(a.y).max(u32::from(b.y));
    let right = (u32::from(a.x) + u32::from(a.width)).min(u32::from(b.x) + u32::from(b.width));
    let bottom = (u32::from(a.y) + u32::from(a.height)).min(u32::from(b.y) + u32::from(b.height));
    if right <= left || bottom <= top {
        return None;
    }
    Some(Rect {
        x: left as u16,
        y: top as u16,
        width: (right - left) as u16,
        height: (bottom - top) as u16,
    })
}

fn normalized_bgrx(mut pixels: Vec<u8>, count: usize) -> Result<Vec<u8>> {
    let bytes = count
        .checked_mul(4)
        .ok_or_else(|| invalid("invalid capture buffer"))?;
    if pixels.len() < bytes {
        return Err(invalid("short X11 capture reply").into());
    }
    pixels.truncate(bytes);
    for pixel in pixels.as_chunks_mut::<4>().0 {
        pixel[3] = 0;
    }
    Ok(pixels)
}

fn cursor_reply(
    reply: std::result::Result<
        x11rb::protocol::xfixes::GetCursorImageReply,
        x11rb::errors::ReplyError,
    >,
) -> Result<Option<Cursor>> {
    use x11rb::{errors::ReplyError, protocol::ErrorKind};
    match reply {
        Ok(image) => cursor_image(image),
        // XFixes may have no current cursor or refuse access to its resource
        // (e.g. a compositor-owned cursor). Do not read around that refusal,
        // change X11 permissions, or reuse private/stale image data. Omit only
        // the optional shape and retry normally on the next update. The viewer
        // retains its local pointer when no remote shape is available.
        Err(ReplyError::X11Error(error))
            if error.minor_opcode == 4
                && matches!(error.error_kind, ErrorKind::Access | ErrorKind::Cursor) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

fn cursor_image(image: x11rb::protocol::xfixes::GetCursorImageReply) -> Result<Option<Cursor>> {
    let (width, height) = (image.width, image.height);
    if width > 256
        || height > 256
        || image.cursor_image.len() != usize::from(width) * usize::from(height)
    {
        return Err(invalid("invalid X11 cursor image").into());
    }
    // XFixes can represent an invisible cursor as a fully transparent 1x1
    // image with hotspot (1,1). Validate the bounded payload first, then hide
    // the cursor: its meaningless hotspot must not tear down the desktop.
    // A visible malformed cursor is still rejected, never sent over RFB.
    if width == 0 || height == 0 || image.cursor_image.iter().all(|pixel| pixel >> 24 == 0) {
        return Ok(None);
    }
    if image.xhot >= width || image.yhot >= height {
        return Err(invalid("invalid X11 cursor hotspot").into());
    }
    let mut bgra = Vec::with_capacity(image.cursor_image.len() * 4);
    let stride = usize::from(width).div_ceil(8);
    let mut mask = vec![0; stride * usize::from(height)];
    for (index, pixel) in image.cursor_image.iter().enumerate() {
        bgra.extend([*pixel as u8, (*pixel >> 8) as u8, (*pixel >> 16) as u8, 0]);
        if pixel >> 24 != 0 {
            let (x, y) = (index % usize::from(width), index / usize::from(width));
            mask[y * stride + x / 8] |= 0x80 >> (x % 8);
        }
    }
    Ok(Some(Cursor {
        serial: image.cursor_serial,
        x: image.x.max(0) as u16,
        y: image.y.max(0) as u16,
        hot_x: image.xhot,
        hot_y: image.yhot,
        width,
        height,
        bgra,
        mask,
    }))
}

impl Drop for Capture {
    fn drop(&mut self) {
        // Queued events are discarded on close. Release only actual injected
        // keys, not future planned presses that never reached the desktop.
        for code in &self.held_keys {
            let _ = self.fake(KEY_RELEASE_EVENT, *code, 0, 0);
        }
        for index in 0..8 {
            if self.buttons & (1 << index) != 0 {
                let _ = self.fake(BUTTON_RELEASE_EVENT, index + 1, 0, 0);
            }
        }
        let empty = vec![0; usize::from(self.keys.keysyms_per_keycode)];
        for code in &self.dirty_scratch {
            let _ = self.connection.change_keyboard_mapping(
                1,
                *code,
                self.keys.keysyms_per_keycode,
                &empty,
            );
        }
        if let Some(shm) = self.shm.take() {
            let _ = self.connection.shm_detach(shm.seg);
        }
        let _ = self.connection.destroy_window(self.window);
        let _ = self.connection.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x11rb::protocol::xfixes::GetCursorImageReply;

    fn cursor_error(kind: x11rb::protocol::ErrorKind, code: u8) -> x11rb::errors::ReplyError {
        x11rb::errors::ReplyError::X11Error(x11rb::x11_utils::X11Error {
            error_kind: kind,
            error_code: code,
            sequence: 1,
            bad_value: 0,
            minor_opcode: 4,
            major_opcode: 138,
            extension_name: Some("XFIXES".into()),
            request_name: Some("GetCursorImage"),
        })
    }

    #[test]
    fn unavailable_cursor_is_optional_and_the_next_valid_shape_recovers() {
        use x11rb::protocol::ErrorKind;
        // Real office server: GetCursorImage returns BadAccess even though
        // the desktop is unlocked. Never bypass this X11 resource refusal.
        for (kind, code) in [(ErrorKind::Access, 10), (ErrorKind::Cursor, 6)] {
            assert!(cursor_reply(Err(cursor_error(kind, code)))
                .unwrap()
                .is_none());
        }
        let image = GetCursorImageReply {
            width: 1,
            height: 1,
            cursor_serial: 23,
            cursor_image: vec![0xff336699],
            ..Default::default()
        };
        assert_eq!(cursor_reply(Ok(image)).unwrap().unwrap().serial, 23);
    }

    #[test]
    fn optional_cursor_does_not_hide_other_errors_or_malformed_pixels() {
        use x11rb::protocol::ErrorKind;
        for (kind, code) in [(ErrorKind::Alloc, 11), (ErrorKind::Value, 2)] {
            assert!(cursor_reply(Err(cursor_error(kind, code))).is_err());
        }
        let mut wrong_request = cursor_error(ErrorKind::Access, 10);
        if let x11rb::errors::ReplyError::X11Error(error) = &mut wrong_request {
            error.minor_opcode = 0;
        }
        assert!(cursor_reply(Err(wrong_request)).is_err());
        assert!(cursor_reply(Ok(GetCursorImageReply {
            width: 1,
            height: 1,
            cursor_image: vec![],
            ..Default::default()
        }))
        .is_err());
    }

    #[test]
    fn common_bgrx_capture_reuses_storage_and_ignores_padding_bytes() {
        let pixels = vec![1, 2, 3, 255, 17, 29, 41, 99, 77, 88];
        let storage = pixels.as_ptr();
        let normalized = normalized_bgrx(pixels, 2).unwrap();
        assert_eq!(normalized.as_ptr(), storage, "no second screen allocation");
        assert_eq!(normalized, [1, 2, 3, 0, 17, 29, 41, 0]);
        assert!(normalized_bgrx(vec![0; 7], 2).is_err());
        assert!(normalized_bgrx(Vec::new(), usize::MAX).is_err());
    }

    #[test]
    fn damage_bounding_box_unions_clips_and_intersects_safely() {
        let mut box_rect = None;
        box_rect = union_damage(
            box_rect,
            Rectangle {
                x: -10,
                y: 20,
                width: 50,
                height: 30,
            },
            (3440, 1440),
        );
        assert_eq!(
            box_rect,
            Some(Rect {
                x: 0,
                y: 20,
                width: 40,
                height: 30,
            })
        );
        box_rect = union_damage(
            box_rect,
            Rectangle {
                x: 3400,
                y: 1400,
                width: 100,
                height: 100,
            },
            (3440, 1440),
        );
        assert_eq!(
            box_rect,
            Some(Rect {
                x: 0,
                y: 20,
                width: 3440,
                height: 1420,
            })
        );
        assert_eq!(
            intersect_rect(
                box_rect.unwrap(),
                Rect {
                    x: 100,
                    y: 0,
                    width: 200,
                    height: 50,
                }
            ),
            Some(Rect {
                x: 100,
                y: 20,
                width: 200,
                height: 30,
            })
        );
        assert_eq!(
            intersect_rect(
                Rect {
                    x: 0,
                    y: 0,
                    width: 10,
                    height: 10,
                },
                Rect {
                    x: 20,
                    y: 20,
                    width: 10,
                    height: 10,
                }
            ),
            None
        );
    }

    #[test]
    fn hidden_xfixes_cursor_with_boundary_hotspot_does_not_end_desktop() {
        // Real office failure: XFixes returned 1x1, hotspot (1,1), alpha=0.
        // There is no visible pixel/hotspot to transmit for a hidden cursor.
        let hidden = GetCursorImageReply {
            width: 1,
            height: 1,
            xhot: 1,
            yhot: 1,
            cursor_image: vec![0],
            ..Default::default()
        };
        assert!(cursor_image(hidden).unwrap().is_none());
        let visible = GetCursorImageReply {
            width: 2,
            height: 2,
            xhot: 1,
            yhot: 1,
            cursor_serial: 42,
            cursor_image: vec![0xff336699, 0, 0xff000000, 0],
            ..Default::default()
        };
        let cursor = cursor_image(visible).unwrap().unwrap();
        assert_eq!((cursor.hot_x, cursor.hot_y, cursor.serial), (1, 1, 42));
        assert_eq!(cursor.mask, [0x80, 0x80]);
        assert_eq!(&cursor.bgra[..4], &[0x99, 0x66, 0x33, 0]);
    }

    #[test]
    fn hidden_cursor_handling_keeps_size_length_and_visible_hotspot_guards() {
        for image in [
            GetCursorImageReply {
                width: 257,
                height: 1,
                cursor_image: vec![0; 257],
                ..Default::default()
            },
            GetCursorImageReply {
                width: 1,
                height: 1,
                cursor_image: vec![],
                ..Default::default()
            },
            GetCursorImageReply {
                width: 1,
                height: 1,
                cursor_image: vec![0, 0],
                ..Default::default()
            },
            GetCursorImageReply {
                width: 1,
                height: 1,
                xhot: 1,
                cursor_image: vec![0xff000000],
                ..Default::default()
            },
        ] {
            assert!(cursor_image(image).is_err());
        }
    }

    #[test]
    fn local_capture_cannot_fall_back_to_network_display() {
        assert_eq!(local_display(":1.0").unwrap(), (1, 0));
        assert_eq!(local_display("unix:0").unwrap(), (0, 0));
        for display in ["127.0.0.1:0", "host:1", "localhost:10", ":-1", ":1.2.3"] {
            assert!(local_display(display).is_err());
        }
    }

    #[test]
    fn unicode_cjk_and_level3_keysyms_rotate_unused_scratch_keycodes_without_touching_static_keys() {
        // Keycodes 8..=19 (width 4):
        //   8:  Shift_L (0xffe1)
        //   9:  ['a', 'A', 0, 0]
        //   10: ['e', 'E', 0x20ac (EuroSign), 0]
        //   11: [0, 0, 0x1008ff11, 0] (column 2 mapped: NOT free!)
        //   12..=19: completely unused (8 free scratch keycodes: 19 down to 12)
        let mut table = Vec::new();
        table.extend([0xffe1, 0xffe1, 0, 0]);
        table.extend([u32::from(b'a'), u32::from(b'A'), 0, 0]);
        table.extend([u32::from(b'e'), u32::from(b'E'), 0x20ac, 0]);
        table.extend([0, 0, 0x1008_ff11, 0]);
        for _ in 12..=19 {
            table.extend([0, 0, 0, 0]);
        }
        let mut mapper = KeyMapper::new(8, 4, table.clone()).unwrap();
        assert_eq!(mapper.scratch_codes, vec![19, 18, 17, 16, 15, 14, 13, 12]);

        // Static unshifted & shifted ASCII still use static keycodes and implicit Shift.
        assert_eq!(
            mapper.plan_key(true, u32::from(b'a')),
            vec![Input::Key {
                code: 9,
                down: true,
                keysym: None,
            }]
        );
        assert_eq!(
            mapper.plan_key(false, u32::from(b'a')),
            vec![Input::Key {
                code: 9,
                down: false,
                keysym: None,
            }]
        );
        assert_eq!(
            mapper.plan_key(true, u32::from(b'A')),
            vec![
                Input::Key {
                    code: 8,
                    down: true,
                    keysym: None,
                },
                Input::Key {
                    code: 9,
                    down: true,
                    keysym: None,
                },
            ]
        );
        assert_eq!(
            mapper.plan_key(false, u32::from(b'A')),
            vec![
                Input::Key {
                    code: 9,
                    down: false,
                    keysym: None,
                },
                Input::Key {
                    code: 8,
                    down: false,
                    keysym: None,
                },
            ]
        );

        // Direct Chinese / CJK / supplementary Unicode & Level-3 symbols bind scratch keycodes.
        let zhong = 0x0100_0000 | u32::from('中');
        let wen = 0x0100_0000 | u32::from('文');
        let comma = 0x0100_0000 | u32::from('，');
        let emoji = 0x0100_0000 | u32::from('😀');
        assert_eq!(mapper.scratch_syms(zhong), vec![zhong; 4]);

        for (expected_code, sym) in [(19, zhong), (18, wen), (17, comma), (16, emoji), (15, 0x20ac)]
        {
            assert_eq!(
                mapper.plan_key(true, sym),
                vec![Input::Key {
                    code: expected_code,
                    down: true,
                    keysym: Some(sym),
                }]
            );
            assert_eq!(
                mapper.plan_key(false, sym),
                vec![Input::Key {
                    code: expected_code,
                    down: false,
                    keysym: None,
                }]
            );
        }

        // Hold one Unicode key down across a full ring wrap: its scratch keycode is skipped.
        let held_sym = 0x0100_0000 | u32::from('永');
        assert_eq!(
            mapper.plan_key(true, held_sym),
            vec![Input::Key {
                code: 14,
                down: true,
                keysym: Some(held_sym),
            }]
        );
        for step in 0..10 {
            let tap = 0x0100_4e00 + step;
            let down = mapper.plan_key(true, tap);
            assert_eq!(down.len(), 1);
            if let Input::Key { code, keysym, .. } = down[0] {
                assert_ne!(code, 14, "held scratch keycode must never be clobbered");
                assert!(mapper.scratch_codes.contains(&code));
                assert_eq!(keysym, Some(tap));
            } else {
                panic!("expected key event");
            }
            assert_eq!(mapper.plan_key(false, tap).len(), 1);
        }
        assert_eq!(
            mapper.plan_key(false, held_sym),
            vec![Input::Key {
                code: 14,
                down: false,
                keysym: None,
            }]
        );

        // MappingNotify containing our own scratch remaps preserves the scratch pool
        // and never mistakes a temporary scratch slot for a static key.
        let mut refreshed = table;
        let idx19 = (19usize - 8) * 4;
        refreshed[idx19..idx19 + 4].copy_from_slice(&[zhong; 4]);
        mapper.update_mapping(4, refreshed);
        assert_eq!(mapper.scratch_codes.len(), 8);
        let zhong_again = mapper.plan_key(true, zhong);
        assert!(matches!(
            zhong_again.as_slice(),
            [Input::Key {
                down: true,
                keysym: Some(sym),
                ..
            }] if *sym == zhong
        ));
        mapper.plan_key(false, zhong);

        // NoSymbol (0), UTF-16 surrogates, and out-of-range keysyms are ignored safely.
        for invalid_sym in [0, 0x0100_d800, 0x0111_0000, 0x2000_0000, u32::MAX] {
            assert!(mapper.plan_key(true, invalid_sym).is_empty());
            assert!(mapper.plan_key(false, invalid_sym).is_empty());
        }
    }
}
