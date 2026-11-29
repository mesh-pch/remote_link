//! Bounded, ordered desktop input. Network bursts are not human key timings.
//! Do not sleep in the capture loop or change an application's input method.
use crate::invalid;
use std::{
    collections::VecDeque,
    io,
    time::{Duration, Instant},
};

pub(crate) const KEY_INTERVAL: Duration = Duration::from_millis(12);
const MAX_EVENTS: usize = 1024;
const MAX_BYTES: usize = 512 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Input {
    Key {
        code: u8,
        down: bool,
        keysym: Option<u32>,
    },
    Pointer {
        mask: u8,
        x: u16,
        y: u16,
    },
    Clipboard(String),
}
impl Input {
    fn bytes(&self) -> usize {
        match self {
            Self::Clipboard(text) => 16 + text.len(),
            _ => 16,
        }
    }
}

#[derive(Default)]
pub(crate) struct InputQueue {
    events: VecDeque<Input>,
    bytes: usize,
    next_key: Option<Instant>,
}
impl InputQueue {
    pub(crate) fn push(&mut self, events: Vec<Input>) -> io::Result<()> {
        let bytes: usize = events.iter().map(Input::bytes).sum();
        if self.events.len().saturating_add(events.len()) > MAX_EVENTS
            || self.bytes.saturating_add(bytes) > MAX_BYTES
        {
            // Closing this session releases all *applied* keys. Never discard
            // a key-up and continue with stuck modifiers or partial input.
            return Err(invalid("desktop input backlog limit"));
        }
        self.bytes += bytes;
        self.events.extend(events);
        Ok(())
    }
    pub(crate) fn pop(&mut self, now: Instant) -> Option<Input> {
        if matches!(self.events.front(), Some(Input::Key { .. }))
            && self.next_key.is_some_and(|deadline| now < deadline)
        {
            return None;
        }
        let event = self.events.pop_front()?;
        self.bytes -= event.bytes();
        if matches!(event, Input::Key { .. }) {
            // No catch-up burst after a slow capture/encoder iteration.
            self.next_key = Some(now + KEY_INTERVAL);
        }
        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key(down: bool) -> Input {
        Input::Key {
            code: 42,
            down,
            keysym: None,
        }
    }
    #[test]
    fn burst_keys_keep_order_and_have_real_intervals_without_sleep() {
        let mut queue = InputQueue::default();
        queue
            .push(vec![key(true), key(false), key(true), key(false)])
            .unwrap();
        let start = Instant::now();
        assert!(matches!(
            queue.pop(start),
            Some(Input::Key { down: true, .. })
        ));
        assert!(queue.pop(start + KEY_INTERVAL / 2).is_none());
        assert!(matches!(
            queue.pop(start + KEY_INTERVAL),
            Some(Input::Key { down: false, .. })
        ));
        assert!(queue.pop(start + KEY_INTERVAL).is_none());
        let delayed = start + Duration::from_secs(2);
        assert!(matches!(
            queue.pop(delayed),
            Some(Input::Key { down: true, .. })
        ));
        assert!(
            queue.pop(delayed).is_none(),
            "delayed work must not inject a catch-up burst"
        );
        assert!(matches!(
            queue.pop(delayed + KEY_INTERVAL),
            Some(Input::Key { down: false, .. })
        ));
    }
    #[test]
    fn clipboard_and_pointer_do_not_overtake_a_queued_modifier() {
        let mut queue = InputQueue::default();
        queue
            .push(vec![
                key(true),
                key(false),
                Input::Clipboard("synthetic".into()),
                Input::Pointer {
                    mask: 1,
                    x: 3,
                    y: 4,
                },
            ])
            .unwrap();
        let now = Instant::now();
        queue.pop(now).unwrap();
        assert!(queue.pop(now).is_none());
        queue.pop(now + KEY_INTERVAL).unwrap();
        assert!(matches!(
            queue.pop(now + KEY_INTERVAL),
            Some(Input::Clipboard(_))
        ));
        assert!(matches!(
            queue.pop(now + KEY_INTERVAL),
            Some(Input::Pointer { mask: 1, .. })
        ));
    }
    #[test]
    fn overflow_rejects_whole_batch_without_losing_a_key_up() {
        let mut queue = InputQueue::default();
        queue
            .push((0..MAX_EVENTS - 1).map(|_| key(true)).collect())
            .unwrap();
        assert!(queue.push(vec![key(true), key(false)]).is_err());
        assert_eq!(queue.events.len(), MAX_EVENTS - 1);
        queue.push(vec![key(false)]).unwrap();
        assert!(matches!(
            queue.events.back(),
            Some(Input::Key { down: false, .. })
        ));
        let mut bytes = InputQueue::default();
        assert!(bytes
            .push(vec![Input::Clipboard("x".repeat(MAX_BYTES))])
            .is_err());
        assert!(bytes.events.is_empty());
    }
}
