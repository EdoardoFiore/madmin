//! The events madmind records (madmind-api `events`): a ring buffer in
//! memory, numbered from 1 at each start, read by the backend with a cursor
//! (`events_read`). Recorded from anywhere with `system` / `module`; every
//! event also goes to the journal.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use madmind_api::events::{Event, EventCategory, EventLevel, EventsRead, EventsReadReply, RING_SIZE};
use tracing::{error, info, warn};

pub use madmind_api::events::EventLevel as Level;

struct Ring {
    boot: String,
    next: u64,
    events: VecDeque<Event>,
    size: usize,
}

impl Ring {
    fn new(size: usize) -> Self {
        Ring { boot: boot_id(), next: 1, events: VecDeque::new(), size }
    }

    fn push(&mut self, mut e: Event) {
        e.seq = self.next;
        self.next += 1;
        if self.events.len() >= self.size {
            self.events.pop_front();
        }
        self.events.push_back(e);
    }

    fn read(&self, req: &EventsRead) -> EventsReadReply {
        // another start of madmind: everything kept is new to the reader
        let after = if req.boot.as_deref() == Some(self.boot.as_str()) { req.after } else { 0 };
        let first = self.events.front().map_or(self.next, |e| e.seq);
        let lost = first.saturating_sub(after + 1);
        let events: Vec<Event> = self.events.iter().filter(|e| e.seq > after).take(req.limit()).cloned().collect();
        let next = events.last().map_or(after.min(self.next - 1), |e| e.seq);
        EventsReadReply { boot: self.boot.clone(), events, next, lost }
    }
}

pub fn boot_id() -> String {
    use chacha20poly1305::aead::OsRng;
    use chacha20poly1305::aead::rand_core::RngCore as _;
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ring() -> &'static Mutex<Ring> {
    static RING: OnceLock<Mutex<Ring>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(Ring::new(RING_SIZE)))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Key/value pairs of an event's data.
pub fn data<const N: usize>(pairs: [(&str, &str); N]) -> BTreeMap<String, String> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn record(
    category: EventCategory,
    module: Option<&str>,
    level: EventLevel,
    kind: &str,
    object: Option<&str>,
    message: String,
    data: BTreeMap<String, String>,
) {
    match level {
        EventLevel::Info => info!(kind, "{message}"),
        EventLevel::Warning => warn!(kind, "{message}"),
        EventLevel::Error => error!(kind, "{message}"),
    }
    let e = Event {
        seq: 0,
        ts: now_ms(),
        category,
        module: module.map(str::to_string),
        level,
        kind: kind.to_string(),
        object: object.map(str::to_string),
        message,
        data,
    };
    ring().lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(e);
}

/// An event of madmind itself, the firewall or the network.
pub fn system(level: Level, kind: &str, object: Option<&str>, message: String, data: BTreeMap<String, String>) {
    record(EventCategory::System, None, level, kind, object, message, data);
}

/// An event of a module's service.
pub fn module(
    module: &str,
    level: Level,
    kind: &str,
    object: Option<&str>,
    message: String,
    data: BTreeMap<String, String>,
) {
    record(EventCategory::Module, Some(module), level, kind, object, message, data);
}

pub fn read(req: &EventsRead) -> EventsReadReply {
    ring().lock().unwrap_or_else(std::sync::PoisonError::into_inner).read(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str) -> Event {
        Event {
            seq: 0,
            ts: 1,
            category: EventCategory::System,
            module: None,
            level: EventLevel::Info,
            kind: kind.into(),
            object: None,
            message: kind.into(),
            data: BTreeMap::new(),
        }
    }

    #[test]
    fn cursor_and_loss() {
        let mut r = Ring::new(3);
        let empty = r.read(&EventsRead::default());
        assert_eq!((empty.events.len(), empty.next, empty.lost), (0, 0, 0));
        for k in ["a", "b", "c", "d", "e"] {
            r.push(ev(k));
        }
        // a fresh reader (no boot): what is kept, the two dropped counted
        let all = r.read(&EventsRead::default());
        assert_eq!(all.events.iter().map(|e| e.kind.as_str()).collect::<Vec<_>>(), ["c", "d", "e"]);
        assert_eq!((all.next, all.lost), (5, 2));
        // the same start: only what follows the cursor
        let boot = Some(all.boot.clone());
        let more = r.read(&EventsRead { boot: boot.clone(), after: 4, max: None });
        assert_eq!((more.events.len(), more.next, more.lost), (1, 5, 0));
        let none = r.read(&EventsRead { boot: boot.clone(), after: 5, max: None });
        assert_eq!((none.events.len(), none.next, none.lost), (0, 5, 0));
        // a cursor of another start reads from the first kept
        let other = r.read(&EventsRead { boot: Some("00".into()), after: 5, max: Some(1) });
        assert_eq!((other.events[0].kind.as_str(), other.next, other.lost), ("c", 3, 2));
        // a reader behind the ring is told how many it missed
        let behind = r.read(&EventsRead { boot, after: 1, max: None });
        assert_eq!((behind.events.len(), behind.lost), (3, 1));
    }

    #[test]
    fn recorded_globally() {
        system(Level::Warning, "test.global", Some("x"), "global".into(), data([("a", "1")]));
        let r = read(&EventsRead::default());
        let e = r.events.iter().find(|e| e.kind == "test.global").unwrap_or_else(|| panic!("not recorded"));
        assert_eq!(
            (e.level, e.object.as_deref(), e.data.get("a").map(String::as_str)),
            (Level::Warning, Some("x"), Some("1"))
        );
        assert!(e.ts > 0 && e.seq >= 1);
    }
}
