//! charon's VICI protocol (strongSwan): a client over its unix socket.
//!
//! A packet is a 32-bit big-endian length, a type byte, a name for the
//! named types, then a message: a tree of sections, key/values and lists,
//! each name a length byte and the bytes, each value a 16-bit big-endian
//! length and the bytes. Streamed commands (list-sas, the log of initiate)
//! answer with events before the response. Blocking: callers run in
//! `spawn_blocking`.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const CMD_REQUEST: u8 = 0;
const CMD_RESPONSE: u8 = 1;
const CMD_UNKNOWN: u8 = 2;
const EVENT_REGISTER: u8 = 3;
const EVENT_UNREGISTER: u8 = 4;
const EVENT_CONFIRM: u8 = 5;
const EVENT_UNKNOWN: u8 = 6;
const EVENT: u8 = 7;

const SECTION_START: u8 = 1;
const SECTION_END: u8 = 2;
const KEY_VALUE: u8 = 3;
const LIST_START: u8 = 4;
const LIST_ITEM: u8 = 5;
const LIST_END: u8 = 6;

/// Largest packet read (charon's own limit is 512 KiB by default).
const MAX_PACKET: usize = 4 << 20;
/// Deepest nesting accepted in a message.
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(Vec<u8>),
    List(Vec<Vec<u8>>),
    Section(Section),
}

/// Ordered entries of a section (or of a whole message).
pub type Section = Vec<(String, Value)>;

pub fn s(v: &str) -> Value {
    Value::Str(v.as_bytes().to_vec())
}

pub fn list<S: AsRef<str>>(items: &[S]) -> Value {
    Value::List(items.iter().map(|i| i.as_ref().as_bytes().to_vec()).collect())
}

/// The string value of `key` in a section.
pub fn get_str(sec: &Section, key: &str) -> Option<String> {
    sec.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        Value::Str(b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    })
}

pub fn get_list(sec: &Section, key: &str) -> Vec<String> {
    sec.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| match v {
            Value::List(l) => l.iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect(),
            _ => Vec::new(),
        })
        .unwrap_or_default()
}

pub fn get_section<'a>(sec: &'a Section, key: &str) -> Option<&'a Section> {
    sec.iter().find(|(k, _)| k == key).and_then(|(_, v)| match v {
        Value::Section(s) => Some(s),
        _ => None,
    })
}

/// `success = yes`, or charon's errmsg.
pub fn success(sec: &Section) -> Result<(), String> {
    if get_str(sec, "success").as_deref() == Some("yes") {
        Ok(())
    } else {
        Err(get_str(sec, "errmsg").unwrap_or_else(|| "charon refused".into()))
    }
}

// --- Encoding ------------------------------------------------------------------

fn put_name(out: &mut Vec<u8>, name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 255 {
        return Err(format!("VICI name of {} bytes", b.len()));
    }
    out.push(b.len() as u8);
    out.extend_from_slice(b);
    Ok(())
}

fn put_value(out: &mut Vec<u8>, v: &[u8]) -> Result<(), String> {
    let len = u16::try_from(v.len()).map_err(|_| "VICI value over 64 KiB".to_string())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(v);
    Ok(())
}

pub fn encode(sec: &Section, out: &mut Vec<u8>) -> Result<(), String> {
    for (k, v) in sec {
        match v {
            Value::Str(b) => {
                out.push(KEY_VALUE);
                put_name(out, k)?;
                put_value(out, b)?;
            }
            Value::List(items) => {
                out.push(LIST_START);
                put_name(out, k)?;
                for i in items {
                    out.push(LIST_ITEM);
                    put_value(out, i)?;
                }
                out.push(LIST_END);
            }
            Value::Section(s) => {
                out.push(SECTION_START);
                put_name(out, k)?;
                encode(s, out)?;
                out.push(SECTION_END);
            }
        }
    }
    Ok(())
}

// --- Decoding ------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("VICI message cut short")?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len()).ok_or("VICI message cut short")?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn name(&mut self) -> Result<String, String> {
        let n = self.byte()? as usize;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }

    fn value(&mut self) -> Result<Vec<u8>, String> {
        let hi = self.byte()?;
        let lo = self.byte()?;
        Ok(self.take(usize::from(u16::from_be_bytes([hi, lo])))?.to_vec())
    }

    /// Entries up to SECTION_END (nested) or the end of the buffer (top).
    fn section(&mut self, depth: usize) -> Result<Section, String> {
        if depth > MAX_DEPTH {
            return Err("VICI message nested too deep".into());
        }
        let mut out = Section::new();
        while self.pos < self.buf.len() {
            match self.byte()? {
                SECTION_END if depth > 0 => return Ok(out),
                SECTION_START => {
                    let k = self.name()?;
                    let s = self.section(depth + 1)?;
                    out.push((k, Value::Section(s)));
                }
                KEY_VALUE => {
                    let k = self.name()?;
                    let v = self.value()?;
                    out.push((k, Value::Str(v)));
                }
                LIST_START => {
                    let k = self.name()?;
                    let mut items = Vec::new();
                    loop {
                        match self.byte()? {
                            LIST_ITEM => items.push(self.value()?),
                            LIST_END => break,
                            t => return Err(format!("VICI element {t} inside a list")),
                        }
                    }
                    out.push((k, Value::List(items)));
                }
                t => return Err(format!("unexpected VICI element {t}")),
            }
        }
        if depth > 0 {
            return Err("VICI section not closed".into());
        }
        Ok(out)
    }
}

pub fn decode(buf: &[u8]) -> Result<Section, String> {
    Reader { buf, pos: 0 }.section(0)
}

// --- Client --------------------------------------------------------------------

pub struct Vici {
    stream: UnixStream,
}

fn proto(e: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

impl Vici {
    pub fn connect(path: &Path, timeout: Duration) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(Self { stream })
    }

    fn send(&mut self, kind: u8, name: Option<&str>, msg: Option<&Section>) -> io::Result<()> {
        let mut body = vec![kind];
        if let Some(n) = name {
            put_name(&mut body, n).map_err(proto)?;
        }
        if let Some(m) = msg {
            encode(m, &mut body).map_err(proto)?;
        }
        let len = u32::try_from(body.len()).map_err(|_| proto("VICI packet too large".into()))?;
        let mut out = len.to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        self.stream.write_all(&out)
    }

    /// One packet: (type, name for named types, message bytes).
    fn recv(&mut self) -> io::Result<(u8, Option<String>, Vec<u8>)> {
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_PACKET {
            return Err(proto(format!("VICI packet of {len} bytes")));
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body)?;
        let kind = body[0];
        if kind == EVENT {
            let n = *body.get(1).ok_or_else(|| proto("VICI event without a name".into()))? as usize;
            let name = body.get(2..2 + n).ok_or_else(|| proto("VICI event name cut short".into()))?;
            let name = String::from_utf8_lossy(name).into_owned();
            return Ok((kind, Some(name), body[2 + n..].to_vec()));
        }
        Ok((kind, None, body[1..].to_vec()))
    }

    /// A command and its response.
    pub fn request(&mut self, cmd: &str, msg: &Section) -> io::Result<Section> {
        self.send(CMD_REQUEST, Some(cmd), Some(msg))?;
        loop {
            match self.recv()? {
                (CMD_RESPONSE, _, m) => return decode(&m).map_err(proto),
                (CMD_UNKNOWN, _, _) => return Err(proto(format!("charon does not know {cmd}"))),
                (EVENT, _, _) => {} // of an earlier registration: not ours
                (k, _, _) => return Err(proto(format!("unexpected VICI packet {k}"))),
            }
        }
    }

    fn register(&mut self, kind: u8, event: &str) -> io::Result<()> {
        self.send(kind, Some(event), None)?;
        loop {
            match self.recv()? {
                (EVENT_CONFIRM, _, _) => return Ok(()),
                (EVENT_UNKNOWN, _, _) => return Err(proto(format!("charon has no event {event}"))),
                (EVENT, _, _) => {}
                (k, _, _) => return Err(proto(format!("unexpected VICI packet {k}"))),
            }
        }
    }

    /// A streamed command: the events it raises, then its response.
    pub fn streamed(&mut self, cmd: &str, event: &str, msg: &Section) -> io::Result<(Vec<Section>, Section)> {
        self.register(EVENT_REGISTER, event)?;
        self.send(CMD_REQUEST, Some(cmd), Some(msg))?;
        let mut events = Vec::new();
        let response = loop {
            match self.recv()? {
                (EVENT, Some(name), m) if name == event => events.push(decode(&m).map_err(proto)?),
                (EVENT, _, _) => {}
                (CMD_RESPONSE, _, m) => break decode(&m).map_err(proto)?,
                (CMD_UNKNOWN, _, _) => return Err(proto(format!("charon does not know {cmd}"))),
                (k, _, _) => return Err(proto(format!("unexpected VICI packet {k}"))),
            }
        };
        self.register(EVENT_UNREGISTER, event)?;
        Ok((events, response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Section {
        vec![
            (
                "madmin_0123abcd".into(),
                Value::Section(vec![
                    ("version".into(), s("2")),
                    ("remote_addrs".into(), list(&["203.0.113.9"])),
                    (
                        "children".into(),
                        Value::Section(vec![(
                            "lan".into(),
                            Value::Section(vec![("local_ts".into(), list(&["192.168.1.0/24", "192.168.2.0/24"]))]),
                        )]),
                    ),
                ]),
            ),
            ("empty".into(), Value::List(vec![])),
        ]
    }

    #[test]
    fn round_trip() {
        let mut b = Vec::new();
        encode(&sample(), &mut b).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decode(&b), Ok(sample()));
        // cut anywhere: an error, never a panic
        for cut in 0..b.len() {
            let _ = decode(&b[..cut]);
        }
        let conn = get_section(&sample(), "madmin_0123abcd").cloned().unwrap_or_default();
        assert_eq!(get_str(&conn, "version").as_deref(), Some("2"));
        assert_eq!(get_list(&conn, "remote_addrs"), vec!["203.0.113.9"]);
    }

    #[test]
    fn limits() {
        let mut b = Vec::new();
        assert!(encode(&vec![("".into(), s("x"))], &mut b).is_err());
        assert!(encode(&vec![("k".into(), Value::Str(vec![0; 70_000]))], &mut b).is_err());
        // a section never closed, an element unknown, nesting too deep
        assert!(decode(&[SECTION_START, 1, b'a']).is_err());
        assert!(decode(&[9]).is_err());
        let deep: Vec<u8> = std::iter::repeat_n([SECTION_START, 1, b'a'], 40).flatten().collect();
        assert!(decode(&deep).is_err());
        assert_eq!(success(&vec![("success".into(), s("no")), ("errmsg".into(), s("boom"))]), Err("boom".into()));
    }

    #[test]
    fn talks_to_a_fake_charon() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("charon.vici");
        let listener = UnixListener::bind(&path).unwrap_or_else(|e| panic!("{e}"));
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap_or_else(|e| panic!("{e}"));
            let mut peer = Vici { stream: c.try_clone().unwrap_or_else(|e| panic!("{e}")) };
            let packet = |kind: u8, name: Option<&str>, msg: &Section| {
                let mut body = vec![kind];
                if let Some(n) = name {
                    let _ = put_name(&mut body, n);
                }
                let _ = encode(msg, &mut body);
                let mut out = (body.len() as u32).to_be_bytes().to_vec();
                out.extend_from_slice(&body);
                out
            };
            // register list-sa, the command, two events, the response, unregister
            let (k, _, _) = peer.recv().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(k, EVENT_REGISTER);
            let _ = c.write_all(&packet(EVENT_CONFIRM, None, &vec![]));
            let (k, _, _) = peer.recv().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(k, CMD_REQUEST);
            let _ = c.write_all(&packet(EVENT, Some("list-sa"), &vec![("a".into(), s("1"))]));
            let _ = c.write_all(&packet(EVENT, Some("list-sa"), &vec![("b".into(), s("2"))]));
            let _ = c.write_all(&packet(CMD_RESPONSE, None, &vec![]));
            let (k, _, _) = peer.recv().unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(k, EVENT_UNREGISTER);
            let _ = c.write_all(&packet(EVENT_CONFIRM, None, &vec![]));
            let _ = peer.recv();
            let _ = c.write_all(&packet(CMD_RESPONSE, None, &vec![("success".into(), s("yes"))]));
        });
        let mut v = Vici::connect(&path, Duration::from_secs(5)).unwrap_or_else(|e| panic!("{e}"));
        let (events, _) = v.streamed("list-sas", "list-sa", &vec![]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(events.len(), 2);
        let r = v.request("stats", &vec![]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(success(&r), Ok(()));
        let _ = server.join();
    }
}
