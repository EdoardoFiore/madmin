//! Netlink requests for the rtnetlink and generic netlink callers (wg.rs):
//! a message builder, an attribute reader, and a socket that sends one
//! request and collects its replies up to the ack or the end of the dump.
//!
//! Headers and attribute values are host-endian (rtnetlink, genetlink), the
//! socket is netlink-sys's. Blocking: callers run in `spawn_blocking`.

use std::io;

use netlink_sys::{Socket, SocketAddr};

pub const NLMSG_HDRLEN: usize = 16;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_DUMP: u16 = 0x300;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

pub const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// A netlink message under construction: header, the family header, then
/// attributes. Length and sequence number are set when it is sent.
pub struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Msg {
    pub fn new(kind: u16, flags: u16, header: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&0u32.to_ne_bytes());
        buf.extend_from_slice(&kind.to_ne_bytes());
        buf.extend_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // port id: the kernel
        buf.extend_from_slice(header);
        buf.resize(align4(buf.len()), 0);
        Self { buf, nests: Vec::new() }
    }

    pub fn flags(&self) -> u16 {
        u16::from_ne_bytes([self.buf[6], self.buf[7]])
    }

    fn set_flags(&mut self, flags: u16) {
        self.buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    }

    pub fn size(&self) -> usize {
        self.buf.len()
    }

    pub fn attr(&mut self, kind: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    pub fn u8(&mut self, kind: u16, v: u8) -> &mut Self {
        self.attr(kind, &[v])
    }

    pub fn u16(&mut self, kind: u16, v: u16) -> &mut Self {
        self.attr(kind, &v.to_ne_bytes())
    }

    pub fn u32(&mut self, kind: u16, v: u32) -> &mut Self {
        self.attr(kind, &v.to_ne_bytes())
    }

    /// A NUL-terminated string.
    pub fn str(&mut self, kind: u16, s: &str) -> &mut Self {
        let mut b = Vec::with_capacity(s.len() + 1);
        b.extend_from_slice(s.as_bytes());
        b.push(0);
        self.attr(kind, &b)
    }

    pub fn begin(&mut self, kind: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }

    pub fn end(&mut self) -> &mut Self {
        if let Some(at) = self.nests.pop() {
            let len = (self.buf.len() - at) as u16;
            self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        }
        self
    }

    pub fn finish(mut self, seq: u32) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        self.buf
    }
}

/// The attributes in `data`: (type without flags, payload).
pub fn attrs(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if data.len() < 4 {
            return None;
        }
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        let kind = u16::from_ne_bytes([data[2], data[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > data.len() {
            return None;
        }
        let payload = &data[4..len];
        data = &data[align4(len).min(data.len())..];
        Some((kind, payload))
    })
}

pub fn ne16(d: &[u8]) -> Option<u16> {
    Some(u16::from_ne_bytes(d.get(..2)?.try_into().ok()?))
}

pub fn ne32(d: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(d.get(..4)?.try_into().ok()?))
}

pub fn ne64(d: &[u8]) -> Option<u64> {
    Some(u64::from_ne_bytes(d.get(..8)?.try_into().ok()?))
}

/// A NUL-terminated string attribute.
pub fn string(d: &[u8]) -> Option<String> {
    let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
    std::str::from_utf8(&d[..end]).ok().map(str::to_string)
}

/// One message of a reply: its type and what follows the netlink header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub kind: u16,
    pub payload: Vec<u8>,
}

/// How one datagram ended a request.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    More,
    /// The ack (0) or the end of the dump, or a negative errno.
    Done(i32),
}

/// The messages of one datagram that answer `seq`, into `out`.
pub fn parse_datagram(mut buf: &[u8], seq: u32, out: &mut Vec<Reply>) -> Result<End, String> {
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        let mseq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);
        if len < NLMSG_HDRLEN || len > buf.len() {
            return Err(format!("netlink: bad message length {len}"));
        }
        let payload = &buf[NLMSG_HDRLEN..len];
        buf = &buf[align4(len).min(buf.len())..];
        if mseq != seq {
            continue;
        }
        match kind {
            NLMSG_NOOP => {}
            NLMSG_DONE | NLMSG_ERROR => {
                let code = payload.get(..4).map(|b| i32::from_ne_bytes([b[0], b[1], b[2], b[3]])).unwrap_or(0);
                return Ok(End::Done(code.min(0)));
            }
            _ => out.push(Reply { kind, payload: payload.to_vec() }),
        }
    }
    Ok(End::More)
}

pub struct Nl {
    socket: Socket,
    seq: u32,
}

impl Nl {
    pub fn new(protocol: isize) -> io::Result<Self> {
        let mut socket = Socket::new(protocol)?;
        socket.bind_auto()?;
        socket.connect(&SocketAddr::new(0, 0))?;
        let _ = socket.set_rx_buf_sz(4i32 << 20);
        Ok(Self { socket, seq: 0 })
    }

    /// Send `msg` and collect the replies. A request that is not a dump asks
    /// for an ack; an error ack or an error at the end of a dump is returned
    /// as the errno.
    pub fn call(&mut self, mut msg: Msg) -> io::Result<Vec<Reply>> {
        self.seq = self.seq.wrapping_add(1);
        if msg.flags() & NLM_F_DUMP != NLM_F_DUMP {
            msg.set_flags(msg.flags() | NLM_F_ACK);
        }
        self.socket.send(&msg.finish(self.seq), 0)?;
        let mut out = Vec::new();
        loop {
            let (buf, _) = self.socket.recv_from_full()?;
            match parse_datagram(&buf, self.seq, &mut out).map_err(io::Error::other)? {
                End::More => {}
                End::Done(0) => return Ok(out),
                End::Done(code) => return Err(io::Error::from_raw_os_error(-code)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_reads_back() {
        let mut m = Msg::new(16, NLM_F_CREATE, &[1, 2, 3]);
        m.str(3, "wg0").begin(18).str(1, "wireguard").end().u32(4, 1420);
        let b = m.finish(7);
        assert_eq!(u32::from_ne_bytes([b[0], b[1], b[2], b[3]]) as usize, b.len());
        assert_eq!(u16::from_ne_bytes([b[6], b[7]]), NLM_F_CREATE | NLM_F_REQUEST);
        assert_eq!(u32::from_ne_bytes([b[8], b[9], b[10], b[11]]), 7);
        let a: Vec<_> = attrs(&b[NLMSG_HDRLEN + 4..]).collect();
        assert_eq!(a.len(), 3);
        assert_eq!(string(a[0].1).as_deref(), Some("wg0"));
        assert_eq!(attrs(a[1].1).next().and_then(|(_, v)| string(v)).as_deref(), Some("wireguard"));
        assert_eq!(ne32(a[2].1), Some(1420));
    }

    #[test]
    fn acks_errors_and_other_sequences() {
        let msg = |kind: u16, seq: u32, code: i32| {
            let mut v = Vec::new();
            v.extend_from_slice(&20u32.to_ne_bytes());
            v.extend_from_slice(&kind.to_ne_bytes());
            v.extend_from_slice(&0u16.to_ne_bytes());
            v.extend_from_slice(&seq.to_ne_bytes());
            v.extend_from_slice(&0u32.to_ne_bytes());
            v.extend_from_slice(&code.to_ne_bytes());
            v
        };
        let mut out = Vec::new();
        let mut d = msg(16, 3, 0);
        d.extend(msg(NLMSG_ERROR, 2, -17)); // an older request's: skipped
        d.extend(msg(NLMSG_ERROR, 3, -17));
        assert_eq!(parse_datagram(&d, 3, &mut out), Ok(End::Done(-17)));
        assert_eq!(out.len(), 1);
        assert_eq!(parse_datagram(&msg(NLMSG_DONE, 3, 0), 3, &mut out), Ok(End::Done(0)));
        let mut bad = msg(16, 3, 0);
        bad[0..4].copy_from_slice(&400u32.to_ne_bytes());
        assert!(parse_datagram(&bad, 3, &mut out).is_err());
    }
}
