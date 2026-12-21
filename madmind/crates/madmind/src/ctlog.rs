//! Traffic log (madmind-api `traffic`): conntrack DESTROY events, read over
//! ctnetlink (multicast group NFNLGRP_CONNTRACK_DESTROY), one record per
//! connection whose mark carries a rule's traffic id, kept in a ring buffer
//! numbered from 1 at each start and read by the backend with a cursor
//! (`traffic_read`).
//!
//! Bytes need nf_conntrack_acct, the start time nf_conntrack_timestamp: the
//! unit turns both on before madmind starts (ExecStartPre); the reply says
//! whether they are on. The listener is a thread of its own and subscribes
//! again after an error, every 30 s.
//!
//! It is subscribed only while the loaded ruleset marks connections for the
//! log (a `set_ct_mark` on [`MARK_MASK`] bits, [`follow`]): with no rule
//! logging traffic, the kernel prepares no DESTROY message for madmind.

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use madmind_api::firewall::{Action, Ruleset};
use madmind_api::sessions::{Session, Tuple};
use madmind_api::traffic::{MARK_MASK, RING_SIZE, TrafficRead, TrafficReadReply, TrafficRecord, traffic_id};
use netlink_sys::{Socket, protocols::NETLINK_NETFILTER};
use tracing::{info, warn};

use crate::ct::{align4, attrs, be64, counters, parse_session};
use crate::events;

const NLMSG_HDRLEN: usize = 16;
const ENOBUFS: i32 = 105;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_DELETE: u16 = 2;
const NFNLGRP_CONNTRACK_DESTROY: u32 = 3;
const AF_INET: u8 = 2;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_TIMESTAMP: u16 = 20;
const CTA_TIMESTAMP_START: u16 = 1;
const CTA_TIMESTAMP_STOP: u16 = 2;

const ACCT: &str = "/proc/sys/net/netfilter/nf_conntrack_acct";
const TSTAMP: &str = "/proc/sys/net/netfilter/nf_conntrack_timestamp";
const RETRY: Duration = Duration::from_secs(30);
/// How often the idle listener checks whether it is wanted (woken at once by
/// [`follow`]), and the pause between two drains of the socket.
const IDLE: Duration = Duration::from_secs(2);
const DRAIN: Duration = Duration::from_millis(100);
/// How long the listener stays after the last logging rule went: the marked
/// connections still open end later (a fast path one ~30-40 s after its last
/// packet) and are still recorded.
const LINGER: Duration = Duration::from_secs(600);
const EAGAIN: i32 = 11;

/// The loaded ruleset marks connections for the traffic log.
static WANTED: AtomicBool = AtomicBool::new(false);
/// Subscribed: the kernel sends the events.
static LISTENING: AtomicBool = AtomicBool::new(false);
/// How long [`follow`] waits for the subscription (normally under 1 ms).
const SUBSCRIBE: Duration = Duration::from_millis(300);
/// The listener thread, woken when WANTED turns on.
static LISTENER: OnceLock<std::thread::Thread> = OnceLock::new();

/// Whether a ruleset marks connections for the traffic log.
pub fn marks_traffic(ruleset: &Ruleset) -> bool {
    ruleset
        .chains
        .iter()
        .flat_map(|c| c.rules.iter())
        .any(|r| matches!(r.action, Action::SetCtMark { mask, .. } if mask & MARK_MASK != 0))
}

/// Called whenever the firewall loads a ruleset (None: the fail-closed table).
///
/// The kernel gives a connection its event slot only while someone listens
/// (`nf_conntrack_events` = 2): the listener is woken at once and waited for,
/// so the first connections of a new logging rule are not missed.
pub fn follow(ruleset: Option<&Ruleset>) {
    let wanted = ruleset.is_some_and(marks_traffic);
    if !WANTED.swap(wanted, Ordering::Relaxed)
        && wanted
        && let Some(t) = LISTENER.get()
    {
        t.unpark();
        let end = std::time::Instant::now() + SUBSCRIBE;
        while !LISTENING.load(Ordering::Relaxed) && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

// --- Ring ----------------------------------------------------------------------

struct Ring {
    boot: String,
    next: u64,
    records: VecDeque<TrafficRecord>,
    size: usize,
    kernel_lost: u64,
    error: Option<String>,
}

impl Ring {
    fn new(size: usize) -> Self {
        Ring { boot: events::boot_id(), next: 1, records: VecDeque::new(), size, kernel_lost: 0, error: None }
    }

    fn push(&mut self, mut r: TrafficRecord) {
        r.seq = self.next;
        self.next += 1;
        if self.records.len() >= self.size {
            self.records.pop_front();
        }
        self.records.push_back(r);
    }

    fn read(&self, req: &TrafficRead) -> TrafficReadReply {
        let after = if req.boot.as_deref() == Some(self.boot.as_str()) { req.after } else { 0 };
        let first = self.records.front().map_or(self.next, |r| r.seq);
        let lost = first.saturating_sub(after + 1);
        let records: Vec<TrafficRecord> =
            self.records.iter().filter(|r| r.seq > after).take(req.limit()).cloned().collect();
        let next = records.last().map_or(after.min(self.next - 1), |r| r.seq);
        TrafficReadReply {
            boot: self.boot.clone(),
            records,
            next,
            lost,
            kernel_lost: self.kernel_lost,
            accounting: false,
            timestamps: false,
            error: self.error.clone(),
        }
    }
}

fn ring() -> &'static Mutex<Ring> {
    static RING: OnceLock<Mutex<Ring>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(Ring::new(RING_SIZE)))
}

fn with_ring<T>(f: impl FnOnce(&mut Ring) -> T) -> T {
    f(&mut ring().lock().unwrap_or_else(std::sync::PoisonError::into_inner))
}

fn sysctl_on(path: &str) -> bool {
    std::fs::read_to_string(path).is_ok_and(|s| s.trim() == "1")
}

pub fn read(req: &TrafficRead) -> TrafficReadReply {
    let mut reply = with_ring(|r| r.read(req));
    reply.accounting = sysctl_on(ACCT);
    reply.timestamps = sysctl_on(TSTAMP);
    reply
}

// --- Records -------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What a DESTROY event carries beyond a dump entry: each direction's
/// counters, start and stop (ns).
#[derive(Default)]
struct Extra {
    out: (Option<u64>, Option<u64>),
    back: (Option<u64>, Option<u64>),
    start: Option<u64>,
    stop: Option<u64>,
}

fn extra(data: &[u8]) -> Extra {
    let mut e = Extra::default();
    for (kind, d) in attrs(data) {
        match kind {
            CTA_COUNTERS_ORIG => e.out = counters(d),
            CTA_COUNTERS_REPLY => e.back = counters(d),
            CTA_TIMESTAMP => {
                for (k, v) in attrs(d) {
                    match k {
                        CTA_TIMESTAMP_START => e.start = be64(v),
                        CTA_TIMESTAMP_STOP => e.stop = be64(v),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    e
}

fn ns_to_ms(ns: Option<u64>) -> Option<u64> {
    ns.filter(|&n| n > 0).map(|n| n / 1_000_000)
}

fn changed(a: Ipv4Addr, b: Ipv4Addr) -> Option<String> {
    (a != b).then(|| a.to_string())
}

fn port_changed(a: Option<u16>, b: Option<u16>) -> Option<u16> {
    if a != b { a } else { None }
}

/// A record of a forgotten connection, when its mark names a rule.
fn record(s: &Session, e: &Extra) -> Option<TrafficRecord> {
    let rule = traffic_id(s.mark)?;
    let (o, r): (&Tuple, &Tuple) = (&s.orig, &s.reply);
    let start = ns_to_ms(e.start);
    Some(TrafficRecord {
        seq: 0,
        start,
        end: ns_to_ms(e.stop).unwrap_or_else(now_ms).max(start.unwrap_or(0)),
        rule,
        proto: s.proto,
        src: o.src.to_string(),
        dst: o.dst.to_string(),
        sport: o.sport,
        dport: o.dport,
        icmp_type: o.icmp_type,
        // the answer comes back to the translated source, from the real destination
        snat: changed(r.dst, o.src),
        snat_port: port_changed(r.dport, o.sport),
        dnat: changed(r.src, o.dst),
        dnat_port: port_changed(r.sport, o.dport),
        packets_out: e.out.0,
        bytes_out: e.out.1,
        packets_in: e.back.0,
        bytes_in: e.back.1,
        replied: s.seen_reply,
        offloaded: s.offloaded,
    })
}

/// The records of one datagram of the group.
fn datagram(mut buf: &[u8], out: &mut Vec<TrafficRecord>) {
    while buf.len() >= NLMSG_HDRLEN {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < NLMSG_HDRLEN || len > buf.len() {
            break;
        }
        let payload = &buf[NLMSG_HDRLEN..len];
        if kind == (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE
            && payload.len() >= 4
            && payload[0] == AF_INET
            && let Some(s) = parse_session(&payload[4..])
            && let Some(r) = record(&s, &extra(&payload[4..]))
        {
            out.push(r);
        }
        buf = &buf[align4(len).min(buf.len())..];
    }
}

// --- Listener ------------------------------------------------------------------

/// Subscribe and read until the log is no longer wanted (Ok) or an error.
fn listen() -> io::Result<()> {
    let mut socket = Socket::new(NETLINK_NETFILTER)?;
    socket.bind_auto()?;
    let _ = socket.set_rx_buf_sz(8i32 << 20);
    socket.add_membership(NFNLGRP_CONNTRACK_DESTROY)?;
    socket.set_non_blocking(true)?;
    with_ring(|r| r.error = None);
    LISTENING.store(true, Ordering::Relaxed);
    info!(acct = sysctl_on(ACCT), timestamp = sysctl_on(TSTAMP), "traffic log: listening to conntrack");
    let mut unwanted_since: Option<std::time::Instant> = None;
    loop {
        if WANTED.load(Ordering::Relaxed) {
            unwanted_since = None;
        } else if unwanted_since.get_or_insert_with(std::time::Instant::now).elapsed() >= LINGER {
            break;
        }
        // everything waiting, then a pause: one wake-up per batch
        loop {
            let buf = match socket.recv_from_full() {
                Ok((buf, _)) => buf,
                Err(e) if e.raw_os_error() == Some(EAGAIN) || e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(ENOBUFS) => {
                    with_ring(|r| r.kernel_lost += 1);
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut records = Vec::new();
            datagram(&buf, &mut records);
            if !records.is_empty() {
                with_ring(|r| records.into_iter().for_each(|x| r.push(x)));
            }
        }
        std::thread::sleep(DRAIN);
    }
    info!("traffic log: no rule logs traffic, conntrack events left");
    Ok(())
}

/// The listener thread; it subscribes again after an error.
pub fn spawn() {
    let started = std::thread::Builder::new().name("ctlog".into()).spawn(|| {
        let mut reported = false;
        loop {
            if !WANTED.load(Ordering::Relaxed) {
                std::thread::park_timeout(IDLE);
                continue;
            }
            let ended = listen();
            LISTENING.store(false, Ordering::Relaxed);
            if let Err(e) = ended {
                let message = format!("traffic log: conntrack events not readable: {e}");
                with_ring(|r| r.error = Some(e.to_string()));
                if !reported {
                    events::system(
                        events::Level::Warning,
                        "firewall.traffic_log_failed",
                        None,
                        message,
                        events::data([("error", &e.to_string())]),
                    );
                    reported = true;
                } else {
                    warn!("{message}");
                }
                std::thread::sleep(RETRY);
            }
        }
    });
    match started {
        Ok(handle) => {
            let _ = LISTENER.set(handle.thread().clone());
            // a ruleset loaded before the thread was known
            if WANTED.load(Ordering::Relaxed) {
                handle.thread().unpark();
            }
        }
        Err(e) => with_ring(|r| r.error = Some(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut b = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        b.extend_from_slice(&kind.to_ne_bytes());
        b.extend_from_slice(data);
        b.resize(align4(b.len()), 0);
        b
    }

    fn nest(kind: u16, parts: &[Vec<u8>]) -> Vec<u8> {
        attr(kind | 0x8000, &parts.concat())
    }

    fn tuple(kind: u16, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        nest(
            kind,
            &[
                nest(1, &[attr(1, &src), attr(2, &dst)]),
                nest(2, &[attr(1, &[6]), attr(2, &sport.to_be_bytes()), attr(3, &dport.to_be_bytes())]),
            ],
        )
    }

    fn counter(kind: u16, packets: u64, bytes: u64) -> Vec<u8> {
        nest(kind, &[attr(1, &packets.to_be_bytes()), attr(2, &bytes.to_be_bytes())])
    }

    /// A DESTROY of lan 10.0.0.2:40000 -> 1.1.1.1:443 masqueraded to 203.0.113.1:50000.
    fn destroy(mark: u32) -> Vec<u8> {
        let mut body = vec![AF_INET, 0, 0, 0];
        body.extend(tuple(1, [10, 0, 0, 2], [1, 1, 1, 1], 40000, 443));
        body.extend(tuple(2, [1, 1, 1, 1], [203, 0, 113, 1], 443, 50000));
        body.extend(attr(3, &(1u32 << 1).to_be_bytes()));
        body.extend(attr(8, &mark.to_be_bytes()));
        body.extend(counter(CTA_COUNTERS_ORIG, 10, 1200));
        body.extend(counter(CTA_COUNTERS_REPLY, 12, 9000));
        body.extend(nest(
            CTA_TIMESTAMP,
            &[
                attr(CTA_TIMESTAMP_START, &1_700_000_000_000_000_000u64.to_be_bytes()),
                attr(CTA_TIMESTAMP_STOP, &1_700_000_005_500_000_000u64.to_be_bytes()),
            ],
        ));
        let mut m = ((NLMSG_HDRLEN + body.len()) as u32).to_ne_bytes().to_vec();
        m.extend_from_slice(&((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE).to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend(body);
        m
    }

    #[test]
    fn marked_connection_recorded() {
        let mut out = Vec::new();
        let mut buf = destroy(0x0001_0007);
        // not marked by a logging rule (policy NAT mark only): skipped
        buf.extend(destroy(0x0001_0000));
        datagram(&buf, &mut out);
        assert_eq!(out.len(), 1);
        let r = &out[0];
        assert_eq!((r.rule, r.proto, r.src.as_str(), r.dst.as_str()), (7, 6, "10.0.0.2", "1.1.1.1"));
        assert_eq!((r.sport, r.dport), (Some(40000), Some(443)));
        assert_eq!((r.snat.as_deref(), r.snat_port, r.dnat.as_deref()), (Some("203.0.113.1"), Some(50000), None));
        assert_eq!(
            (r.packets_out, r.bytes_out, r.packets_in, r.bytes_in),
            (Some(10), Some(1200), Some(12), Some(9000))
        );
        assert_eq!((r.start, r.end), (Some(1_700_000_000_000), 1_700_000_005_500));
        assert!(r.replied && !r.offloaded);
    }

    #[test]
    fn wanted_only_with_traffic_marks() {
        let rs = |rules: &str| -> Ruleset {
            serde_json::from_str(&format!(
                r#"{{"sets": [], "chains": [{{"name": "forward", "hook": "forward", "rules": [{rules}]}}]}}"#
            ))
            .unwrap_or_else(|e| panic!("{e}"))
        };
        let nat = r#"{"action": {"type": "set_ct_mark", "value": 65536, "mask": 16711680}}"#;
        let traffic = r#"{"action": {"type": "set_ct_mark", "value": 3, "mask": 65535}}"#;
        assert!(!marks_traffic(&rs(nat)), "a policy NAT mark only");
        assert!(marks_traffic(&rs(&format!("{nat}, {traffic}"))));
        follow(Some(&rs(traffic)));
        assert!(WANTED.load(Ordering::Relaxed));
        follow(None);
        assert!(!WANTED.load(Ordering::Relaxed));
    }

    #[test]
    fn ring_cursor() {
        let mut ring = Ring::new(2);
        let mut out = Vec::new();
        for _ in 0..3 {
            datagram(&destroy(5), &mut out);
        }
        out.into_iter().for_each(|r| ring.push(r));
        let all = ring.read(&TrafficRead::default());
        assert_eq!((all.records.len(), all.next, all.lost), (2, 3, 1));
        let more = ring.read(&TrafficRead { boot: Some(all.boot.clone()), after: 3, max: None });
        assert_eq!((more.records.len(), more.next), (0, 3));
    }
}
