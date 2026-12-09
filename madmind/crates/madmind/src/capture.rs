//! Packet captures (`capture_*`): one tcpdump per capture in a transient unit
//! of its own (madmind has no raw sockets), its lines in a bounded buffer read
//! with a cursor, its pcap in madmind's cache directory, fetched in pieces.
//!
//! A capture ends at its packet count, its duration, its largest size, on
//! request, or when nobody has read it for a while (the backend is gone).

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read as _, Seek as _};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use madmind_api::capture::{
    CaptureCheck, CaptureEnd, CaptureFetch, CaptureFetchReply, CaptureId, CaptureRead, CaptureReadReply, CaptureStart,
    PCAP_MAX, PIECE_MAX, RUNNING_MAX,
};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
use tracing::{info, warn};

use crate::{sysutil, transient};

const DIR: &str = "/var/cache/madmind/captures";
/// Lines kept for the reader, their length, and most of them in one reply.
const LINES_MAX: usize = 20_000;
const LINE_MAX: usize = 2000;
const READ_MAX: usize = 2000;
const TICK: Duration = Duration::from_millis(200);
/// Not read for this long: nobody is there any more.
const ABANDONED: Duration = Duration::from_secs(30);
/// An ended capture is kept this long.
const KEPT: Duration = Duration::from_secs(1800);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

struct State {
    lines: VecDeque<String>,
    /// Number of the first line in `lines`.
    first: u64,
    packets: u64,
    bytes: u64,
    last_read: Instant,
    /// Why it was asked to stop.
    stop: Option<CaptureEnd>,
    end: Option<(CaptureEnd, Option<String>, Instant)>,
}

struct Capture {
    unit: String,
    pcap: PathBuf,
    state: Mutex<State>,
}

impl Capture {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn running(&self) -> bool {
        self.state().end.is_none()
    }
}

pub struct Captures {
    dir: PathBuf,
    /// None in the tests: tcpdump (a fake) is started directly.
    systemd_run: Option<PathBuf>,
    tcpdump: PathBuf,
    systemctl: PathBuf,
    abandoned: Duration,
    all: Mutex<BTreeMap<u64, Arc<Capture>>>,
}

pub fn captures() -> &'static Arc<Captures> {
    static ALL: OnceLock<Arc<Captures>> = OnceLock::new();
    ALL.get_or_init(|| {
        Arc::new(Captures {
            dir: DIR.into(),
            systemd_run: Some("/usr/bin/systemd-run".into()),
            tcpdump: "/usr/bin/tcpdump".into(),
            systemctl: "/usr/bin/systemctl".into(),
            abandoned: ABANDONED,
            all: Mutex::default(),
        })
    })
}

/// What tcpdump said last, without its name.
fn message(stderr: &str) -> String {
    let last = stderr.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("failed");
    last.strip_prefix("tcpdump: ").unwrap_or(last).to_string()
}

/// NoNewPrivileges stays off: the AppArmor profile of tcpdump is entered at exec.
fn props(dir: &str, seconds: u32) -> Vec<String> {
    vec![
        "ProtectSystem=strict".into(),
        format!("ReadWritePaths={dir}"),
        "ProtectHome=yes".into(),
        "PrivateTmp=yes".into(),
        "PrivateDevices=yes".into(),
        "RestrictAddressFamilies=AF_PACKET AF_NETLINK AF_UNIX AF_INET AF_INET6".into(),
        "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID".into(),
        format!("RuntimeMaxSec={seconds}"),
    ]
}

/// `tcpdump -d`: the filter compiled for the interface, nothing captured.
pub async fn check(req: CaptureCheck) -> Result<(), String> {
    if req.filter.is_empty() {
        return Ok(());
    }
    tokio::task::spawn_blocking(move || {
        let props = props("-/var/cache/madmind", 8);
        let props: Vec<&str> = props[..props.len() - 1].iter().map(String::as_str).collect();
        let command = ["/usr/bin/tcpdump", "-d", "-i", req.interface.as_str(), "--", &req.filter];
        let out = transient::run(&props, &command, None, Duration::from_secs(15))?;
        if out.success { Ok(()) } else { Err(message(&out.stderr)) }
    })
    .await
    .map_err(|e| format!("capture: {e}"))?
}

impl Captures {
    fn all(&self) -> MutexGuard<'_, BTreeMap<u64, Arc<Capture>>> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, id: u64) -> Result<Arc<Capture>, String> {
        self.all().get(&id).cloned().ok_or_else(|| "no such capture".to_string())
    }

    /// No capture survives madmind, nor its file.
    pub fn clear(&self) {
        sysutil::remove(&self.dir);
    }

    /// Forget the captures that ended long ago.
    pub fn expire(&self) {
        self.all().retain(|_, c| {
            let old = matches!(&c.state().end, Some((_, _, at)) if at.elapsed() > KEPT);
            if old {
                sysutil::remove(&c.pcap);
            }
            !old
        });
    }

    pub async fn start(self: &Arc<Self>, req: CaptureStart) -> Result<CaptureId, String> {
        self.expire();
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let (id, capture) = {
            let mut all = self.all();
            if all.values().filter(|c| c.running()).count() >= RUNNING_MAX {
                return Err(format!("{RUNNING_MAX} captures already running"));
            }
            // never an id of before a restart of madmind
            let now = std::time::UNIX_EPOCH.elapsed().map_or(1, |d| u64::try_from(d.as_millis()).unwrap_or(1));
            let id = all.keys().last().map_or(now, |last| now.max(last + 1));
            let capture = Arc::new(Capture {
                unit: format!("madmin-capture-{id}.service"),
                // the extension is what tcpdump's AppArmor profile lets it write
                pcap: self.dir.join(format!("{id}.pcap")),
                state: Mutex::new(State {
                    lines: VecDeque::new(),
                    first: 0,
                    packets: 0,
                    bytes: 0,
                    last_read: Instant::now(),
                    stop: None,
                    end: None,
                }),
            });
            all.insert(id, capture.clone());
            (id, capture)
        };
        match self.spawn(&capture, &req) {
            Ok(child) => {
                info!("capture {id} on {} ({} s): {}", req.interface.as_str(), req.duration, req.filter);
                let me = self.clone();
                tokio::spawn(async move { me.follow(id, &capture, child, req.duration).await });
                Ok(CaptureId { id })
            }
            Err(e) => {
                self.all().remove(&id);
                Err(e)
            }
        }
    }

    fn spawn(&self, c: &Capture, req: &CaptureStart) -> Result<tokio::process::Child, String> {
        let mut args: Vec<String> = Vec::new();
        if self.systemd_run.is_some() {
            args.extend(["--wait", "--pipe", "--quiet", "--collect", "--unit"].map(String::from));
            args.push(c.unit.clone());
            for p in props(&self.dir.display().to_string(), req.duration + 30) {
                args.extend(["-p".to_string(), p]);
            }
            args.extend(["--".to_string(), self.tcpdump.display().to_string()]);
        }
        args.extend(["-i", req.interface.as_str(), "-nn", "-l", "-U", "-s"].map(String::from));
        args.extend([req.snaplen.to_string(), "-c".into(), req.packets.to_string()]);
        // without -Z tcpdump drops to its own user before creating the file
        args.extend(["-Z", "root", "-w"].map(String::from));
        args.extend([c.pcap.display().to_string(), "--print".into()]);
        if req.link_level {
            args.push("-e".into());
        }
        if req.verbose {
            args.push("-v".into());
        }
        if !req.filter.is_empty() {
            args.extend(["--".into(), req.filter.clone()]);
        }
        tokio::process::Command::new(self.systemd_run.as_ref().unwrap_or(&self.tcpdump))
            .args(&args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("tcpdump: {e}"))
    }

    /// Its lines into the buffer and its limits, until it ends.
    async fn follow(&self, id: u64, c: &Capture, mut child: tokio::process::Child, duration: u32) {
        let (Some(out), Some(mut err)) = (child.stdout.take(), child.stderr.take()) else { return };
        let stderr = tokio::spawn(async move {
            let mut text = Vec::new();
            let _ = (&mut err).take(64 << 10).read_to_end(&mut text).await;
            // drained to the end: a full pipe would stop tcpdump
            let _ = tokio::io::copy(&mut err, &mut tokio::io::sink()).await;
            String::from_utf8_lossy(&text).into_owned()
        });
        let deadline = Instant::now() + Duration::from_secs(duration.into());
        let mut out = BufReader::with_capacity(1 << 16, out);
        let mut tick = tokio::time::interval(TICK);
        let mut line = Vec::new();
        // in the background: tcpdump stops only if its lines are still read
        let mut stopping: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            tokio::select! {
                read = out.read_until(b'\n', &mut line) => {
                    match read {
                        Ok(n) if n > 0 => c.state().push(&line),
                        _ => break,
                    }
                    line.clear();
                }
                _ = tick.tick() => {
                    let bytes = std::fs::metadata(&c.pcap).map_or(0, |m| m.len());
                    let stop = {
                        let mut s = c.state();
                        s.bytes = bytes;
                        if s.stop.is_none() {
                            s.stop = if bytes >= PCAP_MAX { Some(CaptureEnd::Size) }
                                else if Instant::now() >= deadline { Some(CaptureEnd::Duration) }
                                else if s.last_read.elapsed() > self.abandoned { Some(CaptureEnd::Stopped) }
                                else { None };
                        }
                        s.stop.is_some()
                    };
                    if stop && stopping.as_ref().is_none_or(|s| s.is_finished()) {
                        stopping = Some(self.stop_unit(&c.unit));
                    }
                }
            }
        }
        let status = tokio::time::timeout(STOP_TIMEOUT, child.wait()).await;
        let ok = matches!(&status, Ok(Ok(s)) if s.success());
        let stderr = stderr.await.unwrap_or_default();
        let bytes = std::fs::metadata(&c.pcap).map_or(0, |m| m.len());
        let mut s = c.state();
        s.bytes = bytes;
        let (end, error) = match s.stop {
            Some(why) => (why, None),
            None if ok => (CaptureEnd::Count, None),
            None => (CaptureEnd::Error, Some(message(&stderr))),
        };
        info!("capture {id} ended ({end:?}): {} packets, {bytes} bytes", s.packets);
        s.end = Some((end, error, Instant::now()));
    }

    /// SIGTERM: tcpdump writes out its pcap and leaves. Asked again at the
    /// next tick when the unit was not there yet.
    fn stop_unit(&self, unit: &str) -> tokio::task::JoinHandle<()> {
        let systemctl = self.systemctl.clone();
        let unit = unit.to_string();
        tokio::task::spawn_blocking(move || {
            if let Err(e) = sysutil::run(&systemctl, &["stop", &unit], STOP_TIMEOUT) {
                warn!("capture: {e}");
            }
        })
    }

    /// Returns once it has ended, or after a while.
    pub async fn stop(&self, req: CaptureId) -> Result<(), String> {
        let c = self.get(req.id)?;
        {
            let mut s = c.state();
            if s.end.is_none() && s.stop.is_none() {
                s.stop = Some(CaptureEnd::Stopped);
            }
        }
        let deadline = Instant::now() + STOP_TIMEOUT;
        while c.running() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    pub fn read(&self, req: &CaptureRead) -> Result<CaptureReadReply, String> {
        let c = self.get(req.id)?;
        let mut s = c.state();
        s.last_read = Instant::now();
        Ok(s.read(req.after))
    }

    pub fn fetch(&self, req: &CaptureFetch) -> Result<CaptureFetchReply, String> {
        let c = self.get(req.id)?;
        if c.running() {
            return Err("the capture is still running".into());
        }
        let err = |e: std::io::Error| format!("pcap: {e}");
        let mut f = std::fs::File::open(&c.pcap).map_err(err)?;
        let size = f.metadata().map_err(err)?.len();
        f.seek(std::io::SeekFrom::Start(req.offset)).map_err(err)?;
        let mut piece = Vec::new();
        f.take(PIECE_MAX.into()).read_to_end(&mut piece).map_err(err)?;
        Ok(CaptureFetchReply { data: STANDARD.encode(&piece), size })
    }

    /// Stop it if it runs, and forget it with its file.
    pub async fn delete(&self, req: CaptureId) -> Result<(), String> {
        self.stop(req.clone()).await?;
        if let Some(c) = self.all().remove(&req.id) {
            sysutil::remove(&c.pcap);
        }
        Ok(())
    }
}

impl State {
    fn push(&mut self, raw: &[u8]) {
        let text = String::from_utf8_lossy(raw);
        let line: String = text.trim_end_matches(['\n', '\r']).chars().take(LINE_MAX).collect();
        // -v: what follows a packet's first line starts with a blank
        if line.starts_with(|c: char| !c.is_whitespace()) {
            self.packets += 1;
        }
        self.lines.push_back(line);
        if self.lines.len() > LINES_MAX {
            self.lines.pop_front();
            self.first += 1;
        }
    }

    fn read(&self, after: u64) -> CaptureReadReply {
        let total = self.first + self.lines.len() as u64;
        let from = after.clamp(self.first, total);
        let skip = usize::try_from(from - self.first).unwrap_or(usize::MAX);
        let lines: Vec<String> = self.lines.iter().skip(skip).take(READ_MAX).cloned().collect();
        let next = from + lines.len() as u64;
        let (end, error) = match &self.end {
            Some((end, error, _)) if next == total => (Some(*end), error.clone()),
            _ => (None, None),
        };
        CaptureReadReply {
            lines,
            next,
            lost: self.first.saturating_sub(after),
            packets: self.packets,
            bytes: self.bytes,
            end,
            error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    fn script(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
    }

    /// A tcpdump that writes "PCAP" where `-w` says and prints two packets,
    /// then runs `then`; systemctl stop ends it.
    fn fake(dir: &Path, then: &str) -> Arc<Captures> {
        script(
            &dir.join("tcpdump"),
            &format!(
                "echo $$ > {d}/pid\nwhile [ \"$1\" != -w ]; do shift; done\nprintf PCAP > \"$2\"\n\
                 echo 'IP a > b'; echo '    more'; echo 'IP c > d'\ntrap 'exit 0' TERM\n{then}",
                d = dir.display()
            ),
        );
        script(&dir.join("systemctl"), &format!("kill -TERM $(cat {}/pid)", dir.display()));
        Arc::new(Captures {
            dir: dir.join("captures"),
            systemd_run: None,
            tcpdump: dir.join("tcpdump"),
            systemctl: dir.join("systemctl"),
            abandoned: ABANDONED,
            all: Mutex::default(),
        })
    }

    fn spec(duration: u32) -> CaptureStart {
        serde_json::from_value(serde_json::json!({"interface": "any", "duration": duration, "packets": 2}))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    async fn ended(c: &Captures, id: u64) -> CaptureReadReply {
        for _ in 0..200 {
            let r = c.read(&CaptureRead { id, after: 0 }).unwrap_or_else(|e| panic!("{e}"));
            if r.end.is_some() {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("not ended");
    }

    const WAIT: &str = "while :; do sleep 0.05; done";

    #[tokio::test]
    async fn count_fetch_delete() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let c = fake(dir.path(), "exit 0");
        let id = c.start(spec(10)).await.unwrap_or_else(|e| panic!("{e}")).id;
        let r = ended(&c, id).await;
        assert_eq!((r.end, r.packets, r.next, r.lost, r.bytes), (Some(CaptureEnd::Count), 2, 3, 0, 4));
        assert_eq!(r.lines, ["IP a > b", "    more", "IP c > d"]);
        let piece = c.fetch(&CaptureFetch { id, offset: 1 }).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((STANDARD.decode(&piece.data).unwrap_or_default(), piece.size), (b"CAP".to_vec(), 4));
        assert_eq!(c.fetch(&CaptureFetch { id, offset: 4 }).map(|p| p.data), Ok(String::new()));
        assert_eq!(c.delete(CaptureId { id }).await, Ok(()));
        assert!(c.read(&CaptureRead { id, after: 0 }).is_err());
        assert!(!dir.path().join(format!("captures/{id}.pcap")).exists());
    }

    #[tokio::test]
    async fn limits() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let c = fake(dir.path(), WAIT);
        let id = c.start(spec(1)).await.unwrap_or_else(|e| panic!("{e}")).id;
        assert!(c.fetch(&CaptureFetch { id, offset: 0 }).is_err());
        assert_eq!(ended(&c, id).await.end, Some(CaptureEnd::Duration));
        let id = c.start(spec(60)).await.unwrap_or_else(|e| panic!("{e}")).id;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(c.stop(CaptureId { id }).await, Ok(()));
        assert_eq!(ended(&c, id).await.end, Some(CaptureEnd::Stopped));
        script(&dir.path().join("tcpdump"), "echo 'tcpdump: eth9: No such device exists' >&2; exit 1");
        let id = c.start(spec(60)).await.unwrap_or_else(|e| panic!("{e}")).id;
        let r = ended(&c, id).await;
        assert_eq!((r.end, r.error.as_deref()), (Some(CaptureEnd::Error), Some("eth9: No such device exists")));
    }

    #[test]
    fn buffer() {
        let mut s = State {
            lines: VecDeque::new(),
            first: 0,
            packets: 0,
            bytes: 0,
            last_read: Instant::now(),
            stop: None,
            end: None,
        };
        for i in 0..LINES_MAX + 10 {
            s.push(format!("p{i}\n").as_bytes());
        }
        let r = s.read(0);
        assert_eq!((r.lost, r.lines.len(), r.lines[0].as_str()), (10, READ_MAX, "p10"));
        assert_eq!(r.next, 10 + READ_MAX as u64);
        s.end = Some((CaptureEnd::Count, None, Instant::now()));
        assert_eq!(s.read(r.next).end, None, "lines left");
        let last = s.read(LINES_MAX as u64 + 9);
        assert_eq!((last.lines.len(), last.end), (1, Some(CaptureEnd::Count)));
    }
}
