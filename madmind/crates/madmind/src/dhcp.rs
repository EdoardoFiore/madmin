//! The DHCP server, Kea DHCPv4 (`dhcp_apply`, `dhcp_render`, `dhcp_status`,
//! `dhcp_leases`).
//!
//! kea-dhcp4.conf is written here as serialized JSON from typed values:
//! nothing the caller sends becomes a parameter of its own choosing. A
//! running Kea tests the new configuration over its control socket
//! (`config-test`) before the file is replaced, then reloads it
//! (`config-reload`); a stopped one is started and has to answer on its
//! socket, else the previous file is put back. Kea reads only /etc/kea
//! (AppArmor) and runs as _kea, so `kea-dhcp4 -t` cannot run from here.
//!
//! Interfaces not present (a VLAN not up yet) are left out, as Kea refuses
//! a configuration naming one; every [`WATCH_INTERVAL`] madmind renders the
//! configuration again and reloads Kea when it changed (an interface came
//! up, the file was edited) or starts it when it should run and does not.
//! The last configuration is kept and applied again when madmind starts.
//!
//! Requests of this machine's own cards are dropped: Ubuntu asks for an
//! address on every card netplan does not mention, and one on the same bridge
//! as the LAN would get a second address of the network served here.

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use madmind_api::dhcp::{
    DhcpApply, DhcpApplyReply, DhcpLease, DhcpLeasesReply, DhcpOption, DhcpRenderReply, DhcpStatusReply, DhcpSubnet,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::sysutil;

pub const STATE_PATH: &str = "/var/lib/madmind/dhcp.json";
pub const WATCH_INTERVAL: Duration = Duration::from_secs(15);
const UNIT: &str = "kea-dhcp4-server.service";
/// The server Kea replaces: never two DHCP servers on the same links.
const LEGACY_UNIT: &str = "isc-dhcp-server.service";
const UNIT_TIMEOUT: Duration = Duration::from_secs(90);
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const CTRL_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest answer read from Kea (all the leases).
const CTRL_MAX: u64 = 64 << 20;
const HEADER: &str = "// Written by madmind (MADMIN): any change here is overwritten\n";
/// Read by Kea (user _kea).
const MODE: u32 = 0o644;

/// Where the file goes and what it talks to: the real system, or a
/// directory and fakes in the tests.
#[derive(Debug, Clone)]
pub struct Paths {
    /// /etc/kea/kea-dhcp4.conf
    pub conf: PathBuf,
    /// Kea's control socket.
    pub socket: PathBuf,
    pub systemctl: PathBuf,
    pub journalctl: PathBuf,
    /// /sys/class/net: the interfaces present.
    pub net: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            conf: "/etc/kea/kea-dhcp4.conf".into(),
            socket: "/run/kea/kea4-ctrl-socket".into(),
            systemctl: "/usr/bin/systemctl".into(),
            journalctl: "/usr/bin/journalctl".into(),
            net: "/sys/class/net".into(),
        }
    }
}

// --- Rendering ---------------------------------------------------------------------

fn option_data(options: &[DhcpOption]) -> Vec<Value> {
    options.iter().map(|o| json!({"name": o.name, "data": o.data})).collect()
}

fn list<T: std::fmt::Display>(items: &[T]) -> String {
    items.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

fn subnet(s: &DhcpSubnet, present: bool) -> Value {
    let mut options = Vec::new();
    if !s.routers.is_empty() {
        options.push(json!({"name": "routers", "data": list(&s.routers)}));
    }
    if !s.dns_servers.is_empty() {
        options.push(json!({"name": "domain-name-servers", "data": list(&s.dns_servers)}));
    }
    if let Some(d) = &s.domain_name {
        options.push(json!({"name": "domain-name", "data": d}));
    }
    options.extend(option_data(&s.options));
    let reservations: Vec<Value> = s
        .reservations
        .iter()
        .map(|r| json!({"hw-address": r.hw_address, "ip-address": r.ip.to_string(), "hostname": r.hostname}))
        .collect();
    let mut v = json!({
        "id": s.id,
        "subnet": s.cidr(),
        "pools": [{"pool": format!("{} - {}", s.pool_start, s.pool_end)}],
        "valid-lifetime": s.valid_lifetime,
        "max-valid-lifetime": s.max_valid_lifetime,
        "option-data": options,
        "reservations": reservations,
    });
    if present && let Some(o) = v.as_object_mut() {
        o.insert("interface".into(), json!(s.interface));
    }
    v
}

/// The configuration as Kea takes it, and the interfaces left out because
/// they are not present. `own`: this machine's MAC addresses, not served.
pub fn config(spec: &DhcpApply, present: &dyn Fn(&str) -> bool, own: &[String]) -> (Value, Vec<String>) {
    let mut interfaces: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for s in &spec.subnets {
        let bucket = if present(&s.interface) { &mut interfaces } else { &mut missing };
        if !bucket.contains(&s.interface) {
            bucket.push(s.interface.clone());
        }
    }
    let subnets: Vec<Value> = spec.subnets.iter().map(|s| subnet(s, present(&s.interface))).collect();
    let mut v = json!({"Dhcp4": {
        "interfaces-config": {
            "interfaces": interfaces,
            // an address not assigned yet: retried rather than given up
            "service-sockets-max-retries": 100_000,
            "service-sockets-retry-wait-time": 5000,
        },
        "control-socket": {"socket-type": "unix", "socket-name": "kea4-ctrl-socket"},
        "lease-database": {"type": "memfile", "lfc-interval": 3600},
        "hooks-libraries": [{"library": "libdhcp_lease_cmds.so"}],
        "authoritative": true,
        "option-data": option_data(&spec.options),
        "subnet4": subnets,
        "loggers": [{"name": "kea-dhcp4", "output-options": [{"output": "stdout"}], "severity": "INFO"}],
    }});
    if !own.is_empty() {
        let test: Vec<String> = own.iter().map(|m| format!("pkt4.mac == 0x{}", m.replace(':', ""))).collect();
        // the class Kea drops the packets of
        v["Dhcp4"]["client-classes"] = json!([{"name": "DROP", "test": test.join(" or ")}]);
    }
    (v, missing)
}

pub fn render(v: &Value) -> String {
    let body = serde_json::to_string_pretty(v).unwrap_or_default();
    format!("{HEADER}{body}\n")
}

fn present_in(net: &Path) -> impl Fn(&str) -> bool + '_ {
    move |name: &str| net.join(name).exists()
}

/// MAC addresses of the physical cards, sorted. Virtual interfaces come and
/// go, and Ubuntu asks for no address on them.
fn own_macs(net: &Path) -> Vec<String> {
    let Ok(dir) = std::fs::read_dir(net) else { return Vec::new() };
    let mut macs: Vec<String> = dir
        .flatten()
        .filter(|e| e.path().join("device").exists())
        .filter_map(|e| std::fs::read_to_string(e.path().join("address")).ok())
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| {
            m.len() == 17 && m != "00:00:00:00:00:00" && m.split(':').all(|b| u8::from_str_radix(b, 16).is_ok())
        })
        .collect();
    macs.sort();
    macs.dedup();
    macs
}

// --- Kea ---------------------------------------------------------------------------

/// One command on Kea's control socket: its `arguments`, or the error.
/// `result` 3 (nothing found) counts as success.
pub fn ctrl(socket: &Path, command: &str, arguments: Option<&Value>) -> Result<Value, String> {
    let mut s = UnixStream::connect(socket).map_err(|e| format!("Kea control socket: {e}"))?;
    s.set_read_timeout(Some(CTRL_TIMEOUT)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(CTRL_TIMEOUT)).map_err(|e| e.to_string())?;
    let mut msg = json!({"command": command});
    if let (Some(a), Some(o)) = (arguments, msg.as_object_mut()) {
        o.insert("arguments".into(), a.clone());
    }
    let body = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
    s.write_all(&body).map_err(|e| format!("Kea control socket: {e}"))?;
    s.shutdown(std::net::Shutdown::Write).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    s.take(CTRL_MAX).read_to_end(&mut out).map_err(|e| format!("Kea control socket: {e}"))?;
    let v: Value = serde_json::from_slice(&out).map_err(|e| format!("Kea answer: {e}"))?;
    match v.get("result").and_then(Value::as_i64) {
        Some(0 | 3) => Ok(v.get("arguments").cloned().unwrap_or(Value::Null)),
        _ => Err(v.get("text").and_then(Value::as_str).unwrap_or("Kea refused the command").to_string()),
    }
}

fn systemctl(p: &Paths, verb: &str, unit: &str) -> Result<(), String> {
    let out = sysutil::run(&p.systemctl, &[verb, unit], UNIT_TIMEOUT)?;
    if out.success { Ok(()) } else { Err(format!("systemctl {verb} {unit}: {}", out.stderr)) }
}

fn unit_state(p: &Paths, unit: &str) -> String {
    sysutil::run(&p.systemctl, &["is-active", unit], UNIT_TIMEOUT).map(|o| o.stdout).unwrap_or_default()
}

/// Kea's last log lines, for an error.
fn journal(p: &Paths) -> String {
    let args = ["-u", UNIT, "-n", "8", "-o", "cat", "--no-pager"];
    let lines = sysutil::run(&p.journalctl, &args, Duration::from_secs(10)).map(|o| o.stdout).unwrap_or_default();
    let lines: Vec<&str> = lines.lines().filter(|l| l.contains("ERROR") || l.contains("FATAL")).collect();
    lines.join(" | ")
}

/// Started Kea answers on its socket with the file loaded; a configuration
/// it refuses makes it exit.
fn wait_ready(p: &Paths) -> Result<(), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if ctrl(&p.socket, "status-get", None).is_ok() {
            return Ok(());
        }
        let state = unit_state(p, UNIT);
        if Instant::now() >= deadline || matches!(state.as_str(), "failed" | "inactive") {
            let log = journal(p);
            return Err(if log.is_empty() {
                format!("Kea did not start ({state})")
            } else {
                format!("Kea did not start: {log}")
            });
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn write(p: &Paths, content: &str) -> Result<(), String> {
    sysutil::write_file(&p.conf, content.as_bytes(), MODE).map(|_| ()).map_err(|e| format!("{}: {e}", p.conf.display()))
}

/// The previous file back (none: the new one stays, Kea stays down).
fn put_back(p: &Paths, old: Option<&str>) {
    if let Some(old) = old
        && let Err(e) = write(p, old)
    {
        warn!("dhcp: {e}");
    }
}

pub fn apply_blocking(p: &Paths, spec: &DhcpApply) -> DhcpApplyReply {
    let mut reply = DhcpApplyReply::default();
    let (v, missing) = config(spec, &present_in(&p.net), &own_macs(&p.net));
    reply.missing_interfaces = missing;
    let text = render(&v);
    // Read the previous config only when it is a real file. If a lower-privileged
    // user (e.g. _kea in /etc/kea) planted a symlink there, reading through it
    // and later putting it back would copy the link target (a root-readable
    // secret) to the conf as a world-readable file. (audit lead 18)
    let old = match std::fs::symlink_metadata(&p.conf) {
        Ok(m) if m.file_type().is_file() => std::fs::read_to_string(&p.conf).ok(),
        _ => None,
    };
    let differs = old.as_deref() != Some(text.as_str());
    let active = unit_state(p, UNIT) == "active";

    if !spec.running {
        // the file follows (checked when Kea is started)
        if differs {
            match write(p, &text) {
                Ok(()) => reply.changed = true,
                Err(e) => reply.error = Some(e),
            }
        }
        if active {
            match systemctl(p, "stop", UNIT) {
                Ok(()) => reply.stopped = true,
                Err(e) => reply.error = Some(e),
            }
        }
        return reply;
    }

    if unit_state(p, LEGACY_UNIT) == "active"
        && let Err(e) = systemctl(p, "stop", LEGACY_UNIT)
    {
        warn!("dhcp: {e}");
    }

    if active {
        if !differs && !spec.restart {
            return reply;
        }
        if let Err(e) = ctrl(&p.socket, "config-test", Some(&v)) {
            reply.error = Some(format!("Kea refused the configuration: {e}"));
            return reply;
        }
        if differs {
            if let Err(e) = write(p, &text) {
                reply.error = Some(e);
                return reply;
            }
            reply.changed = true;
        }
        let done = if spec.restart {
            systemctl(p, "restart", UNIT).and_then(|()| wait_ready(p))
        } else {
            ctrl(&p.socket, "config-reload", None).map(|_| ())
        };
        match done {
            Ok(()) if spec.restart => reply.restarted = true,
            Ok(()) => reply.reloaded = true,
            Err(e) => {
                put_back(p, old.as_deref());
                let back = if spec.restart {
                    systemctl(p, "restart", UNIT)
                } else {
                    ctrl(&p.socket, "config-reload", None).map(|_| ())
                };
                let tail = match back {
                    Ok(()) => "previous configuration restored".to_string(),
                    Err(b) => format!("previous configuration restored, {b}"),
                };
                reply.changed = false;
                reply.error = Some(format!("{e} ({tail})"));
            }
        }
        return reply;
    }

    if differs {
        if let Err(e) = write(p, &text) {
            reply.error = Some(e);
            return reply;
        }
        reply.changed = true;
    }
    match systemctl(p, "start", UNIT).and_then(|()| wait_ready(p)) {
        Ok(()) => reply.started = true,
        Err(e) => {
            // left stopped, on the previous file
            let _ = systemctl(p, "stop", UNIT);
            if differs {
                put_back(p, old.as_deref());
                reply.changed = false;
            }
            reply.error = Some(e);
        }
    }
    reply
}

fn leases_blocking(p: &Paths) -> Result<Vec<DhcpLease>, String> {
    if unit_state(p, UNIT) != "active" {
        return Ok(Vec::new());
    }
    let args = ctrl(&p.socket, "lease4-get-all", None)?;
    let items = args.get("leases").and_then(Value::as_array).cloned().unwrap_or_default();
    let text = |l: &Value, k: &str| l.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let num = |l: &Value, k: &str| l.get(k).and_then(Value::as_u64).unwrap_or_default();
    Ok(items
        .iter()
        .map(|l| DhcpLease {
            ip: text(l, "ip-address"),
            hw_address: text(l, "hw-address"),
            hostname: text(l, "hostname"),
            subnet_id: u32::try_from(num(l, "subnet-id")).unwrap_or_default(),
            cltt: num(l, "cltt"),
            valid_lifetime: num(l, "valid-lft"),
            state: u8::try_from(num(l, "state")).unwrap_or(u8::MAX),
        })
        .collect())
}

// --- State -------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    spec: Option<DhcpApply>,
    /// The last apply's error (shown by `dhcp_status`), and the file it
    /// was for: the watcher does not try that one again by itself.
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    failed: Option<String>,
}

fn load(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            warn!("{}: {e}", path.display());
            State::default()
        }),
        Err(_) => State::default(),
    }
}

fn save(path: &Path, state: &State) -> io::Result<()> {
    let body = serde_json::to_vec(state).map_err(io::Error::other)?;
    sysutil::write_file(path, &body, 0o600).map(|_| ())
}

/// The DHCP server as madmind keeps it: one apply at a time.
pub struct Dhcp {
    path: PathBuf,
    paths: Paths,
    state: Mutex<State>,
}

impl Dhcp {
    pub fn new(path: PathBuf, paths: Paths) -> Self {
        let state = load(&path);
        Self { path, paths, state: Mutex::new(state) }
    }

    /// The last configuration again (at start: after a reboot Kea is down).
    pub async fn start(&self) {
        let spec = self.state.lock().await.spec.clone();
        if let Some(spec) = spec {
            self.reapply(spec).await;
        }
    }

    async fn reapply(&self, mut spec: DhcpApply) {
        spec.restart = false;
        match self.apply(spec).await {
            Ok(DhcpApplyReply { error: Some(e), .. }) | Err(e) => warn!("dhcp: {e}"),
            Ok(_) => {}
        }
    }

    /// Kea in line with the last configuration: reloaded when the file it
    /// would get changed (an interface came up), started when it should run.
    /// A file Kea refused is not tried again until it changes.
    pub async fn watch(&self) {
        let (spec, failed) = {
            let st = self.state.lock().await;
            (st.spec.clone(), st.failed.clone())
        };
        let Some(spec) = spec else { return };
        let p = self.paths.clone();
        let running = spec.running;
        let needed = tokio::task::spawn_blocking(move || {
            let (v, _) = config(&spec, &present_in(&p.net), &own_macs(&p.net));
            let text = render(&v);
            if failed.as_deref() == Some(text.as_str()) {
                return None;
            }
            let file = std::fs::read_to_string(&p.conf).ok();
            let active = unit_state(&p, UNIT) == "active";
            (file.as_deref() != Some(text.as_str()) || (running && !active)).then_some(spec)
        })
        .await
        .ok()
        .flatten();
        if let Some(spec) = needed {
            crate::events::module(
                "dhcp",
                crate::events::Level::Warning,
                "dhcp.reapplied",
                None,
                "Kea brought back in line (interface changed or Kea stopped)".into(),
                crate::events::data([]),
            );
            self.reapply(spec).await;
        }
    }

    pub async fn apply(&self, spec: DhcpApply) -> Result<DhcpApplyReply, String> {
        let mut guard = self.state.lock().await;
        let p = self.paths.clone();
        let (reply, spec, text) = tokio::task::spawn_blocking(move || {
            let r = apply_blocking(&p, &spec);
            let text = render(&config(&spec, &present_in(&p.net), &own_macs(&p.net)).0);
            (r, spec, text)
        })
        .await
        .map_err(|e| format!("dhcp apply: {e}"))?;
        // kept when it was refused too: the desired state is the caller's
        // (Kea keeps the last good file), and the next start tries again
        let st = State {
            spec: Some(DhcpApply { restart: false, ..spec }),
            error: reply.error.clone(),
            failed: reply.error.is_some().then_some(text),
        };
        let mut reply = reply;
        if let Err(e) = save(&self.path, &st) {
            let msg = format!("{}: {e}", self.path.display());
            reply.error = Some(reply.error.map_or(msg.clone(), |old| format!("{old}; {msg}")));
        }
        *guard = st;
        let r = &reply;
        if r.changed || r.started || r.reloaded || r.restarted || r.stopped || r.error.is_some() {
            info!(changed = r.changed, started = r.started, reloaded = r.reloaded, restarted = r.restarted,
                  stopped = r.stopped, missing = ?r.missing_interfaces, error = ?r.error, "dhcp applied");
        }
        Ok(reply)
    }

    pub async fn render(&self, spec: DhcpApply) -> DhcpRenderReply {
        let p = self.paths.clone();
        tokio::task::spawn_blocking(move || {
            let (v, _) = config(&spec, &present_in(&p.net), &own_macs(&p.net));
            DhcpRenderReply { config: render(&v) }
        })
        .await
        .unwrap_or_default()
    }

    pub async fn status(&self) -> DhcpStatusReply {
        let error = self.state.lock().await.error.clone();
        let p = self.paths.clone();
        let (state, uptime) = tokio::task::spawn_blocking(move || {
            let state = unit_state(&p, UNIT);
            let uptime = (state == "active")
                .then(|| ctrl(&p.socket, "status-get", None).ok())
                .flatten()
                .and_then(|a| a.get("reload").and_then(Value::as_u64));
            (state, uptime)
        })
        .await
        .unwrap_or_default();
        DhcpStatusReply { active: state == "active", state, uptime, error }
    }

    pub async fn leases(&self) -> Result<DhcpLeasesReply, String> {
        let p = self.paths.clone();
        tokio::task::spawn_blocking(move || leases_blocking(&p))
            .await
            .map_err(|e| format!("dhcp leases: {e}"))?
            .map(|leases| DhcpLeasesReply { leases })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use madmind_api::dhcp::DhcpReservation;
    use std::os::unix::net::UnixListener;
    use std::sync::{Arc, Mutex as StdMutex};

    fn ip(s: &str) -> std::net::Ipv4Addr {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn spec() -> DhcpApply {
        DhcpApply {
            running: true,
            restart: false,
            subnets: vec![DhcpSubnet {
                id: 7,
                network: ip("192.168.50.0"),
                prefix_len: 24,
                interface: "lan0".into(),
                pool_start: ip("192.168.50.100"),
                pool_end: ip("192.168.50.200"),
                routers: vec![ip("192.168.50.1")],
                dns_servers: vec![ip("1.1.1.1"), ip("8.8.8.8")],
                domain_name: Some("lab.local".into()),
                valid_lifetime: 86400,
                max_valid_lifetime: 172800,
                options: vec![DhcpOption { name: "ntp-servers".into(), data: "192.168.50.1".into() }],
                reservations: vec![DhcpReservation {
                    hw_address: "aa:bb:cc:dd:ee:01".into(),
                    ip: ip("192.168.50.10"),
                    hostname: "printer".into(),
                }],
            }],
            options: vec![DhcpOption { name: "domain-search".into(), data: "lab.local".into() }],
        }
    }

    #[test]
    fn configuration() {
        let (v, missing) = config(&spec(), &|_| true, &[]);
        assert!(missing.is_empty());
        let d = &v["Dhcp4"];
        assert_eq!(d["interfaces-config"]["interfaces"], json!(["lan0"]));
        assert_eq!(d["option-data"], json!([{"name": "domain-search", "data": "lab.local"}]));
        let s = &d["subnet4"][0];
        assert_eq!(s["id"], json!(7));
        assert_eq!(s["subnet"], json!("192.168.50.0/24"));
        assert_eq!(s["interface"], json!("lan0"));
        assert_eq!(s["pools"], json!([{"pool": "192.168.50.100 - 192.168.50.200"}]));
        assert_eq!(
            s["option-data"],
            json!([
                {"name": "routers", "data": "192.168.50.1"},
                {"name": "domain-name-servers", "data": "1.1.1.1, 8.8.8.8"},
                {"name": "domain-name", "data": "lab.local"},
                {"name": "ntp-servers", "data": "192.168.50.1"},
            ])
        );
        assert_eq!(
            s["reservations"],
            json!([{"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "192.168.50.10", "hostname": "printer"}])
        );
        let text = render(&v);
        assert!(text.starts_with(HEADER), "{text}");

        // an interface not present: left out, its subnet kept without it
        let (v, missing) = config(&spec(), &|_| false, &[]);
        assert_eq!(missing, vec!["lan0".to_string()]);
        assert_eq!(v["Dhcp4"]["interfaces-config"]["interfaces"], json!([]));
        assert!(v["Dhcp4"]["subnet4"][0].get("interface").is_none());
        assert!(v["Dhcp4"].get("client-classes").is_none());
    }

    /// The cards of this machine are not served.
    #[test]
    fn own_cards_dropped() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for (name, mac, physical) in [
            ("ens19", "bc:24:11:6a:3b:64\n", true),
            ("ens18", "02:BC:E9:6F:7A:D0\n", true),
            ("ens20", "00:00:00:00:00:00\n", true),
            ("veth0", "02:00:00:00:00:01\n", false),
        ] {
            let card = dir.path().join(name);
            std::fs::create_dir_all(if physical { card.join("device") } else { card.clone() })
                .and_then(|()| std::fs::write(card.join("address"), mac))
                .unwrap_or_else(|e| panic!("{e}"));
        }
        let macs = own_macs(dir.path());
        assert_eq!(macs, ["02:bc:e9:6f:7a:d0", "bc:24:11:6a:3b:64"]);
        let (v, _) = config(&spec(), &|_| true, &macs);
        assert_eq!(
            v["Dhcp4"]["client-classes"],
            json!([{"name": "DROP", "test": "pkt4.mac == 0x02bce96f7ad0 or pkt4.mac == 0xbc24116a3b64"}])
        );
        assert!(own_macs(Path::new("/nonexistent")).is_empty());
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        path
    }

    /// A Kea on a socket: answers every command, refuses `config-test` while
    /// `refuse` is set, and logs the commands.
    struct FakeKea {
        log: Arc<StdMutex<Vec<String>>>,
        refuse: Arc<StdMutex<bool>>,
    }

    fn fake_kea(socket: &Path) -> FakeKea {
        let listener = UnixListener::bind(socket).unwrap_or_else(|e| panic!("{e}"));
        let log = Arc::new(StdMutex::new(Vec::new()));
        let refuse = Arc::new(StdMutex::new(false));
        let (l, r) = (log.clone(), refuse.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { continue };
                let mut buf = Vec::new();
                let _ = conn.read_to_end(&mut buf);
                let req: Value = serde_json::from_slice(&buf).unwrap_or_default();
                let cmd = req["command"].as_str().unwrap_or_default().to_string();
                let refused = cmd == "config-test" && r.lock().map(|g| *g).unwrap_or(false);
                let answer = match cmd.as_str() {
                    _ if refused => json!({"result": 1, "text": "subnet configuration failed"}),
                    "lease4-get-all" => json!({"result": 0, "arguments": {"leases": [
                        {"ip-address": "192.168.50.101", "hw-address": "aa:bb:cc:dd:ee:02", "hostname": "pc",
                         "subnet-id": 7, "cltt": 1_800_000_000u64, "valid-lft": 86400, "state": 0}]}}),
                    "status-get" => json!({"result": 0, "arguments": {"reload": 12}}),
                    _ => json!({"result": 0, "text": "ok"}),
                };
                if cmd != "status-get"
                    && let Ok(mut g) = l.lock()
                {
                    g.push(cmd);
                }
                let _ = conn.write_all(answer.to_string().as_bytes());
            }
        });
        FakeKea { log, refuse }
    }

    impl FakeKea {
        fn take(&self) -> Vec<String> {
            self.log.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
        }
        fn refuse(&self, on: bool) {
            if let Ok(mut g) = self.refuse.lock() {
                *g = on;
            }
        }
    }

    /// Fakes: systemctl keeps the state of each unit in a file and logs its
    /// verbs (a start fails while `fail-start` exists).
    fn paths(dir: &Path) -> Paths {
        let d = dir.display();
        let systemctl = script(
            dir,
            "systemctl",
            &format!(
                "[ \"$1\" = is-active ] || echo \"$1 $2\" >> {d}/calls\ncase $1 in\n is-active) [ -e \"{d}/up-$2\" ] && echo active && exit 0; echo inactive; exit 3;;\n start|restart) [ -e {d}/fail-start ] && echo 'failed' >&2 && exit 1; touch \"{d}/up-$2\";;\n stop) rm -f \"{d}/up-$2\";;\nesac\nexit 0\n"
            ),
        );
        let net = dir.join("net");
        std::fs::create_dir_all(net.join("lan0")).unwrap_or_else(|e| panic!("{e}"));
        Paths {
            conf: dir.join("kea-dhcp4.conf"),
            socket: dir.join("kea.sock"),
            systemctl,
            journalctl: dir.join("no-journalctl"),
            net,
        }
    }

    fn calls(dir: &Path) -> Vec<String> {
        let c = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let _ = std::fs::remove_file(dir.join("calls"));
        c.lines().map(String::from).collect()
    }

    #[test]
    fn kea_follows_the_configuration() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = paths(dir.path());
        let kea = fake_kea(&p.socket);
        let mut s = spec();

        // the old server running: stopped; Kea started on the new file
        std::fs::write(dir.path().join(format!("up-{LEGACY_UNIT}")), "").unwrap_or_else(|e| panic!("{e}"));
        let r = apply_blocking(&p, &s);
        assert!(r.error.is_none() && r.started && r.changed, "{r:?}");
        assert_eq!(calls(dir.path()), vec![format!("stop {LEGACY_UNIT}"), format!("start {UNIT}")]);
        let mode = std::fs::metadata(&p.conf).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o644);
        assert!(kea.take().is_empty());

        // the same: nothing
        let r = apply_blocking(&p, &s);
        assert!(!r.changed && !r.reloaded, "{r:?}");
        assert!(calls(dir.path()).is_empty() && kea.take().is_empty());

        // a reservation: tested, written, reloaded
        let mut res = s.subnets[0].reservations[0].clone();
        res.hw_address = "aa:bb:cc:dd:ee:03".into();
        res.ip = ip("192.168.50.11");
        s.subnets[0].reservations.push(res);
        let r = apply_blocking(&p, &s);
        assert!(r.changed && r.reloaded, "{r:?}");
        assert_eq!(kea.take(), vec!["config-test", "config-reload"]);
        assert!(std::fs::read_to_string(&p.conf).unwrap_or_default().contains("192.168.50.11"));

        // refused by Kea: the file untouched
        let before = std::fs::read_to_string(&p.conf).unwrap_or_default();
        kea.refuse(true);
        s.subnets[0].valid_lifetime = 3600;
        let r = apply_blocking(&p, &s);
        assert!(r.error.as_deref().is_some_and(|e| e.contains("subnet configuration failed")) && !r.changed, "{r:?}");
        assert_eq!(std::fs::read_to_string(&p.conf).unwrap_or_default(), before);
        assert_eq!(kea.take(), vec!["config-test"]);
        kea.refuse(false);

        // restart asked
        s.restart = true;
        let r = apply_blocking(&p, &s);
        assert!(r.restarted && r.changed, "{r:?}");
        assert_eq!(calls(dir.path()), vec![format!("restart {UNIT}")]);
        s.restart = false;

        // stopped; started again, refused at start: stopped on the previous file
        s.running = false;
        let r = apply_blocking(&p, &s);
        assert!(r.stopped, "{r:?}");
        assert_eq!(calls(dir.path()), vec![format!("stop {UNIT}")]);
        let before = std::fs::read_to_string(&p.conf).unwrap_or_default();
        std::fs::write(dir.path().join("fail-start"), "").unwrap_or_else(|e| panic!("{e}"));
        s.running = true;
        s.subnets[0].valid_lifetime = 7200;
        let r = apply_blocking(&p, &s);
        assert!(r.error.is_some() && !r.started && !r.changed, "{r:?}");
        assert_eq!(std::fs::read_to_string(&p.conf).unwrap_or_default(), before);
        let _ = std::fs::remove_file(dir.path().join("fail-start"));
        let _ = calls(dir.path());

        // leases read from Kea
        let r = apply_blocking(&p, &s);
        assert!(r.started, "{r:?}");
        let leases = leases_blocking(&p).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(leases.len(), 1);
        assert_eq!(
            (leases[0].ip.as_str(), leases[0].subnet_id, leases[0].valid_lifetime),
            ("192.168.50.101", 7, 86400)
        );
    }

    #[tokio::test]
    async fn interface_coming_up_reloads() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = paths(dir.path());
        let kea = fake_kea(&p.socket);
        let _ = std::fs::remove_dir(p.net.join("lan0"));
        let dhcp = Dhcp::new(dir.path().join("dhcp.json"), p.clone());
        let r = dhcp.apply(spec()).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(r.started && r.missing_interfaces == vec!["lan0".to_string()], "{r:?}");
        let _ = calls(dir.path());
        // nothing new: the watcher does nothing
        dhcp.watch().await;
        assert!(kea.take().is_empty() && calls(dir.path()).is_empty());
        // the interface appears: reloaded with it
        std::fs::create_dir_all(p.net.join("lan0")).unwrap_or_else(|e| panic!("{e}"));
        dhcp.watch().await;
        assert_eq!(kea.take(), vec!["config-test", "config-reload"]);
        assert!(std::fs::read_to_string(&p.conf).unwrap_or_default().contains("\"interface\": \"lan0\""));
        // Kea stopped from outside: started again
        let _ = std::fs::remove_file(dir.path().join(format!("up-{UNIT}")));
        dhcp.watch().await;
        assert_eq!(calls(dir.path()), vec![format!("start {UNIT}")]);
        assert!(dhcp.status().await.active);
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(dir.path().join("dhcp.json")).map(|m| m.permissions().mode() & 0o777).unwrap_or(0)
        };
        assert_eq!(mode, 0o600);
    }
}
