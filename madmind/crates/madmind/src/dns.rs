//! The DNS server, BIND9 (`dns_apply`, `dns_check`, `dns_status`).
//!
//! The configuration is written here from typed values: nothing the caller
//! sends becomes a directive or a record of its own choosing. Before the
//! files named reads are replaced, the new ones are checked in a scratch
//! directory with named-checkconf and named-checkzone: a configuration named
//! would refuse is never installed. A file is rewritten only when its
//! content changes; the SOA serial of a zone goes up only then. named is
//! started, reloaded (a file changed) or stopped through systemctl; when it
//! does not take the new files, the previous ones are put back. The last
//! configuration is kept and applied again when madmind starts, so named
//! comes up at boot without the backend.

use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::dns::{
    DnsApply, DnsApplyReply, DnsCheckReply, DnsMode, DnsOptions, DnsRecord, DnsRecordType, DnsStatusReply, DnsZone,
    DnsZoneKind, in_zone, is_reverse,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::ifaddr;
use crate::sysutil::{self, remove};

pub const STATE_PATH: &str = "/var/lib/madmind/dns.json";
const UNIT: &str = "named.service";
const UNIT_TIMEOUT: Duration = Duration::from_secs(90);
const CHECK_TIMEOUT: Duration = Duration::from_secs(60);
const HEADER: &str = "// Written by madmind (MADMIN): any change here is overwritten\n";
const ZONE_HEADER: &str = "; Written by madmind (MADMIN): any change here is overwritten\n";
const SERIAL_MARK: &str = "; serial";
/// Files named reads: root:bind, readable by named (user bind).
const MODE: u32 = 0o644;

/// Where the files go and the commands it runs: the real system, or a
/// directory and fakes in the tests.
#[derive(Debug, Clone)]
pub struct Paths {
    /// /etc/bind
    pub etc: PathBuf,
    pub systemctl: PathBuf,
    pub checkconf: PathBuf,
    pub checkzone: PathBuf,
    /// Scratch directories for the checks (madmind's private /tmp).
    pub tmp: PathBuf,
    /// /sys/class/net: the interfaces listened on.
    pub net: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            etc: "/etc/bind".into(),
            systemctl: "/usr/bin/systemctl".into(),
            checkconf: "/usr/bin/named-checkconf".into(),
            checkzone: "/usr/bin/named-checkzone".into(),
            tmp: std::env::temp_dir(),
            net: "/sys/class/net".into(),
        }
    }
}

impl Paths {
    fn options(&self) -> PathBuf {
        self.etc.join("named.conf.options")
    }
    fn local(&self) -> PathBuf {
        self.etc.join("named.conf.local")
    }
    fn zones(&self) -> PathBuf {
        self.etc.join("zones")
    }
    fn zone(&self, name: &str) -> PathBuf {
        self.zones().join(format!("db.{name}"))
    }
}

// --- Rendering ---------------------------------------------------------------------

fn list<T: std::fmt::Display>(items: &[T]) -> String {
    items.iter().map(|i| format!("{i}; ")).collect::<String>()
}

/// The addresses named listens on besides 127.0.0.1, `listen` then those
/// of `listen_interfaces` as they are now; None: every address. Interfaces
/// that have no address (or cannot be read) add none, never all.
pub fn listen_on(p: &Paths, o: &DnsOptions) -> Option<Vec<Ipv4Addr>> {
    if o.listen.is_empty() && o.listen_interfaces.is_empty() {
        return None;
    }
    let mut out = o.listen.clone();
    if !o.listen_interfaces.is_empty() {
        let names: Vec<String> = o.listen_interfaces.iter().map(|n| n.as_str().to_owned()).collect();
        match ifaddr::ipv4_of(&p.net, &names) {
            Ok(found) => out.extend(found),
            Err(e) => warn!("dns: addresses of {names:?} not read, not listened on: {e}"),
        }
    }
    Some(out)
}

/// named.conf.options, listening on 127.0.0.1 and `listen` (None: every
/// address, [`listen_on`]).
pub fn options(o: &DnsOptions, listen: Option<&[Ipv4Addr]>) -> String {
    let mut c = String::from(HEADER);
    c.push_str("options {\n    directory \"/var/cache/bind\";\n");
    match listen {
        None => c.push_str("    listen-on { any; };\n"),
        Some(listen) => {
            // the backend queries 127.0.0.1 (test query, local resolver)
            let mut addrs = vec![Ipv4Addr::LOCALHOST];
            for a in listen {
                if !addrs.contains(a) {
                    addrs.push(*a);
                }
            }
            c.push_str(&format!("    listen-on {{ {}}};\n", list(&addrs)));
        }
    }
    c.push_str("    listen-on-v6 { none; };\n");
    c.push_str(&format!("    allow-query {{ {}}};\n", list(&o.allow_query)));
    match o.mode {
        DnsMode::Recursive | DnsMode::ForwardOnly => {
            c.push_str("    recursion yes;\n");
            if !o.forwarders.is_empty() {
                c.push_str(&format!("    forwarders {{ {}}};\n", list(&o.forwarders)));
                let how = if o.mode == DnsMode::Recursive { "first" } else { "only" };
                c.push_str(&format!("    forward {how};\n"));
            }
        }
        DnsMode::NonRecursive => c.push_str("    recursion no;\n"),
    }
    let dnssec = if o.dnssec_validation { "auto" } else { "no" };
    c.push_str(&format!("    dnssec-validation {dnssec};\n"));
    c.push_str("    allow-transfer { none; };\n    auth-nxdomain no;\n    version \"not disclosed\";\n};\n");
    c
}

/// named.conf.local: one zone statement per zone.
pub fn local(p: &Paths, zones: &[DnsZone]) -> String {
    let mut c = String::from(HEADER);
    for z in zones {
        c.push_str(&format!("zone \"{}\" {{\n", z.name));
        match z.kind {
            DnsZoneKind::Master => {
                c.push_str(&format!(
                    "    type master;\n    file \"{}\";\n    allow-update {{ none; }};\n",
                    p.zone(&z.name).display()
                ));
            }
            DnsZoneKind::Forward => {
                c.push_str(&format!(
                    "    type forward;\n    forward only;\n    forwarders {{ {}}};\n",
                    list(&z.servers)
                ));
            }
            DnsZoneKind::Stub => {
                c.push_str(&format!("    type stub;\n    masters {{ {}}};\n", list(&z.servers)));
            }
        }
        c.push_str("};\n");
    }
    c
}

/// A TXT value as zone-file strings: at most 255 bytes each, '"' and '\'
/// escaped, any byte outside printable ASCII as \DDD.
pub fn txt(value: &str) -> String {
    value
        .as_bytes()
        .chunks(255)
        .map(|chunk| {
            let mut s = String::from("\"");
            for &b in chunk {
                match b {
                    b'"' | b'\\' => {
                        s.push('\\');
                        s.push(char::from(b));
                    }
                    0x20..=0x7e => s.push(char::from(b)),
                    _ => s.push_str(&format!("\\{b:03}")),
                }
            }
            s.push('"');
            s
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn absolute(host: &str) -> String {
    format!("{}.", host.trim_end_matches('.'))
}

fn record(r: &DnsRecord) -> String {
    let ttl = r.ttl.map(|t| format!("{t} ")).unwrap_or_default();
    let prio = r.priority.unwrap_or(10);
    let data = match r.rtype {
        DnsRecordType::A | DnsRecordType::AAAA => r.value.clone(),
        DnsRecordType::TXT => txt(&r.value),
        DnsRecordType::MX => format!("{prio} {}", absolute(&r.value)),
        DnsRecordType::SRV => {
            format!("{prio} {} {} {}", r.weight.unwrap_or(0), r.port.unwrap_or(0), absolute(&r.value))
        }
        DnsRecordType::CNAME | DnsRecordType::NS | DnsRecordType::PTR => absolute(&r.value),
    };
    format!("{:<20} {ttl}IN  {:<7} {data}\n", r.name, r.rtype.as_str())
}

/// SOA and NS of a master zone. Without name servers: `ns1.<zone>` at
/// 127.0.0.1 (zones from before 2.40.0 keep their file), `localhost` with no
/// address for a reverse zone. With them: their NS records, and their
/// addresses only for the names inside the zone (glue).
fn authority(z: &DnsZone, serial: u32) -> String {
    let n = &z.name;
    let reverse = is_reverse(n);
    let (default_ns, default_mail) = if reverse {
        ("localhost".to_owned(), "root.localhost".to_owned())
    } else {
        (format!("ns1.{n}"), format!("admin.{n}"))
    };
    let first = z.nameservers.first().map(|s| s.name.clone());
    let mname = z.soa_mname.clone().or(first).unwrap_or_else(|| default_ns.clone());
    let rname = z.soa_rname.clone().unwrap_or(default_mail);
    let mut c = format!("@   IN  SOA {} {} (\n", absolute(&mname), absolute(&rname));
    c.push_str(&format!("        {serial} {SERIAL_MARK}\n"));
    c.push_str(&format!("        {} {} {} {} )\n", z.soa_refresh, z.soa_retry, z.soa_expire, z.soa_minimum));
    if z.nameservers.is_empty() {
        c.push_str(&format!("@   IN  NS  {}\n", absolute(&default_ns)));
        if !reverse {
            c.push_str("ns1 IN  A   127.0.0.1\n");
        }
        return c;
    }
    for ns in &z.nameservers {
        c.push_str(&format!("@   IN  NS  {}\n", absolute(&ns.name)));
    }
    for ns in z.nameservers.iter().filter(|ns| in_zone(&ns.name, n)) {
        if let Some(a) = ns.ipv4 {
            c.push_str(&format!("{} IN  A   {a}\n", absolute(&ns.name)));
        }
        if let Some(a) = ns.ipv6 {
            c.push_str(&format!("{} IN  AAAA {a}\n", absolute(&ns.name)));
        }
    }
    c
}

/// The file of a master zone with this serial.
pub fn zone_file(z: &DnsZone, serial: u32) -> String {
    let mut c = String::from(ZONE_HEADER);
    c.push_str(&format!("$TTL {}\n", z.ttl_default));
    c.push_str(&authority(z, serial));
    for r in &z.records {
        c.push_str(&record(r));
    }
    c
}

/// The serial of a zone file madmind wrote.
fn serial_of(content: &str) -> Option<u32> {
    content.lines().find_map(|l| l.trim().strip_suffix(SERIAL_MARK)?.trim().parse().ok())
}

fn now() -> u32 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    u32::try_from(secs).unwrap_or(u32::MAX)
}

/// The file of a zone: the one on disk when the zone did not change, else
/// one with a higher serial (the time, at least the old serial + 1).
fn zone_content(z: &DnsZone, old: Option<&str>) -> String {
    match old.and_then(serial_of) {
        Some(s) => {
            let same = zone_file(z, s);
            if Some(same.as_str()) == old { same } else { zone_file(z, now().max(s.wrapping_add(1))) }
        }
        None => zone_file(z, now()),
    }
}

/// A file to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub path: PathBuf,
    pub content: String,
    /// Master zone: its name (the check needs it).
    pub zone: Option<String>,
}

/// Every file of the configuration.
pub fn files(p: &Paths, spec: &DnsApply) -> Vec<File> {
    let listen = listen_on(p, &spec.options);
    let mut out = vec![
        File { path: p.options(), content: options(&spec.options, listen.as_deref()), zone: None },
        File { path: p.local(), content: local(p, &spec.zones), zone: None },
    ];
    for z in spec.zones.iter().filter(|z| z.kind == DnsZoneKind::Master) {
        let path = p.zone(&z.name);
        let old = std::fs::read_to_string(&path).ok();
        out.push(File { content: zone_content(z, old.as_deref()), path, zone: Some(z.name.clone()) });
    }
    out
}

// --- Checks ------------------------------------------------------------------------

/// named-checkconf on each configuration file and named-checkzone on each
/// zone, on copies in a scratch directory. The messages name the real files.
fn check(p: &Paths, files: &[File]) -> Vec<String> {
    use std::os::unix::fs::DirBuilderExt as _;
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = p.tmp.join(format!("madmind-dns-{}-{n}", std::process::id()));
    if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir) {
        return vec![format!("{}: {e}", dir.display())];
    }
    let mut errors = Vec::new();
    for (i, f) in files.iter().enumerate() {
        let copy = dir.join(format!("{i}"));
        if let Err(e) = std::fs::write(&copy, &f.content) {
            errors.push(format!("{}: {e}", copy.display()));
            continue;
        }
        let c = copy.display().to_string();
        let out = match &f.zone {
            Some(zone) => sysutil::run(&p.checkzone, &[zone, &c], CHECK_TIMEOUT),
            None => sysutil::run(&p.checkconf, &[&c], CHECK_TIMEOUT),
        };
        match out {
            Ok(o) if o.success => {}
            Ok(o) => {
                let text = if o.stderr.is_empty() { o.stdout } else { o.stderr };
                let text = text.replace(&c, &f.path.display().to_string());
                // named-checkzone repeats a line per pass; once each
                let mut seen = Vec::new();
                for l in text.lines().filter(|l| !l.trim().is_empty() && l.trim() != "OK") {
                    if !seen.contains(&l) {
                        seen.push(l);
                    }
                }
                errors.push(seen.join(" "));
            }
            Err(e) => errors.push(e),
        }
    }
    remove(&dir);
    errors
}

// --- Apply -------------------------------------------------------------------------

fn systemctl(p: &Paths, verb: &str) -> Result<(), String> {
    let out = sysutil::run(&p.systemctl, &[verb, UNIT], UNIT_TIMEOUT)?;
    if out.success { Ok(()) } else { Err(format!("systemctl {verb} {UNIT}: {}", out.stderr)) }
}

fn unit_state(p: &Paths) -> String {
    sysutil::run(&p.systemctl, &["is-active", UNIT], UNIT_TIMEOUT).map(|o| o.stdout).unwrap_or_default()
}

/// What a file held before this apply (None: it did not exist).
type Backup = Vec<(PathBuf, Option<Vec<u8>>)>;

fn restore(backup: &Backup) {
    for (path, old) in backup {
        match old {
            Some(content) => {
                if let Err(e) = sysutil::write_file(path, content, MODE) {
                    warn!("dns: restoring {}: {e}", path.display());
                }
            }
            None => remove(path),
        }
    }
}

fn install(p: &Paths, files: &[File], reply: &mut DnsApplyReply) -> Result<Backup, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut backup: Backup = Vec::new();
    let zones = p.zones();
    if !zones.is_dir() {
        std::fs::create_dir_all(&zones)
            .and_then(|()| std::fs::set_permissions(&zones, std::fs::Permissions::from_mode(0o755)))
            .map_err(|e| format!("{}: {e}", zones.display()))?;
    }
    fn fail(backup: &Backup, e: String) -> Result<Backup, String> {
        restore(backup);
        Err(e)
    }
    for f in files {
        let old = std::fs::read(&f.path).ok();
        if old.as_deref() == Some(f.content.as_bytes()) {
            // the same: only the mode
            if let Err(e) = sysutil::write_file(&f.path, f.content.as_bytes(), MODE) {
                return fail(&backup, format!("{}: {e}", f.path.display()));
            }
            continue;
        }
        backup.push((f.path.clone(), old));
        if let Err(e) = sysutil::write_file(&f.path, f.content.as_bytes(), MODE) {
            return fail(&backup, format!("{}: {e}", f.path.display()));
        }
        reply.changed.push(f.path.display().to_string());
    }
    // zone files of zones no longer served
    if let Ok(entries) = std::fs::read_dir(&zones) {
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("db.") && path.is_file() && !files.iter().any(|f| f.path == path) {
                backup.push((path.clone(), std::fs::read(&path).ok()));
                remove(&path);
                reply.changed.push(path.display().to_string());
            }
        }
    }
    Ok(backup)
}

pub fn apply_blocking(p: &Paths, spec: &DnsApply) -> DnsApplyReply {
    let mut reply = DnsApplyReply::default();
    let fs = files(p, spec);
    let errors = check(p, &fs);
    if !errors.is_empty() {
        reply.error = Some(errors.join("; "));
        return reply;
    }
    let backup = match install(p, &fs, &mut reply) {
        Ok(b) => b,
        Err(e) => {
            reply.changed.clear();
            reply.error = Some(e);
            return reply;
        }
    };
    let active = unit_state(p) == "active";
    let action = if !spec.running {
        active.then_some("stop")
    } else if !active {
        Some("start")
    } else if spec.restart {
        Some("restart")
    } else if !reply.changed.is_empty() {
        Some("reload")
    } else {
        None
    };
    let Some(verb) = action else { return reply };
    match systemctl(p, verb) {
        Ok(()) => match verb {
            "stop" => reply.stopped = true,
            "start" => reply.started = true,
            "restart" => reply.restarted = true,
            _ => reply.reloaded = true,
        },
        Err(e) => {
            if verb == "stop" {
                reply.error = Some(e);
                return reply;
            }
            // named did not take the new files: the previous ones back
            restore(&backup);
            let back = if active { systemctl(p, "restart") } else { Ok(()) };
            let tail = match back {
                Ok(()) => "previous configuration restored".to_string(),
                Err(b) => format!("previous configuration restored, {b}"),
            };
            reply.changed.clear();
            reply.error = Some(format!("{e} ({tail})"));
        }
    }
    reply
}

// --- State -------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    spec: Option<DnsApply>,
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
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec(state).map_err(io::Error::other)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// How often the addresses of the interfaces listened on are read again.
pub const WATCH_INTERVAL: Duration = Duration::from_secs(15);

/// The DNS server as madmind keeps it: one apply at a time.
pub struct Dns {
    path: PathBuf,
    paths: Paths,
    state: Mutex<State>,
    /// named.conf.options the watcher applied and named refused: not tried
    /// again until it changes.
    refused: Mutex<Option<String>>,
}

impl Dns {
    pub fn new(path: PathBuf, paths: Paths) -> Self {
        let state = load(&path);
        Self { path, paths, state: Mutex::new(state), refused: Mutex::new(None) }
    }

    /// named in line with the addresses of the interfaces it listens on (one
    /// came up, changed or went away): the configuration applied again when
    /// the options file it would get is not the one on disk.
    pub async fn watch(&self) {
        let spec = self.state.lock().await.spec.clone();
        let Some(spec) = spec.filter(|s| !s.options.listen_interfaces.is_empty()) else { return };
        let p = self.paths.clone();
        let o = spec.options.clone();
        let text = tokio::task::spawn_blocking(move || {
            let text = options(&o, listen_on(&p, &o).as_deref());
            (std::fs::read_to_string(p.options()).ok().as_deref() != Some(text.as_str())).then_some(text)
        })
        .await
        .ok()
        .flatten();
        let Some(text) = text else { return };
        if self.refused.lock().await.as_deref() == Some(text.as_str()) {
            return;
        }
        info!("dns: addresses of the interfaces listened on changed, applying again");
        let refused = match self.apply(spec).await {
            Ok(r) => r.error.map(|e| {
                warn!("dns: {e}");
                text
            }),
            Err(e) => {
                warn!("dns: {e}");
                None
            }
        };
        *self.refused.lock().await = refused;
    }

    /// The last configuration again (at start: after a reboot named is down).
    pub async fn start(&self) {
        let spec = self.state.lock().await.spec.clone();
        if let Some(mut spec) = spec {
            spec.restart = false;
            match self.apply(spec).await {
                Ok(r) => {
                    if let Some(e) = r.error {
                        warn!("dns: {e}");
                    }
                }
                Err(e) => warn!("dns: {e}"),
            }
        }
    }

    pub async fn apply(&self, spec: DnsApply) -> Result<DnsApplyReply, String> {
        let mut guard = self.state.lock().await;
        let p = self.paths.clone();
        let (reply, spec) = tokio::task::spawn_blocking(move || {
            let r = apply_blocking(&p, &spec);
            (r, spec)
        })
        .await
        .map_err(|e| format!("dns apply: {e}"))?;
        // kept when it was refused too: the desired state is the caller's
        // (named keeps the last good files), and the next start tries again
        let st = State { spec: Some(DnsApply { restart: false, ..spec }) };
        let mut reply = reply;
        if let Err(e) = save(&self.path, &st) {
            let msg = format!("{}: {e}", self.path.display());
            reply.error = Some(reply.error.map_or(msg.clone(), |old| format!("{old}; {msg}")));
        }
        *guard = st;
        let r = &reply;
        if !r.changed.is_empty() || r.started || r.reloaded || r.restarted || r.stopped || r.error.is_some() {
            info!(changed = r.changed.len(), started = r.started, reloaded = r.reloaded, restarted = r.restarted,
                  stopped = r.stopped, error = ?r.error, "dns applied");
        }
        Ok(reply)
    }

    pub async fn check(&self, spec: DnsApply) -> DnsCheckReply {
        let p = self.paths.clone();
        tokio::task::spawn_blocking(move || DnsCheckReply { errors: check(&p, &files(&p, &spec)) })
            .await
            .unwrap_or_else(|e| DnsCheckReply { errors: vec![format!("dns check: {e}")] })
    }

    pub async fn status(&self) -> DnsStatusReply {
        let p = self.paths.clone();
        let state = tokio::task::spawn_blocking(move || unit_state(&p)).await.unwrap_or_default();
        DnsStatusReply { active: state == "active", state }
    }
}

#[cfg(test)]
mod tests {
    use madmind_api::firewall::IfName;

    use super::*;

    fn rec(name: &str, t: DnsRecordType, value: &str) -> DnsRecord {
        DnsRecord {
            name: name.into(),
            rtype: t,
            value: value.into(),
            ttl: None,
            priority: None,
            weight: None,
            port: None,
        }
    }

    fn zone(name: &str) -> DnsZone {
        DnsZone {
            name: name.into(),
            kind: DnsZoneKind::Master,
            ttl_default: 3600,
            soa_refresh: 3600,
            soa_retry: 600,
            soa_expire: 604_800,
            soa_minimum: 86_400,
            servers: vec![],
            records: vec![rec("www", DnsRecordType::A, "10.0.0.5")],
            soa_mname: None,
            soa_rname: None,
            nameservers: vec![],
        }
    }

    fn spec() -> DnsApply {
        DnsApply {
            running: true,
            restart: false,
            options: DnsOptions {
                mode: DnsMode::Recursive,
                listen: vec!["192.168.1.1".parse().unwrap_or_else(|e| panic!("{e}"))],
                listen_interfaces: vec![],
                allow_query: vec!["localnets".into(), "10.0.0.0/8".into()],
                forwarders: vec!["1.1.1.1".parse().unwrap_or_else(|e| panic!("{e}"))],
                dnssec_validation: false,
            },
            zones: vec![zone("lab.local")],
        }
    }

    #[test]
    fn configuration_files() {
        let mut s = spec();
        let o = options(&s.options, listen_on(&Paths::default(), &s.options).as_deref());
        for l in [
            "listen-on { 127.0.0.1; 192.168.1.1; };",
            "allow-query { localnets; 10.0.0.0/8; };",
            "forwarders { 1.1.1.1; };",
            "forward first;",
            "dnssec-validation no;",
        ] {
            assert!(o.contains(l), "{l:?} missing in\n{o}");
        }
        s.options.mode = DnsMode::NonRecursive;
        s.options.listen.clear();
        let o = options(&s.options, listen_on(&Paths::default(), &s.options).as_deref());
        assert!(o.contains("recursion no;") && o.contains("listen-on { any; };") && !o.contains("forwarders"));

        s.zones.push(DnsZone {
            name: "corp".into(),
            kind: DnsZoneKind::Forward,
            servers: vec!["10.0.0.53".parse().unwrap_or_else(|e| panic!("{e}"))],
            records: vec![],
            ..zone("corp")
        });
        let l = local(&Paths::default(), &s.zones);
        assert!(
            l.contains("zone \"lab.local\" {\n    type master;\n    file \"/etc/bind/zones/db.lab.local\";"),
            "{l}"
        );
        assert!(
            l.contains("zone \"corp\" {\n    type forward;\n    forward only;\n    forwarders { 10.0.0.53; };"),
            "{l}"
        );
    }

    #[test]
    fn listened_interfaces_never_widen_to_any() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let p = Paths { net: dir.path().to_path_buf(), ..Paths::default() };
        let mut o = spec().options;
        o.listen.clear();
        let name = |n: &str| IfName::try_from(n.to_owned()).unwrap_or_else(|e| panic!("{e:?}"));
        // chosen, not there: 127.0.0.1 only
        o.listen_interfaces = vec![name("gone0")];
        assert_eq!(listen_on(&p, &o), Some(vec![]));
        assert!(options(&o, listen_on(&p, &o).as_deref()).contains("listen-on { 127.0.0.1; };"));
        // the kernel's addresses of an interface that is there
        let sys = Paths::default();
        o.listen_interfaces = vec![name("lo")];
        assert!(listen_on(&sys, &o).is_some_and(|a| a.contains(&Ipv4Addr::LOCALHOST)));
        assert!(options(&o, listen_on(&sys, &o).as_deref()).contains("listen-on { 127.0.0.1; };"));
        // nothing chosen: every address
        o.listen_interfaces.clear();
        assert_eq!(listen_on(&p, &o), None);
        let mut a = spec();
        a.options.listen_interfaces = vec![name("eth+")];
        assert!(a.check().is_err());
    }

    #[test]
    fn records() {
        let mut z = zone("lab.local");
        z.records = vec![
            DnsRecord { priority: Some(5), ..rec("@", DnsRecordType::MX, "mail.lab.local.") },
            DnsRecord { ttl: Some(60), ..rec("alias", DnsRecordType::CNAME, "www") },
            DnsRecord { port: Some(5060), ..rec("_sip._udp", DnsRecordType::SRV, "pbx.lab.local") },
            rec("txt", DnsRecordType::TXT, "a \"q\" \\ è"),
        ];
        let f = zone_file(&z, 7);
        assert!(f.contains("        7 ; serial\n"), "{f}");
        assert!(f.contains("IN  MX      5 mail.lab.local.\n"), "{f}");
        assert!(f.contains("alias                60 IN  CNAME   www.\n"), "{f}");
        assert!(f.contains("IN  SRV     10 0 5060 pbx.lab.local.\n"), "{f}");
        assert!(f.contains("IN  TXT     \"a \\\"q\\\" \\\\ \\195\\168\"\n"), "{f}");
        // long texts: strings of at most 255 bytes
        assert_eq!(txt(&"x".repeat(300)), format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45)));
        assert_eq!(serial_of(&f), Some(7));
    }

    #[test]
    fn authority_records() {
        use madmind_api::dns::DnsNameserver;

        // a zone from before 2.40.0: the same SOA and NS as then
        let f = zone_file(&zone("lab.local"), 7);
        assert!(f.contains("@   IN  SOA ns1.lab.local. admin.lab.local. (\n        7 ; serial\n"), "{f}");
        assert!(f.contains("@   IN  NS  ns1.lab.local.\nns1 IN  A   127.0.0.1\n"), "{f}");
        // a reverse zone: localhost, no address made up
        let mut r = zone("2.0.192.in-addr.arpa");
        r.records = vec![rec("10", DnsRecordType::PTR, "host.example.test")];
        let f = zone_file(&r, 7);
        assert!(f.contains("@   IN  SOA localhost. root.localhost. ("), "{f}");
        assert!(f.contains("@   IN  NS  localhost.\n") && !f.contains("127.0.0.1") && !f.contains(" A "), "{f}");
        assert!(f.contains("10                   IN  PTR     host.example.test.\n"), "{f}");
        // configured: SOA, NS, glue only inside the zone
        let mut z = zone("example.test");
        z.soa_rname = Some("hostmaster.example.test".into());
        z.nameservers = vec![
            DnsNameserver {
                name: "ns1.example.test".into(),
                ipv4: Some(std::net::Ipv4Addr::new(192, 0, 2, 53)),
                ipv6: "2001:db8::53".parse().ok(),
            },
            DnsNameserver { name: "ns.example.net.".into(), ipv4: None, ipv6: None },
        ];
        let f = zone_file(&z, 7);
        assert!(f.contains("@   IN  SOA ns1.example.test. hostmaster.example.test. ("), "{f}");
        assert!(f.contains("@   IN  NS  ns1.example.test.\n@   IN  NS  ns.example.net.\n"), "{f}");
        let glue = "ns1.example.test. IN  A   192.0.2.53\nns1.example.test. IN  AAAA 2001:db8::53\n";
        assert!(f.contains(glue), "{f}");
        assert!(!f.contains("127.0.0.1") && !f.contains("ns.example.net. IN"), "{f}");
        z.soa_mname = Some("primary.example.test".into());
        assert!(zone_file(&z, 7).contains("@   IN  SOA primary.example.test. hostmaster.example.test. ("));
    }

    #[test]
    fn serial_moves_only_on_change() {
        let z = zone("lab.local");
        let old = zone_file(&z, 2_000_000_000);
        assert_eq!(zone_content(&z, Some(&old)), old);
        let mut z2 = z.clone();
        z2.records.push(rec("db", DnsRecordType::A, "10.0.0.6"));
        let new = zone_content(&z2, Some(&old));
        assert!(serial_of(&new).is_some_and(|s| s > 2_000_000_000), "{new}");
        // a file from an older version (no serial mark): the time
        assert!(serial_of(&zone_content(&z, Some("; old\n@ SOA x"))).is_some_and(|s| s > 1_700_000_000));
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        path
    }

    /// Fakes: systemctl keeps the unit state in a file and logs its verbs
    /// (a reload fails while `fail-reload` exists); the checks refuse a file
    /// with "BAD" in it.
    fn paths(dir: &Path) -> Paths {
        let d = dir.display();
        let systemctl = script(
            dir,
            "systemctl",
            &format!(
                "[ \"$1\" = is-active ] || echo \"$1\" >> {d}/calls\ncase $1 in\n is-active) [ -e {d}/up ] && echo active && exit 0; echo inactive; exit 3;;\n start|restart) touch {d}/up;;\n stop) rm -f {d}/up;;\n reload) [ -e {d}/fail-reload ] && echo 'reload failed' >&2 && exit 1;;\nesac\nexit 0\n"
            ),
        );
        let check = "if grep -q BAD \"$1\" 2>/dev/null || grep -q BAD \"$2\" 2>/dev/null; then echo \"$2: bad record\"; echo \"$2: bad record\"; exit 1; fi\necho OK\n";
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("{e}"));
        Paths {
            etc: dir.join("etc"),
            systemctl,
            checkconf: script(dir, "checkconf", check),
            checkzone: script(dir, "checkzone", check),
            tmp,
            net: dir.join("net"),
        }
    }

    fn calls(dir: &Path) -> Vec<String> {
        let c = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let _ = std::fs::remove_file(dir.join("calls"));
        c.lines().map(String::from).collect()
    }

    #[test]
    fn named_follows_the_configuration() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = paths(dir.path());
        let mut s = spec();

        let r = apply_blocking(&p, &s);
        assert!(r.error.is_none() && r.started && r.changed.len() == 3, "{r:?}");
        assert_eq!(calls(dir.path()), vec!["start"]);
        let mode = std::fs::metadata(p.zone("lab.local")).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o644);

        // the same: nothing written, no reload
        let r = apply_blocking(&p, &s);
        assert!(r.changed.is_empty() && !r.reloaded, "{r:?}");
        assert!(calls(dir.path()).is_empty());

        // a record: the zone file only, reload
        s.zones[0].records.push(rec("db", DnsRecordType::A, "10.0.0.6"));
        let r = apply_blocking(&p, &s);
        assert_eq!(r.changed, vec![p.zone("lab.local").display().to_string()]);
        assert!(r.reloaded);
        assert_eq!(calls(dir.path()), vec!["reload"]);

        // refused by the checks: nothing installed, named untouched
        let before = std::fs::read_to_string(p.zone("lab.local")).unwrap_or_default();
        s.zones[0].records.push(rec("bad", DnsRecordType::TXT, "BAD"));
        let r = apply_blocking(&p, &s);
        let err = r.error.clone().unwrap_or_default();
        assert!(err.contains("db.lab.local: bad record") && !err.contains("madmind-dns"), "{err}");
        assert_eq!(err.matches("bad record").count(), 1, "{err}");
        assert_eq!(std::fs::read_to_string(p.zone("lab.local")).unwrap_or_default(), before);
        assert!(calls(dir.path()).is_empty());
        s.zones[0].records.pop();

        // named refuses the reload: the previous files back, restarted on them
        std::fs::write(dir.path().join("fail-reload"), "").unwrap_or_else(|e| panic!("{e}"));
        s.zones[0].records.push(rec("app", DnsRecordType::A, "10.0.0.7"));
        let r = apply_blocking(&p, &s);
        assert!(r.error.as_deref().is_some_and(|e| e.contains("previous configuration restored")), "{r:?}");
        assert_eq!(std::fs::read_to_string(p.zone("lab.local")).unwrap_or_default(), before);
        assert_eq!(calls(dir.path()), vec!["reload", "restart"]);
        let _ = std::fs::remove_file(dir.path().join("fail-reload"));

        // zone gone: its file removed; restart asked; then stopped
        s.zones.clear();
        s.restart = true;
        let r = apply_blocking(&p, &s);
        assert!(r.restarted && !p.zone("lab.local").exists(), "{r:?}");
        s.running = false;
        let r = apply_blocking(&p, &s);
        assert!(r.stopped, "{r:?}");
        assert_eq!(calls(dir.path()), vec!["restart", "stop"]);
    }
}
