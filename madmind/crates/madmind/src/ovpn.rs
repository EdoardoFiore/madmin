//! OpenVPN instances (`ovpn_apply`, `ovpn_status`, `ovpn_kill`).
//!
//! The configuration of each instance is written here from typed values:
//! nothing the caller sends becomes a directive of its own choosing (OpenVPN
//! runs as root while it reads the file; `script-security` + `up` would be a
//! root command). Files are written only when their content changed; a
//! running instance whose configuration changed is restarted (a CCD file
//! alone is read at each connection, no restart). The units are the
//! packaged `openvpn-server@` / `openvpn-client@`, driven with systemctl.
//! The last set is kept (0600: a client profile holds keys) and applied again
//! when madmind starts, so the instances come up at boot without the backend.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, BufRead, BufReader, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use madmind_api::openvpn::OvpnServerPki;
use madmind_api::openvpn::{
    OvpnApply, OvpnApplyReply, OvpnClientProfile, OvpnConnected, OvpnInstance, OvpnInstanceError, OvpnInstanceStatus,
    OvpnKill, OvpnKillReply, OvpnLegacy, OvpnLegacyAction, OvpnLegacyClient, OvpnLegacyReply, OvpnServer,
    OvpnStatusReply, OvpnTlsKind, valid_common_name,
};
use madmind_api::secrets::SecretKind;
use madmind_api::wireguard::IpNet;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::ovpn_auth::{Auth, multi_line};
use crate::sysutil::{self, remove};
use crate::vault::Vault;
use tracing::{info, warn};

pub const STATE_PATH: &str = "/var/lib/madmind/openvpn.json";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const UNIT_TIMEOUT: Duration = Duration::from_secs(90);
const MGMT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a login lasts (seconds): then the password again.
const TOKEN_LIFETIME: u32 = 12 * 3600;
const HEADER: &str = "# Written by madmind (MADMIN): any change here is overwritten\n";

/// Where the files go: the real system, or a directory in the tests.
#[derive(Debug, Clone)]
pub struct Paths {
    /// /etc/openvpn
    pub etc: PathBuf,
    /// Management sockets (/run/openvpn).
    pub run: PathBuf,
    /// /var/log/openvpn
    pub log: PathBuf,
    pub systemctl: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            etc: "/etc/openvpn".into(),
            run: "/run/openvpn".into(),
            log: "/var/log/openvpn".into(),
            systemctl: SYSTEMCTL.into(),
        }
    }
}

impl Paths {
    fn server_dir(&self, id: &str) -> PathBuf {
        self.etc.join("server").join(id)
    }
    fn conf(&self, i: &OvpnInstance) -> PathBuf {
        let side = if i.is_server() { "server" } else { "client" };
        self.etc.join(side).join(format!("{}.conf", i.id))
    }
    fn client_dir(&self, id: &str) -> PathBuf {
        self.etc.join("client").join(id)
    }
    fn mgmt(&self, id: &str) -> PathBuf {
        self.run.join(format!("mgmt_{id}.sock"))
    }
}

fn unit(i: &OvpnInstance) -> String {
    unit_of(&i.id, i.is_server())
}

fn unit_of(id: &str, server: bool) -> String {
    format!("openvpn-{}@{id}.service", if server { "server" } else { "client" })
}

fn mask(prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) })
}

/// `a.b.c.d m.m.m.m` of an IPv4 network (host bits cleared).
fn net_mask(n: &IpNet) -> String {
    format!("{} {}", n.network(), mask(n.prefix))
}

/// A file of an instance: path, content, mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub path: PathBuf,
    pub content: String,
    pub mode: u32,
}

/// The configuration file of a server.
pub fn server_conf(p: &Paths, i: &OvpnInstance, s: &OvpnServer) -> String {
    let dir = p.server_dir(&i.id);
    let d = dir.display();
    let mut c = String::from(HEADER);
    let mut line = |l: String| {
        c.push_str(&l);
        c.push('\n');
    };
    line(format!("port {}", s.port));
    line(format!("proto {}", s.proto.as_str()));
    line(format!("dev {}", i.interface));
    line("dev-type tun".into());
    line(format!("ca {d}/ca.crt"));
    line(format!("cert {d}/server.crt"));
    line(format!("key {d}/server.key"));
    line(format!("crl-verify {d}/crl.pem"));
    line(format!("tls-crypt-v2 {d}/tls-crypt-v2.key"));
    line("dh none".into());
    line(format!("server {}", net_mask(&s.subnet)));
    line("topology subnet".into());
    line(format!("client-config-dir {d}/ccd"));
    line("keepalive 10 120".into());
    line(format!("cipher {}", s.cipher));
    line(format!("auth {}", s.auth));
    line(format!("tls-version-min {}", s.tls_version_min));
    line("user nobody".into());
    line("group nogroup".into());
    line("persist-key".into());
    line("persist-tun".into());
    line(format!("log-append {}/{}.log", p.log.display(), i.id));
    line("verb 3".into());
    line(format!("management {} unix", p.mgmt(&i.id).display()));
    if s.user_auth {
        // every login goes to madmind (ovpn_auth.rs). The client gets a token
        // for the renegotiations; `external-auth` has those asked too, or a
        // disabled account would keep its session
        line("management-client-auth".into());
        line(format!("auth-gen-token {TOKEN_LIFETIME} external-auth"));
    }
    for dns in &s.dns {
        let opt = if dns.is_ipv4() { "DNS" } else { "DNS6" };
        line(format!("push \"dhcp-option {opt} {dns}\""));
    }
    if s.redirect_gateway {
        line("push \"redirect-gateway def1 bypass-dhcp\"".into());
    }
    let mut seen = HashSet::new();
    for r in &s.push_routes {
        if seen.insert(r.network()) {
            line(format!("push \"route {}\"", net_mask(r)));
        }
    }
    let mut seen = HashSet::new();
    for r in &s.routes {
        if seen.insert(r.network()) {
            line(format!("route {}", net_mask(r)));
        }
    }
    c
}

/// The CCD file of each client of a server.
pub fn ccd_files(p: &Paths, i: &OvpnInstance, s: &OvpnServer) -> Vec<File> {
    let dir = p.server_dir(&i.id).join("ccd");
    let m = mask(s.subnet.prefix);
    s.clients
        .iter()
        .map(|c| {
            let mut content = format!("ifconfig-push {} {m}\n", c.address);
            for r in &c.iroutes {
                content.push_str(&format!("iroute {}\n", net_mask(r)));
            }
            File { path: dir.join(&c.common_name), content, mode: 0o644 }
        })
        .collect()
}

/// The configuration file of a client profile and the files it names.
pub fn client_files(p: &Paths, i: &OvpnInstance, c: &OvpnClientProfile) -> Vec<File> {
    let dir = p.client_dir(&i.id);
    let d = dir.display().to_string();
    let block = |s: &str| format!("{}\n", s.trim());
    let mut files = vec![File { path: dir.join("ca.crt"), content: block(&c.ca), mode: 0o644 }];
    let mut conf = String::from(HEADER);
    for l in [
        "client".to_string(),
        format!("dev {}", i.interface),
        "dev-type tun".into(),
        format!("proto {}", c.proto.as_str()),
        format!("remote {} {}", c.remote, c.port),
        "resolv-retry infinite".into(),
        "nobind".into(),
        "persist-key".into(),
        "persist-tun".into(),
        "remote-cert-tls server".into(),
        "verb 3".into(),
        format!("management {} unix", p.mgmt(&i.id).display()),
        format!("ca {d}/ca.crt"),
    ] {
        conf.push_str(&l);
        conf.push('\n');
    }
    if let (Some(cert), Some(key)) = (&c.cert, &c.key) {
        files.push(File { path: dir.join("client.crt"), content: block(cert), mode: 0o644 });
        files.push(File { path: dir.join("client.key"), content: block(key), mode: 0o600 });
        conf.push_str(&format!("cert {d}/client.crt\nkey {d}/client.key\n"));
    }
    if let Some(t) = &c.tls {
        files.push(File { path: dir.join("tls.key"), content: block(&t.key), mode: 0o600 });
        conf.push_str(&match t.kind {
            OvpnTlsKind::Crypt => format!("tls-crypt {d}/tls.key\n"),
            OvpnTlsKind::CryptV2 => format!("tls-crypt-v2 {d}/tls.key\n"),
            OvpnTlsKind::Auth => format!("tls-auth {d}/tls.key {}\n", t.direction.unwrap_or(1)),
        });
    }
    if let Some(cr) = &c.credentials {
        files.push(File {
            path: dir.join("auth.txt"),
            content: format!("{}\n{}\n", cr.username, cr.password),
            mode: 0o600,
        });
        conf.push_str(&format!("auth-user-pass {d}/auth.txt\n"));
    }
    files.push(File { path: p.conf(i), content: conf, mode: 0o600 });
    files
}

/// Names of a server's PKI files (in its directory).
const PKI_FILES: [&str; 5] = ["ca.crt", "server.crt", "server.key", "tls-crypt-v2.key", "crl.pem"];
/// Read again by OpenVPN at each connection: a change needs no restart.
const CRL_FILE: &str = "crl.pem";

/// The PKI files of a server: the keys 0600 (read as root at start), the
/// CRL 0644 (read after OpenVPN dropped to nobody, at each connection).
pub fn pki_files(p: &Paths, i: &OvpnInstance, s: &OvpnServer) -> Vec<File> {
    let dir = p.server_dir(&i.id);
    let block = |v: &str| format!("{}\n", v.trim());
    let k = &s.pki;
    [(&k.ca, 0o644), (&k.cert, 0o644), (&k.key, 0o600), (&k.tls_crypt_v2, 0o600), (&k.crl, 0o644)]
        .into_iter()
        .zip(PKI_FILES)
        .map(|((content, mode), name)| File { path: dir.join(name), content: block(content), mode })
        .collect()
}

/// Every file of an instance, the configuration last.
pub fn files(p: &Paths, i: &OvpnInstance) -> Vec<File> {
    match (&i.server, &i.client) {
        (Some(s), _) => {
            let mut f = pki_files(p, i, s);
            f.extend(ccd_files(p, i, s));
            f.push(File { path: p.conf(i), content: server_conf(p, i, s), mode: 0o600 });
            f
        }
        (None, Some(c)) => client_files(p, i, c),
        (None, None) => Vec::new(),
    }
}

fn write_file(f: &File) -> io::Result<bool> {
    sysutil::write_file(&f.path, f.content.as_bytes(), f.mode)
}

/// systemctl with a deadline: (success, stdout). A failure is an error
/// except for is-active, whose exit status is the answer.
fn systemctl(p: &Paths, args: &[&str]) -> Result<(bool, String), String> {
    let out = sysutil::run(&p.systemctl, args, UNIT_TIMEOUT)?;
    if out.success || args.first() == Some(&"is-active") {
        Ok((out.success, out.stdout))
    } else {
        Err(format!("systemctl {}: {}", args.join(" "), out.stderr))
    }
}

fn is_active(p: &Paths, unit: &str) -> bool {
    systemctl(p, &["is-active", unit]).is_ok_and(|(ok, _)| ok)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    spec: Option<OvpnApply>,
}

fn err(reply: &mut OvpnApplyReply, id: &str, e: String) {
    reply.errors.push(OvpnInstanceError { instance: id.to_string(), error: e });
}

/// Remove the CCD files of clients no longer in the set.
fn prune_ccd(p: &Paths, i: &OvpnInstance, keep: &[File]) {
    let dir = p.server_dir(&i.id).join("ccd");
    let keep: HashSet<&Path> = keep.iter().map(|f| f.path.as_path()).collect();
    let Ok(entries) = std::fs::read_dir(&dir) else { return };
    for e in entries.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if valid_common_name(&name) && !keep.contains(path.as_path()) && path.is_file() {
            remove(&path);
        }
    }
}

fn apply_one(
    p: &Paths,
    i: &OvpnInstance,
    prev: Option<&OvpnInstance>,
    reply: &mut OvpnApplyReply,
) -> Result<(), String> {
    let fs = files(p, i);
    if i.is_server() {
        // read by OpenVPN after it dropped to nobody, at each connection
        // (madmind's umask would make a new one 0700): the CCD files and the CRL
        use std::os::unix::fs::PermissionsExt as _;
        let dir = p.server_dir(&i.id);
        for d in [dir.clone(), dir.join("ccd")] {
            std::fs::create_dir_all(&d)
                .and_then(|()| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)))
                .map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }
    let mut conf_changed = false;
    let mut written = false;
    for f in &fs {
        let w = write_file(f).map_err(|e| format!("{}: {e}", f.path.display()))?;
        written |= w;
        // a CCD file and the CRL are read at each connection; the rest needs a restart
        let is_ccd = i.is_server() && f.path.parent().is_some_and(|d| d.ends_with("ccd"));
        let is_crl = i.is_server() && f.path.file_name().is_some_and(|n| n == CRL_FILE);
        conf_changed |= w && !is_ccd && !is_crl;
    }
    if i.is_server() {
        prune_ccd(p, i, &fs);
    }
    // something outside the files changed (a renewed server certificate)
    conf_changed |= prev.is_some_and(|old| old.revision != i.revision);
    if written {
        reply.written.push(i.id.clone());
    }
    let u = unit(i);
    let active = is_active(p, &u);
    if i.running {
        if !active {
            systemctl(p, &["start", &u])?;
            reply.started.push(i.id.clone());
        } else if conf_changed {
            systemctl(p, &["restart", &u])?;
            reply.restarted.push(i.id.clone());
        }
    } else if active {
        systemctl(p, &["stop", &u])?;
        reply.stopped.push(i.id.clone());
    }
    Ok(())
}

fn drop_instance(p: &Paths, old: &OvpnInstance) -> Result<(), String> {
    let u = unit(old);
    if is_active(p, &u) {
        systemctl(p, &["stop", &u])?;
    }
    remove(&p.conf(old));
    if old.is_server() {
        let dir = p.server_dir(&old.id);
        remove(&dir.join("ccd"));
        for name in PKI_FILES {
            remove(&dir.join(name));
        }
    } else {
        remove(&p.client_dir(&old.id));
    }
    Ok(())
}

fn apply_blocking(p: &Paths, st: &State, spec: &OvpnApply) -> OvpnApplyReply {
    let mut reply = OvpnApplyReply::default();
    let prev: BTreeMap<&str, &OvpnInstance> =
        st.spec.iter().flat_map(|s| &s.instances).map(|i| (i.id.as_str(), i)).collect();
    let wanted: HashSet<&str> = spec.instances.iter().map(|i| i.id.as_str()).collect();
    // first the ones going away: their port or interface may be reused below
    for (id, old) in &prev {
        let replaced = spec.instances.iter().any(|i| i.id == *id && i.is_server() != old.is_server());
        if !wanted.contains(id) || replaced {
            match drop_instance(p, old) {
                Ok(()) => reply.removed.push(id.to_string()),
                Err(e) => err(&mut reply, id, e),
            }
        }
    }
    for i in &spec.instances {
        if let Err(e) = apply_one(p, i, prev.get(i.id.as_str()).copied(), &mut reply) {
            err(&mut reply, &i.id, e);
        }
    }
    reply
}

// --- Management interface ---------------------------------------------------------

/// One command on an instance's management socket: its answer lines
/// (multi-line commands up to END, others their SUCCESS/ERROR line).
fn mgmt(sock: &Path, cmd: &str) -> io::Result<Vec<String>> {
    let stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(MGMT_TIMEOUT))?;
    stream.set_write_timeout(Some(MGMT_TIMEOUT))?;
    let mut w = stream.try_clone()?;
    w.write_all(format!("{cmd}\n").as_bytes())?;
    let multi = multi_line(cmd);
    let mut out = Vec::new();
    let mut r = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            break;
        }
        let l = line.trim_end_matches(['\r', '\n']).to_string();
        // real-time notifications (the greeting among them)
        if l.starts_with('>') {
            continue;
        }
        if multi && l == "END" {
            break;
        }
        let done = !multi && (l.starts_with("SUCCESS:") || l.starts_with("ERROR:"));
        out.push(l);
        if done || out.len() > 100_000 {
            break;
        }
    }
    let _ = w.write_all(b"quit\n");
    Ok(out)
}

/// The CLIENT_LIST lines of `status 3` (tab separated). OpenVPN lists who is
/// still signing in, or was just refused, as well: they have no address yet.
pub fn parse_status(lines: &[String]) -> Vec<OvpnConnected> {
    lines
        .iter()
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.first() != Some(&"CLIENT_LIST") || f.len() < 9 || f[3].is_empty() {
                return None;
            }
            let n = |i: usize| f.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            Some(OvpnConnected {
                common_name: f[1].to_string(),
                real_address: f[2].to_string(),
                virtual_address: f[3].to_string(),
                bytes_received: n(5),
                bytes_sent: n(6),
                connected_since: n(8),
            })
        })
        .collect()
}

/// (state, tunnel address) from `state`; (in, out) bytes from `load-stats`.
pub fn parse_state(state: &[String], stats: &[String]) -> (String, Option<String>, u64, u64) {
    let mut name = String::new();
    let mut ip = None;
    if let Some(l) = state.iter().find(|l| l.contains(',')) {
        let f: Vec<&str> = l.split(',').collect();
        name = f.get(1).map(|s| s.to_uppercase()).unwrap_or_default();
        ip = f.get(3).filter(|s| !s.is_empty()).map(|s| s.to_string());
    }
    let field = |key: &str| -> u64 {
        stats
            .iter()
            .flat_map(|l| l.trim_start_matches("SUCCESS:").split(','))
            .find_map(|kv| kv.trim().strip_prefix(key).and_then(|v| v.strip_prefix('=')).and_then(|v| v.parse().ok()))
            .unwrap_or(0)
    };
    (name, ip, field("bytesin"), field("bytesout"))
}

/// `held`: the `status 3` of the servers whose management connection is taken.
fn status_blocking(p: &Paths, st: &State, held: &BTreeMap<String, Vec<String>>) -> OvpnStatusReply {
    let mut out = OvpnStatusReply::default();
    for i in st.spec.iter().flat_map(|s| &s.instances) {
        let mut s = OvpnInstanceStatus { id: i.id.clone(), active: is_active(p, &unit(i)), ..Default::default() };
        if s.active {
            let sock = p.mgmt(&i.id);
            if i.is_server() {
                s.connected = match held.get(&i.id) {
                    Some(lines) => parse_status(lines),
                    None => mgmt(&sock, "status 3").map(|l| parse_status(&l)).unwrap_or_default(),
                };
                s.bytes_in = s.connected.iter().map(|c| c.bytes_received).sum();
                s.bytes_out = s.connected.iter().map(|c| c.bytes_sent).sum();
            } else {
                let state = mgmt(&sock, "state").unwrap_or_default();
                let stats = mgmt(&sock, "load-stats").unwrap_or_default();
                (s.state, s.tunnel_ip, s.bytes_in, s.bytes_out) = parse_state(&state, &stats);
            }
        }
        out.instances.push(s);
    }
    out
}

fn load(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(b) => crate::vault::open_state(&b)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| {
                warn!("{}: unreadable ({e}), no OpenVPN instance kept", path.display());
                State::default()
            }),
        Err(_) => State::default(),
    }
}

fn save(path: &Path, state: &State) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&crate::vault::seal_state(&serde_json::to_vec(state).map_err(io::Error::other)?)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

// --- Instances from before 2.27.0 -------------------------------------------------------

/// Largest easy-rsa file read (its index grows with every certificate).
const LEGACY_MAX: u64 = 4 << 20;

fn legacy_text(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let f = std::fs::File::open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(LEGACY_MAX).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn legacy(p: &Paths, v: &Vault, req: &OvpnLegacy) -> Result<OvpnLegacyReply, String> {
    let dir = p.server_dir(&req.id);
    let mut reply = OvpnLegacyReply::default();
    if req.action != OvpnLegacyAction::Read {
        let mut gone = dir.join("easy-rsa");
        if req.action == OvpnLegacyAction::Purge {
            if p.etc.join("server").join(format!("{}.conf", req.id)).exists() {
                return Err(format!("{}: still configured", req.id));
            }
            gone = dir;
        }
        if gone.exists() {
            std::fs::remove_dir_all(&gone).map_err(|e| format!("{}: {e}", gone.display()))?;
            info!("{} removed", gone.display());
            reply.removed = true;
        }
        return Ok(reply);
    }
    let seal = |kind: SecretKind, path: PathBuf| -> Result<Option<String>, String> {
        legacy_text(&path).map(|t| v.seal(kind, t.trim()).map_err(|e| format!("{}: {e}", path.display()))).transpose()
    };
    let pki = dir.join("easy-rsa/pki");
    let server = format!("server_{}", req.id);
    let (issued, private) = (pki.join("issued"), pki.join("private"));
    reply.ca = legacy_text(&pki.join("ca.crt"));
    reply.cert = legacy_text(&issued.join(format!("{server}.crt")));
    reply.index = legacy_text(&pki.join("index.txt"));
    reply.ca_key = seal(SecretKind::OvpnCaKey, private.join("ca.key"))?;
    reply.key = seal(SecretKind::OvpnServerKey, private.join(format!("{server}.key")))?;
    reply.tls_crypt_v2 = seal(SecretKind::OvpnTlsServer, dir.join("tls-crypt-v2.key"))?;
    let mut names: Vec<String> = std::fs::read_dir(&issued)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some(e.file_name().to_str()?.strip_suffix(".crt")?.to_string()))
        .filter(|n| *n != server && valid_common_name(n))
        .collect();
    names.sort();
    for name in names {
        let key = seal(SecretKind::OvpnClientKey, private.join(format!("{name}.key")))?;
        if let (Some(cert), Some(key)) = (legacy_text(&issued.join(format!("{name}.crt"))), key) {
            reply.clients.push(OvpnLegacyClient { name, cert, key });
        }
    }
    Ok(reply)
}

/// OpenVPN as madmind keeps it: one apply at a time.
pub struct Ovpn {
    path: PathBuf,
    paths: Paths,
    state: Mutex<State>,
    /// The logins of the servers with user authentication.
    pub auth: Arc<Auth>,
}

impl Ovpn {
    pub fn new(path: PathBuf, paths: Paths) -> Self {
        let state = load(&path);
        Self { path, paths, state: Mutex::new(state), auth: Arc::default() }
    }

    /// The last set again (at start: after a reboot no unit runs).
    pub async fn start(&self) {
        let spec = self.state.lock().await.spec.clone();
        if let Some(spec) = spec.filter(|s| !s.instances.is_empty()) {
            match self.apply(spec).await {
                Ok(r) => {
                    for e in r.errors {
                        warn!(instance = %e.instance, "openvpn: {}", e.error);
                    }
                }
                Err(e) => warn!("openvpn: {e}"),
            }
        }
    }

    pub async fn apply(&self, spec: OvpnApply) -> Result<OvpnApplyReply, String> {
        let mut guard = self.state.lock().await;
        let st = guard.clone();
        let servers = spec.instances.iter().filter(|i| i.running && i.server.as_ref().is_some_and(|s| s.user_auth));
        let logins: Vec<_> = servers.map(|i| (i.id.clone(), self.paths.mgmt(&i.id))).collect();
        let p = self.paths.clone();
        let (reply, spec) = tokio::task::spawn_blocking(move || {
            let r = apply_blocking(&p, &st, &spec);
            (r, spec)
        })
        .await
        .map_err(|e| format!("openvpn apply: {e}"))?;
        // after the units: a server just switched over runs its new configuration
        self.auth.follow(logins);
        let st = State { spec: Some(spec) };
        let mut reply = reply;
        if let Err(e) = save(&self.path, &st) {
            err(&mut reply, "*", format!("{}: {e}", self.path.display()));
        }
        *guard = st;
        let r = &reply;
        let quiet = [&r.written, &r.started, &r.restarted, &r.stopped, &r.removed].iter().all(|v| v.is_empty());
        if !quiet {
            info!(written = ?r.written, started = ?r.started, restarted = ?r.restarted, stopped = ?r.stopped,
                  removed = ?r.removed, "openvpn applied");
        }
        Ok(reply)
    }

    /// The PKI of an instance from before 2.27.0, and its removal.
    pub async fn legacy(&self, req: OvpnLegacy) -> Result<OvpnLegacyReply, String> {
        let _guard = self.state.lock().await;
        let p = self.paths.clone();
        tokio::task::spawn_blocking(move || legacy(&p, crate::vault::global()?, &req))
            .await
            .map_err(|e| format!("openvpn: {e}"))?
    }

    pub async fn status(&self) -> OvpnStatusReply {
        let st = self.state.lock().await.clone();
        let p = self.paths.clone();
        let mut held = BTreeMap::new();
        for i in st.spec.iter().flat_map(|s| &s.instances).filter(|i| self.auth.holds(&i.id)) {
            held.insert(i.id.clone(), self.auth.command(&i.id, "status 3").await.unwrap_or_default());
        }
        tokio::task::spawn_blocking(move || status_blocking(&p, &st, &held)).await.unwrap_or_default()
    }

    pub async fn kill(&self, k: OvpnKill) -> Result<OvpnKillReply, String> {
        let ours =
            self.state.lock().await.spec.iter().flat_map(|s| &s.instances).any(|i| i.id == k.id && i.is_server());
        if !ours {
            return Err(format!("no OpenVPN server {}", k.id));
        }
        if self.auth.holds(&k.id) {
            let lines = self.auth.command(&k.id, &format!("kill {}", k.common_name)).await?;
            return Ok(OvpnKillReply { killed: lines.iter().any(|l| l.starts_with("SUCCESS:")) });
        }
        let sock = self.paths.mgmt(&k.id);
        let lines = tokio::task::spawn_blocking(move || mgmt(&sock, &format!("kill {}", k.common_name)))
            .await
            .map_err(|e| format!("openvpn kill: {e}"))?
            .map_err(|e| format!("management socket: {e}"))?;
        Ok(OvpnKillReply { killed: lines.iter().any(|l| l.starts_with("SUCCESS:")) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use madmind_api::openvpn::{OvpnCcd, OvpnCredentials, OvpnProto, OvpnTls};

    fn net(s: &str) -> IpNet {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    fn server(id: &str, iface: &str, port: u16) -> OvpnInstance {
        OvpnInstance {
            id: id.into(),
            interface: iface.into(),
            running: true,
            revision: String::new(),
            server: Some(OvpnServer {
                port,
                proto: OvpnProto::Udp,
                subnet: net("10.8.0.0/22"),
                cipher: "AES-256-GCM".into(),
                auth: "SHA256".into(),
                tls_version_min: "1.2".into(),
                dns: vec!["1.1.1.1".parse().unwrap_or_else(|e| panic!("{e}"))],
                redirect_gateway: false,
                push_routes: vec![net("192.168.1.7/24"), net("192.168.1.0/24")],
                routes: vec![net("192.168.50.0/24")],
                clients: vec![OvpnCcd {
                    common_name: "alice".into(),
                    address: "10.8.0.2".parse().unwrap_or_else(|e| panic!("{e}")),
                    iroutes: vec![net("192.168.50.0/24")],
                }],
                user_auth: false,
                pki: OvpnServerPki {
                    ca: "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".into(),
                    cert: "-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----".into(),
                    key: "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----".into(),
                    tls_crypt_v2: "-----BEGIN OpenVPN tls-crypt-v2 server key-----\nTLS\n-----END OpenVPN tls-crypt-v2 server key-----".into(),
                    crl: "-----BEGIN X509 CRL-----\nCRL\n-----END X509 CRL-----".into(),
                },
            }),
            client: None,
        }
    }

    fn client() -> OvpnInstance {
        OvpnInstance {
            id: "cli_hq".into(),
            interface: "tclihq".into(),
            running: true,
            revision: String::new(),
            server: None,
            client: Some(OvpnClientProfile {
                remote: "vpn.example.com".into(),
                port: 443,
                proto: OvpnProto::Tcp,
                ca: "CA".into(),
                cert: Some("CERT".into()),
                key: Some("KEY".into()),
                tls: Some(OvpnTls { kind: OvpnTlsKind::Auth, key: "TLS".into(), direction: Some(1) }),
                credentials: Some(OvpnCredentials { username: "u".into(), password: "p".into() }),
            }),
        }
    }

    /// A fake systemctl keeping unit states as files, logging every call.
    fn paths(dir: &Path) -> Paths {
        use std::os::unix::fs::PermissionsExt as _;
        let units = dir.join("units");
        std::fs::create_dir_all(&units).unwrap_or_else(|e| panic!("{e}"));
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> {log}\nu={units}/$2\ncase $1 in\n is-active) [ -e \"$u\" ] && echo active && exit 0; echo inactive; exit 3;;\n start|restart) touch \"$u\";;\n stop) rm -f \"$u\";;\nesac\n",
            log = dir.join("calls").display(),
            units = units.display()
        );
        let sc = dir.join("systemctl");
        std::fs::write(&sc, script).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&sc, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        Paths { etc: dir.join("etc"), run: dir.join("run"), log: dir.join("log"), systemctl: sc }
    }

    fn calls(dir: &Path) -> Vec<String> {
        let c = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let _ = std::fs::remove_file(dir.join("calls"));
        c.lines().filter(|l| !l.starts_with("is-active")).map(String::from).collect()
    }

    #[test]
    fn server_configuration() {
        let p = Paths::default();
        let i = server("office", "tun94", 1194);
        let conf = files(&p, &i).pop().map(|f| f.content).unwrap_or_default();
        for l in [
            "port 1194\n",
            "dev tun94\n",
            "server 10.8.0.0 255.255.252.0\n",
            "ca /etc/openvpn/server/office/ca.crt\n",
            "client-config-dir /etc/openvpn/server/office/ccd\n",
            "management /run/openvpn/mgmt_office.sock unix\n",
            "push \"dhcp-option DNS 1.1.1.1\"\n",
            "push \"route 192.168.1.0 255.255.255.0\"\n",
            "route 192.168.50.0 255.255.255.0\n",
        ] {
            assert!(conf.contains(l), "{l:?} missing in\n{conf}");
        }
        // the same network pushed once, no full tunnel unless asked
        assert_eq!(conf.matches("push \"route").count(), 1, "{conf}");
        assert!(!conf.contains("redirect-gateway") && !conf.contains("script-security"));
        assert!(!conf.contains("management-client-auth") && !conf.contains("auth-gen-token"));
        let mut asks = i.clone();
        if let Some(s) = asks.server.as_mut() {
            s.user_auth = true;
        }
        let conf = files(&p, &asks).pop().map(|f| f.content).unwrap_or_default();
        assert!(conf.contains("\nmanagement-client-auth\nauth-gen-token 43200 external-auth\n"), "{conf}");
        assert!(!conf.contains("script-security") && !conf.contains("verify-client-cert"));
        let fs = files(&p, &i);
        let ccd = fs.iter().find(|f| f.path.ends_with("ccd/alice")).unwrap_or_else(|| panic!("no CCD"));
        assert_eq!(ccd.path, PathBuf::from("/etc/openvpn/server/office/ccd/alice"));
        // the PKI next to it: keys 0600, certificates and CRL 0644
        for (name, mode) in [("ca.crt", 0o644), ("server.key", 0o600), ("tls-crypt-v2.key", 0o600), ("crl.pem", 0o644)]
        {
            let f = fs.iter().find(|f| f.path == PathBuf::from("/etc/openvpn/server/office").join(name));
            assert_eq!(f.map(|f| f.mode), Some(mode), "{name}");
        }
        // the mask of the subnet, not a fixed /24
        assert_eq!(ccd.content, "ifconfig-push 10.8.0.2 255.255.252.0\niroute 192.168.50.0 255.255.255.0\n");
    }

    #[test]
    fn client_profile_files() {
        let p = Paths::default();
        let fs = files(&p, &client());
        let conf = fs.last().map(|f| f.content.clone()).unwrap_or_default();
        assert!(conf.contains("remote vpn.example.com 443\n") && conf.contains("proto tcp\n"), "{conf}");
        assert!(conf.contains("tls-auth /etc/openvpn/client/cli_hq/tls.key 1\n"));
        assert!(conf.contains("auth-user-pass /etc/openvpn/client/cli_hq/auth.txt\n"));
        // keys and credentials are files of their own, 0600, never in the configuration
        for name in ["client.key", "tls.key", "auth.txt"] {
            let f = fs.iter().find(|f| f.path.ends_with(name)).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(f.mode, 0o600);
        }
        assert!(!conf.contains("KEY") && !conf.contains("TLS\n") && !conf.contains("\np\n"));
    }

    #[test]
    fn units_follow_the_set() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = paths(dir.path());
        let mut st = State::default();
        let mut set = OvpnApply { instances: vec![server("office", "tun94", 1194), client()] };

        let r = apply_blocking(&p, &st, &set);
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.started, vec!["office", "cli_hq"]);
        assert_eq!(
            calls(dir.path()),
            vec!["start openvpn-server@office.service", "start openvpn-client@cli_hq.service"]
        );
        st.spec = Some(set.clone());

        // unchanged: nothing written, nothing restarted
        let r = apply_blocking(&p, &st, &set);
        assert!(r.written.is_empty() && r.restarted.is_empty(), "{r:?}");
        assert!(calls(dir.path()).is_empty());

        // a new client: its CCD only, no restart
        if let Some(s) = set.instances[0].server.as_mut() {
            s.clients.push(OvpnCcd {
                common_name: "bob".into(),
                address: "10.8.0.3".parse().unwrap_or_else(|e| panic!("{e}")),
                iroutes: vec![],
            });
        }
        let r = apply_blocking(&p, &st, &set);
        assert_eq!((r.written.clone(), r.restarted.clone()), (vec!["office".to_string()], vec![]));
        assert!(p.etc.join("server/office/ccd/bob").exists());
        st.spec = Some(set.clone());

        // a pushed route: the configuration changed, the server restarts;
        // bob is gone: his CCD file too
        if let Some(s) = set.instances[0].server.as_mut() {
            s.push_routes.push(net("172.16.0.0/16"));
            s.clients.pop();
        }
        let r = apply_blocking(&p, &st, &set);
        assert_eq!(r.restarted, vec!["office"]);
        assert!(!p.etc.join("server/office/ccd/bob").exists());
        assert!(p.etc.join("server/office/ccd/alice").exists());
        assert_eq!(calls(dir.path()), vec!["restart openvpn-server@office.service"]);
        st.spec = Some(set.clone());

        // a renewed certificate (revision): restarted, nothing written
        set.instances[0].revision = "2027-01-01".into();
        let r = apply_blocking(&p, &st, &set);
        assert!(r.written.is_empty() && r.restarted == vec!["office"], "{r:?}");
        let _ = calls(dir.path());
        st.spec = Some(set.clone());

        // a new CRL is read at the next connection: written, no restart
        if let Some(s) = set.instances[0].server.as_mut() {
            s.pki.crl = "-----BEGIN X509 CRL-----\nCRL2\n-----END X509 CRL-----".into();
        }
        let r = apply_blocking(&p, &st, &set);
        assert!(r.written == vec!["office"] && r.restarted.is_empty(), "{r:?}");
        assert!(calls(dir.path()).is_empty());
        st.spec = Some(set.clone());
        // a new server certificate: restarted
        if let Some(s) = set.instances[0].server.as_mut() {
            s.pki.cert = "-----BEGIN CERTIFICATE-----\nSRV2\n-----END CERTIFICATE-----".into();
        }
        let r = apply_blocking(&p, &st, &set);
        assert_eq!(r.restarted, vec!["office"]);
        let _ = calls(dir.path());
        st.spec = Some(set.clone());

        // stopped, then out of the set: stopped, files removed
        set.instances[1].running = false;
        let r = apply_blocking(&p, &st, &set);
        assert_eq!(r.stopped, vec!["cli_hq"]);
        assert!(p.etc.join("client/cli_hq.conf").exists());
        st.spec = Some(set.clone());
        set.instances.pop();
        let r = apply_blocking(&p, &st, &set);
        assert_eq!(r.removed, vec!["cli_hq"]);
        assert!(!p.etc.join("client/cli_hq.conf").exists() && !p.etc.join("client/cli_hq").exists());
        let _ = calls(dir.path());

        // the key file is 0600 on disk
        set.instances.push(client());
        let _ = apply_blocking(&p, &st, &set);
        let mode = std::fs::metadata(p.etc.join("client/cli_hq/client.key"))
            .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        // the CCD directory and the CRL are readable by nobody, the key is not
        for (path, want) in [
            ("server/office", 0o755),
            ("server/office/ccd", 0o755),
            ("server/office/crl.pem", 0o644),
            ("server/office/server.key", 0o600),
        ] {
            let mode = std::fs::metadata(p.etc.join(path))
                .map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
            assert_eq!(mode.ok(), Some(want), "{path}");
        }
    }

    #[test]
    fn easy_rsa_read_and_removed() {
        let t = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = paths(t.path());
        let v = Vault::ephemeral();
        let dir = p.server_dir("office");
        for (f, c) in [
            ("easy-rsa/pki/ca.crt", "CA"),
            ("easy-rsa/pki/index.txt", "V"),
            ("easy-rsa/pki/private/ca.key", "CAKEY\n"),
            ("easy-rsa/pki/issued/server_office.crt", "CRT"),
            ("easy-rsa/pki/private/server_office.key", "KEY\n"),
            ("easy-rsa/pki/issued/ann.crt", "ANN"),
            ("easy-rsa/pki/private/ann.key", "ANNKEY\n"),
            ("easy-rsa/pki/issued/nokey.crt", "x"),
            ("tls-crypt-v2.key", "TLS\n"),
            ("crl.pem", "CRL"),
            ("../office.conf", "x"),
        ] {
            sysutil::write_file(&dir.join(f), c.as_bytes(), 0o600).unwrap_or_else(|e| panic!("{e}"));
        }
        let run =
            |id: &str, action| legacy(&p, &v, &OvpnLegacy { id: id.into(), action }).unwrap_or_else(|e| panic!("{e}"));
        let r = run("office", OvpnLegacyAction::Read);
        assert_eq!((r.ca.as_deref(), r.cert.as_deref(), r.index.as_deref()), (Some("CA"), Some("CRT"), Some("V")));
        let open = |k, s: &Option<String>| v.open(k, s.as_deref().unwrap_or("")).unwrap_or_default();
        assert_eq!(open(SecretKind::OvpnCaKey, &r.ca_key), "CAKEY");
        assert_eq!(open(SecretKind::OvpnServerKey, &r.key), "KEY");
        assert_eq!(open(SecretKind::OvpnTlsServer, &r.tls_crypt_v2), "TLS");
        assert_eq!(r.clients.len(), 1, "{r:?}");
        assert_eq!(r.clients[0].name, "ann");
        assert_eq!(run("other", OvpnLegacyAction::Read), OvpnLegacyReply::default());
        // the whole directory only without a configuration
        assert!(legacy(&p, &v, &OvpnLegacy { id: "office".into(), action: OvpnLegacyAction::Purge }).is_err());
        assert!(run("office", OvpnLegacyAction::Remove).removed);
        assert!(!dir.join("easy-rsa").exists() && dir.join("crl.pem").exists());
        assert!(!run("office", OvpnLegacyAction::Remove).removed);
        remove(&p.etc.join("server/office.conf"));
        assert!(run("office", OvpnLegacyAction::Purge).removed && !dir.exists());
    }

    #[test]
    fn management_answers() {
        let status: Vec<String> = [
            "TITLE\tOpenVPN 2.7.0",
            "HEADER\tCLIENT_LIST\tCommon Name\tReal Address",
            "CLIENT_LIST\talice\t198.51.100.7:51000\t10.8.0.2\t\t1200\t3400\t2026-12-07 10:00:00\t1796637600\tUNDEF\t0\t0\tAES-256-GCM",
            "CLIENT_LIST\tbob\t198.51.100.8:51000\t\t\t3100\t3000\t2026-12-07 10:00:00\t1796637600\tUNDEF\t1\t0\tAES-256-GCM",
            "ROUTING_TABLE\t10.8.0.2\talice\t198.51.100.7:51000",
        ]
        .map(String::from)
        .to_vec();
        let c = parse_status(&status);
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].common_name.as_str(), c[0].bytes_received, c[0].connected_since), ("alice", 1200, 1796637600));
        let (s, ip, bin, bout) = parse_state(
            &["1796637600,CONNECTED,SUCCESS,10.9.0.6,203.0.113.1,1194,,".to_string()],
            &["SUCCESS: nclients=0,bytesin=777,bytesout=888".to_string()],
        );
        assert_eq!((s.as_str(), ip.as_deref(), bin, bout), ("CONNECTED", Some("10.9.0.6"), 777, 888));
    }

    #[test]
    fn management_socket() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sock = dir.path().join("mgmt.sock");
        let l = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("{e}"));
        let server = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap_or_else(|e| panic!("{e}"));
            let _ = c.write_all(b">INFO:OpenVPN Management Interface Version 5\r\n");
            let mut line = String::new();
            let _ = BufReader::new(c.try_clone().unwrap_or_else(|e| panic!("{e}"))).read_line(&mut line);
            assert_eq!(line, "kill alice\n");
            let _ = c.write_all(b">CLIENT:something\r\nSUCCESS: common name 'alice' found, 1 client(s) killed\r\n");
        });
        let lines = mgmt(&sock, "kill alice").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(lines, vec!["SUCCESS: common name 'alice' found, 1 client(s) killed"]);
        let _ = server.join();
    }
}
