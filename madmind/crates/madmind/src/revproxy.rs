//! The reverse proxy, a dedicated nginx instance (`proxy_apply`,
//! `proxy_check`, `proxy_status`).
//!
//! Its configuration is written here from typed values: the instance's
//! `nginx.conf`, the ACME catch-all, one vhost per host, one snippet and one
//! htpasswd file per access list, under /etc/nginx-revproxy. Before the files
//! nginx reads are replaced, the same set is written to a scratch directory
//! next to them and checked with `nginx -t`. The check runs in a transient
//! unit (systemd-run): nginx resolves upstream names while it reads the
//! configuration, and madmind has no AF_INET of its own. A file is rewritten
//! only when its content changes; the unit is started, reloaded (a file
//! changed) or stopped through systemctl, and when nginx does not take the
//! new files the previous ones are put back. A host whose certificate files
//! are missing is served over HTTP only (nginx would refuse the whole set).
//! The last set is kept and applied again when madmind starts.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::revproxy::{
    ProxyAccessList, ProxyApply, ProxyApplyReply, ProxyCheckReply, ProxyHost, ProxyStatusReply,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::sysutil::{self, remove};

pub const STATE_PATH: &str = "/var/lib/madmind/revproxy.json";
const UNIT: &str = "nginx-revproxy.service";
const UNIT_TIMEOUT: Duration = Duration::from_secs(90);
const CHECK_TIMEOUT: Duration = Duration::from_secs(70);
const HEADER: &str = "# Written by madmind (MADMIN): any change here is overwritten\n";
const PROXY_PREFIX: &str = "madmin-proxy-";
const ACME_FILE: &str = "madmin-acme.conf";
/// Every file is world-readable but htpasswd/, 0750 root:www-data (made by
/// lifecycle.rs), keeps the hashes from anyone but nginx's workers.
const MODE: u32 = 0o644;

/// Certificates restored from a backup (`files.rs`): certbot knows nothing of
/// them, so they stay out of its directories and are served only until it has
/// a lineage of its own for the host.
pub const CERTS_DIR: &str = "/etc/nginx-revproxy/certs";

/// Where the files go and the commands it runs: the real system, or a
/// directory and fakes in the tests.
#[derive(Debug, Clone)]
pub struct Paths {
    /// /etc/nginx-revproxy
    pub etc: PathBuf,
    pub log: PathBuf,
    /// nginx's temp paths (and the check's pid file).
    pub temp: PathBuf,
    pub pid: PathBuf,
    /// certbot's live lineages.
    pub live: PathBuf,
    /// ACME HTTP-01 webroot (certbot writes there).
    pub acme: PathBuf,
    pub nginx: PathBuf,
    pub systemctl: PathBuf,
    /// The command `nginx -t` runs under; empty: nginx directly.
    pub runner: Vec<String>,
}

impl Default for Paths {
    fn default() -> Self {
        let log = PathBuf::from("/var/log/nginx-revproxy");
        let temp = PathBuf::from("/var/lib/nginx-revproxy");
        // a transient unit: the network nginx needs to resolve upstream
        // names, otherwise as narrow as madmind. nginx -t also gives the temp
        // paths it creates to its worker user (CAP_CHOWN) and opens the
        // listening sockets, 80 and 443 (CAP_NET_BIND_SERVICE; a port the
        // running instance holds is not an error under -t)
        let runner = [
            "/usr/bin/systemd-run",
            "--wait",
            "--pipe",
            "--quiet",
            "--collect",
            "-p",
            "ProtectSystem=strict",
            "-p",
            "ProtectHome=yes",
            "-p",
            "PrivateTmp=yes",
            "-p",
            "PrivateDevices=yes",
            "-p",
            "NoNewPrivileges=yes",
            "-p",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "-p",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_NET_BIND_SERVICE",
            "-p",
            "RuntimeMaxSec=60",
        ]
        .iter()
        .map(|s| (*s).to_string())
        .chain(["-p".into(), format!("ReadWritePaths=-{} -{}", log.display(), temp.display())])
        .collect();
        Self {
            etc: "/etc/nginx-revproxy".into(),
            log,
            temp,
            pid: "/run/nginx-revproxy.pid".into(),
            live: "/etc/letsencrypt/live".into(),
            acme: "/var/www/madmin-acme".into(),
            nginx: "/usr/sbin/nginx".into(),
            systemctl: "/usr/bin/systemctl".into(),
            runner,
        }
    }
}

impl Paths {
    /// certbot's lineage of a host, or the one restored from a backup.
    fn lineage(&self, host: &str) -> (PathBuf, PathBuf) {
        let live = self.live.join(format!("madmin-{host}"));
        let restored = self.etc.join("certs").join(host);
        let dir = if !live.join("fullchain.pem").exists() && restored.join("fullchain.pem").exists() {
            restored
        } else {
            live
        };
        (dir.join("fullchain.pem"), dir.join("privkey.pem"))
    }
    /// The restored certificates certbot has replaced, once nginx no longer
    /// reads them.
    fn drop_replaced(&self, spec: &ProxyApply) {
        for h in spec.hosts.iter().filter(|h| h.certificate) {
            let restored = self.etc.join("certs").join(&h.id);
            if restored.exists() && self.live.join(format!("madmin-{}", h.id)).join("fullchain.pem").exists() {
                sysutil::remove(&restored);
            }
        }
    }
    fn host_log(&self, host: &str, kind: &str) -> String {
        self.log.join(format!("{PROXY_PREFIX}{host}.{kind}.log")).display().to_string()
    }
}

// --- Rendering ---------------------------------------------------------------------

/// The instance's nginx.conf; `root` is where the other files are, `pid`
/// the pid file (the check's own).
pub fn nginx_conf(p: &Paths, root: &Path, pid: &Path) -> String {
    let log = p.log.display();
    let temp = p.temp.display();
    let mut c = String::from(HEADER);
    c.push_str(&format!(
        "# Main configuration of the reverse proxy instance ({UNIT}); the MADMIN\n\
         # dashboard runs on the system nginx, an error here cannot lock you out of it.\n\n\
         user www-data;\nworker_processes auto;\npid {};\nerror_log {log}/error.log;\n\
         include /etc/nginx/modules-enabled/*.conf;\n\n\
         events {{\n    worker_connections 1024;\n}}\n\n\
         http {{\n    sendfile on;\n    tcp_nopush on;\n    types_hash_max_size 2048;\n\
         \x20   server_names_hash_bucket_size 128;\n    server_tokens off;\n\n\
         \x20   include /etc/nginx/mime.types;\n    default_type application/octet-stream;\n\n\
         \x20   ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers on;\n\n\
         \x20   # requests no proxy host takes (catch-all, unknown domains)\n\
         \x20   access_log {log}/access.log;\n\n    gzip on;\n\n",
        pid.display()
    ));
    for t in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
        let dir = if t == "client_body" { "body" } else { t };
        c.push_str(&format!("    {t}_temp_path {temp}/{dir};\n"));
    }
    c.push_str(&format!("\n    include {}/sites/*.conf;\n}}\n", root.display()));
    c
}

fn acme_location(p: &Paths) -> String {
    format!(
        "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n\
         \x20       try_files $uri =404;\n    }}\n",
        p.acme.display()
    )
}

/// The catch-all on :80: ACME challenges of any domain, 404 otherwise.
pub fn acme_vhost(p: &Paths) -> String {
    format!(
        "{HEADER}# ACME HTTP-01 for any domain no proxy host serves\n\nserver {{\n    listen 80 default_server;\n\
         \x20   listen [::]:80 default_server;\n    server_name _;\n\n{}\n    location / {{\n        return 404;\n    }}\n}}\n",
        acme_location(p)
    )
}

/// An access list's snippet, included in the server blocks of its hosts.
pub fn acl_snippet(root: &Path, a: &ProxyAccessList) -> String {
    let mut c = format!("{HEADER}# access list {} ({})\n", a.id, a.name);
    if !a.users.is_empty() {
        c.push_str(&format!("auth_basic \"Restricted - {}\";\n", a.name));
        c.push_str(&format!("auth_basic_user_file {}/htpasswd/{};\n", root.display(), a.id));
    }
    if !a.rules.is_empty() {
        for r in &a.rules {
            c.push_str(&format!("{} {};\n", r.action.as_str(), r.subject));
        }
        c.push_str("deny all;\n");
    }
    if !a.users.is_empty() && !a.rules.is_empty() && a.satisfy_any {
        c.push_str("satisfy any;\n");
    }
    c
}

pub fn htpasswd(a: &ProxyAccessList) -> String {
    a.users.iter().map(|u| format!("{}:{}\n", u.username, u.hash)).collect()
}

fn upstream(h: &ProxyHost) -> String {
    let host = match h.forward_host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => h.forward_host.clone(),
    };
    format!("{}://{host}:{}", h.scheme.as_str(), h.forward_port)
}

/// What a server block proxies: exploit filter, access list, the location.
fn proxy_body(root: &Path, h: &ProxyHost, acl: Option<&ProxyAccessList>) -> String {
    let mut c = String::new();
    if h.block_exploits {
        c.push_str(
            "    if ($request_uri ~* \"(\\.\\.\\/|\\.git|\\.env|/wp-admin|/xmlrpc\\.php)\") {\n        return 444;\n    }\n\n",
        );
    }
    if let Some(a) = acl {
        c.push_str(&format!("    include {}/snippets/acl-{}.conf;\n\n", root.display(), a.id));
    }
    c.push_str("    location / {\n");
    if h.websockets {
        c.push_str(
            "        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n\
             \x20       proxy_set_header Connection \"upgrade\";\n",
        );
    }
    c.push_str(
        "        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n\
         \x20       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n\
         \x20       proxy_set_header X-Forwarded-Proto $scheme;\n",
    );
    if acl.is_some_and(|a| a.pass_auth) {
        c.push_str(
            "        proxy_set_header Authorization $http_authorization;\n        proxy_pass_header Authorization;\n",
        );
    }
    if h.caching {
        c.push_str("        proxy_cache_bypass $http_upgrade;\n");
    }
    c.push_str(&format!("        proxy_pass {};\n    }}\n", upstream(h)));
    if !h.custom.is_empty() {
        c.push_str(&format!("\n    # custom configuration\n{}\n", h.custom));
    }
    c
}

/// A host's vhost: :80 (redirect to HTTPS, or the proxy without a
/// certificate) and :443 when `tls`.
pub fn host_vhost(p: &Paths, root: &Path, h: &ProxyHost, acl: Option<&ProxyAccessList>, tls: bool) -> String {
    let names = h.domains.join(" ");
    let logs = format!(
        "    access_log {};\n    error_log {} warn;\n\n",
        p.host_log(&h.id, "access"),
        p.host_log(&h.id, "error")
    );
    let mut c = format!("{HEADER}# host {}\n\nserver {{\n    listen 80;\n    listen [::]:80;\n", h.id);
    c.push_str(&format!("    server_name {names};\n\n{logs}{}\n", acme_location(p)));
    if !tls {
        c.push_str(&proxy_body(root, h, acl));
    } else if h.force_https {
        c.push_str("    location / {\n        return 301 https://$host$request_uri;\n    }\n");
    }
    c.push_str("}\n");
    if tls {
        let (cert, key) = p.lineage(&h.id);
        c.push_str("\nserver {\n    listen 443 ssl;\n    listen [::]:443 ssl;\n");
        if h.http2 {
            c.push_str("    http2 on;\n");
        }
        c.push_str(&format!("    server_name {names};\n\n{logs}"));
        c.push_str(&format!(
            "    ssl_certificate {};\n    ssl_certificate_key {};\n    ssl_session_cache shared:MADMIN_SSL:10m;\n\
             \x20   ssl_session_timeout 1d;\n\n",
            cert.display(),
            key.display()
        ));
        c.push_str(&proxy_body(root, h, acl));
        c.push_str("}\n");
    }
    c
}

/// A file of the set, relative to /etc/nginx-revproxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct File {
    pub rel: String,
    pub content: String,
}

/// The hosts served over HTTP only: `certificate` without the lineage's files.
pub fn without_certificate(p: &Paths, spec: &ProxyApply) -> Vec<String> {
    spec.hosts
        .iter()
        .filter(|h| {
            let (cert, key) = p.lineage(&h.id);
            h.certificate && !(cert.is_file() && key.is_file())
        })
        .map(|h| h.id.clone())
        .collect()
}

/// Every file of the set, its paths under `root`.
pub fn files(p: &Paths, spec: &ProxyApply, root: &Path, pid: &Path, no_cert: &[String]) -> Vec<File> {
    let mut out = vec![
        File { rel: "nginx.conf".into(), content: nginx_conf(p, root, pid) },
        File { rel: format!("sites/{ACME_FILE}"), content: acme_vhost(p) },
    ];
    for a in &spec.access_lists {
        out.push(File { rel: format!("snippets/acl-{}.conf", a.id), content: acl_snippet(root, a) });
        out.push(File { rel: format!("htpasswd/{}", a.id), content: htpasswd(a) });
    }
    for h in &spec.hosts {
        let acl = h.access_list.as_deref().and_then(|id| spec.access_lists.iter().find(|a| a.id == id));
        let tls = h.certificate && !no_cert.contains(&h.id);
        out.push(File { rel: format!("sites/{PROXY_PREFIX}{}.conf", h.id), content: host_vhost(p, root, h, acl, tls) });
    }
    out
}

/// A managed file of the instance (what a set may leave behind).
fn managed(rel_dir: &str, name: &str) -> bool {
    match rel_dir {
        "sites" => name == ACME_FILE || (name.starts_with(PROXY_PREFIX) && name.ends_with(".conf")),
        "snippets" => name.starts_with("acl-") && name.ends_with(".conf"),
        "htpasswd" => !name.contains(".madmind"),
        _ => false,
    }
}

// --- Check -------------------------------------------------------------------------

/// The lines of `nginx -t` worth showing: its errors, without time and pid.
fn nginx_errors(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for l in text.lines() {
        let Some(at) = ["[emerg]", "[alert]", "[crit]", "[error]"].iter().find_map(|lvl| l.find(lvl)) else {
            continue;
        };
        // "[emerg] 123#123: message" (the pid part only with a time)
        let rest = &l[at..];
        let mut msg = rest[rest.find(']').map_or(0, |i| i + 1)..].trim_start();
        if let Some((head, tail)) = msg.split_once(": ")
            && head.split_once('#').is_some_and(|(a, b)| {
                !a.is_empty() && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit())
            })
        {
            msg = tail;
        }
        let msg = msg.trim().to_string();
        if !out.contains(&msg) {
            out.push(msg);
        }
    }
    if out.is_empty() {
        let t = text.trim();
        if !t.is_empty() {
            out.push(t.lines().last().unwrap_or(t).to_string());
        }
    }
    out
}

/// `nginx -t` on the set written to a scratch directory next to the real
/// files. The messages name the real files.
fn check(p: &Paths, spec: &ProxyApply, no_cert: &[String]) -> Vec<String> {
    use std::os::unix::fs::DirBuilderExt as _;
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = p.etc.join(format!(".check-{}-{n}", std::process::id()));
    let pid = p.temp.join("check.pid");
    if let Err(e) = ensure_dirs(p) {
        return vec![e];
    }
    for sub in ["sites", "snippets", "htpasswd"] {
        if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir.join(sub)) {
            remove(&dir);
            return vec![format!("{}: {e}", dir.display())];
        }
    }
    let set = files(p, spec, &dir, &pid, no_cert);
    for f in &set {
        if let Err(e) = std::fs::write(dir.join(&f.rel), &f.content) {
            remove(&dir);
            return vec![format!("{}: {e}", dir.join(&f.rel).display())];
        }
    }
    let conf = dir.join("nginx.conf").display().to_string();
    let nginx = p.nginx.display().to_string();
    let mut argv: Vec<&str> = Vec::new();
    let bin = match p.runner.split_first() {
        Some((first, rest)) => {
            argv.extend(rest.iter().map(String::as_str));
            argv.push(&nginx);
            PathBuf::from(first)
        }
        None => p.nginx.clone(),
    };
    argv.extend(["-t", "-q", "-c", conf.as_str()]);
    let out = sysutil::run(&bin, &argv, CHECK_TIMEOUT);
    remove(&dir);
    match out {
        Ok(o) if o.success => vec![],
        Ok(o) => {
            let text = format!("{}\n{}", o.stderr, o.stdout);
            let real = p.etc.display().to_string();
            nginx_errors(&text).into_iter().map(|l| l.replace(&dir.display().to_string(), &real)).collect()
        }
        Err(e) => vec![e],
    }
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
                    warn!("revproxy: restoring {}: {e}", path.display());
                }
            }
            None => remove(path),
        }
    }
}

fn ensure_dirs(p: &Paths) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    // lifecycle.rs creates them (htpasswd/ with nginx's group); made here
    // only when missing, htpasswd/ then closed to the workers
    for (sub, mode) in [("", 0o755), ("sites", 0o755), ("snippets", 0o755), ("htpasswd", 0o750)] {
        let d = if sub.is_empty() { p.etc.clone() } else { p.etc.join(sub) };
        if !d.is_dir() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(mode)
                .create(&d)
                .and_then(|()| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)))
                .map_err(|e| format!("{}: {e}", d.display()))?;
        }
    }
    Ok(())
}

fn install(p: &Paths, set: &[File], reply: &mut ProxyApplyReply) -> Result<Backup, String> {
    let mut backup: Backup = Vec::new();
    ensure_dirs(p)?;
    let fail = |backup: &Backup, e: String| -> Result<Backup, String> {
        restore(backup);
        Err(e)
    };
    for f in set {
        let path = p.etc.join(&f.rel);
        let old = std::fs::read(&path).ok();
        if old.as_deref() != Some(f.content.as_bytes()) {
            backup.push((path.clone(), old));
            reply.changed.push(path.display().to_string());
        }
        if let Err(e) = sysutil::write_file(&path, f.content.as_bytes(), MODE) {
            return fail(&backup, format!("{}: {e}", path.display()));
        }
    }
    // files of hosts and access lists no longer in the set
    for sub in ["sites", "snippets", "htpasswd"] {
        let Ok(entries) = std::fs::read_dir(p.etc.join(sub)) else { continue };
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let rel = format!("{sub}/{name}");
            if path.is_file() && managed(sub, &name) && !set.iter().any(|f| f.rel == rel) {
                backup.push((path.clone(), std::fs::read(&path).ok()));
                remove(&path);
                reply.changed.push(path.display().to_string());
            }
        }
    }
    Ok(backup)
}

pub fn apply_blocking(p: &Paths, spec: &ProxyApply) -> ProxyApplyReply {
    let mut reply = ProxyApplyReply { without_certificate: without_certificate(p, spec), ..Default::default() };
    let active = unit_state(p) == "active";
    let errors = check(p, spec, &reply.without_certificate);
    if !errors.is_empty() {
        reply.error = Some(errors.join("; "));
        // a stop still stops
        if !spec.running && active && systemctl(p, "stop").is_ok() {
            reply.stopped = true;
        }
        return reply;
    }
    let set = files(p, spec, &p.etc, &p.pid, &reply.without_certificate);
    let backup = match install(p, &set, &mut reply) {
        Ok(b) => b,
        Err(e) => {
            reply.changed.clear();
            reply.error = Some(e);
            return reply;
        }
    };
    let action = if !spec.running {
        active.then_some("stop")
    } else if !active {
        Some("start")
    } else if !reply.changed.is_empty() {
        Some("reload")
    } else {
        None
    };
    let Some(verb) = action else {
        p.drop_replaced(spec);
        return reply;
    };
    match systemctl(p, verb) {
        Ok(()) => match verb {
            "stop" => reply.stopped = true,
            "start" => reply.started = true,
            _ => reply.reloaded = true,
        },
        Err(e) => {
            if verb == "stop" {
                reply.error = Some(e);
                return reply;
            }
            // nginx did not take the new files (a reload that fails leaves
            // the running configuration as it was): the previous ones back
            restore(&backup);
            reply.changed.clear();
            reply.error = Some(format!("{e} (previous configuration restored)"));
        }
    }
    if reply.error.is_none() {
        p.drop_replaced(spec);
    }
    reply
}

// --- State -------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    spec: Option<ProxyApply>,
}

fn load(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(b) => crate::vault::open_state(&b)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| {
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
    f.write_all(&crate::vault::seal_state(&serde_json::to_vec(state).map_err(io::Error::other)?)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// The reverse proxy as madmind keeps it: one apply at a time.
pub struct Revproxy {
    path: PathBuf,
    paths: Paths,
    state: Mutex<State>,
}

impl Revproxy {
    pub fn new(path: PathBuf, paths: Paths) -> Self {
        let state = load(&path);
        Self { path, paths, state: Mutex::new(state) }
    }

    /// The last set again (at start: files back in line, the instance up).
    pub async fn start(&self) {
        let spec = self.state.lock().await.spec.clone();
        if let Some(spec) = spec {
            match self.apply(spec).await {
                Ok(r) => {
                    if let Some(e) = r.error {
                        warn!("revproxy: {e}");
                    }
                }
                Err(e) => warn!("revproxy: {e}"),
            }
        }
    }

    pub async fn apply(&self, spec: ProxyApply) -> Result<ProxyApplyReply, String> {
        let mut guard = self.state.lock().await;
        let p = self.paths.clone();
        let (reply, spec) = tokio::task::spawn_blocking(move || {
            let r = apply_blocking(&p, &spec);
            (r, spec)
        })
        .await
        .map_err(|e| format!("revproxy apply: {e}"))?;
        // kept when it was refused too: the desired state is the caller's
        // (nginx keeps the last good files), and the next start tries again
        let st = State { spec: Some(spec) };
        let mut reply = reply;
        if let Err(e) = save(&self.path, &st) {
            let msg = format!("{}: {e}", self.path.display());
            reply.error = Some(reply.error.map_or(msg.clone(), |old| format!("{old}; {msg}")));
        }
        *guard = st;
        let r = &reply;
        if !r.changed.is_empty() || r.started || r.reloaded || r.stopped || r.error.is_some() {
            info!(changed = r.changed.len(), started = r.started, reloaded = r.reloaded, stopped = r.stopped,
                  without_certificate = r.without_certificate.len(), error = ?r.error, "revproxy applied");
        }
        Ok(reply)
    }

    pub async fn check(&self, spec: ProxyApply) -> ProxyCheckReply {
        let p = self.paths.clone();
        tokio::task::spawn_blocking(move || {
            let no_cert = without_certificate(&p, &spec);
            ProxyCheckReply { errors: check(&p, &spec, &no_cert) }
        })
        .await
        .unwrap_or_else(|e| ProxyCheckReply { errors: vec![format!("revproxy check: {e}")] })
    }

    pub async fn status(&self) -> ProxyStatusReply {
        let p = self.paths.clone();
        let state = tokio::task::spawn_blocking(move || unit_state(&p)).await.unwrap_or_default();
        ProxyStatusReply { active: state == "active", state }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use madmind_api::revproxy::{ProxyRule, ProxyRuleAction, ProxyScheme, ProxyUser};

    const H1: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const A1: &str = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";

    fn host() -> ProxyHost {
        ProxyHost {
            id: H1.into(),
            domains: vec!["app.example.com".into(), "www.example.com".into()],
            scheme: ProxyScheme::Http,
            forward_host: "10.0.0.5".into(),
            forward_port: 8080,
            access_list: None,
            certificate: false,
            force_https: false,
            http2: true,
            block_exploits: true,
            caching: false,
            websockets: false,
            custom: String::new(),
        }
    }

    fn acl() -> ProxyAccessList {
        ProxyAccessList {
            id: A1.into(),
            name: "office".into(),
            satisfy_any: true,
            pass_auth: true,
            users: vec![ProxyUser { username: "ann".into(), hash: "$2b$12$abc".into() }],
            rules: vec![
                ProxyRule { action: ProxyRuleAction::Allow, subject: "10.0.0.0/8".into() },
                ProxyRule { action: ProxyRuleAction::Deny, subject: "10.9.0.1".into() },
            ],
        }
    }

    fn spec() -> ProxyApply {
        ProxyApply { running: true, hosts: vec![host()], access_lists: vec![] }
    }

    #[test]
    fn rendering() {
        let p = Paths::default();
        let root = Path::new("/etc/nginx-revproxy");
        let conf = nginx_conf(&p, root, &p.pid);
        for l in [
            "pid /run/nginx-revproxy.pid;",
            "error_log /var/log/nginx-revproxy/error.log;",
            "client_body_temp_path /var/lib/nginx-revproxy/body;",
            "include /etc/nginx-revproxy/sites/*.conf;",
        ] {
            assert!(conf.contains(l), "{l:?} missing in\n{conf}");
        }

        let mut h = host();
        h.websockets = true;
        h.custom = "client_max_body_size 50m;".into();
        let v = host_vhost(&p, root, &h, None, false);
        for l in [
            "server_name app.example.com www.example.com;",
            "access_log /var/log/nginx-revproxy/madmin-proxy-0f8fad5b-d9cb-469f-a165-70867728950e.access.log;",
            "root /var/www/madmin-acme;",
            "return 444;",
            "proxy_set_header Connection \"upgrade\";",
            "proxy_pass http://10.0.0.5:8080;",
            "client_max_body_size 50m;",
        ] {
            assert!(v.contains(l), "{l:?} missing in\n{v}");
        }
        assert!(!v.contains("443"));

        // TLS: :80 redirects, :443 proxies with the lineage's files
        h.force_https = true;
        h.forward_host = "fd00::5".into();
        h.scheme = ProxyScheme::Https;
        let a = acl();
        let v = host_vhost(&p, root, &h, Some(&a), true);
        assert!(v.contains("return 301 https://$host$request_uri;"), "{v}");
        assert!(v.contains("listen 443 ssl;") && v.contains("http2 on;"), "{v}");
        assert!(
            v.contains(
                "ssl_certificate /etc/letsencrypt/live/madmin-0f8fad5b-d9cb-469f-a165-70867728950e/fullchain.pem;"
            ),
            "{v}"
        );
        assert!(v.contains("proxy_pass https://[fd00::5]:8080;"), "{v}");
        assert!(v.contains("include /etc/nginx-revproxy/snippets/acl-1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed.conf;"));
        assert!(v.contains("proxy_pass_header Authorization;"));
        assert_eq!(v.matches("proxy_pass ").count(), 1, "the :80 block redirects only");

        let s = acl_snippet(root, &a);
        for l in [
            "auth_basic \"Restricted - office\";",
            "auth_basic_user_file /etc/nginx-revproxy/htpasswd/1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed;",
            "allow 10.0.0.0/8;\ndeny 10.9.0.1;\ndeny all;\n",
            "satisfy any;",
        ] {
            assert!(s.contains(l), "{l:?} missing in\n{s}");
        }
        assert_eq!(htpasswd(&a), "ann:$2b$12$abc\n");
    }

    #[test]
    fn errors_of_nginx() {
        let text = "2026/12/08 10:16:39 [emerg] 32818#32818: host not found in upstream \"x.invalid\" in /c/sites/a.conf:1\n\
                    nginx: configuration file /c/nginx.conf test failed\n";
        assert_eq!(nginx_errors(text), vec!["host not found in upstream \"x.invalid\" in /c/sites/a.conf:1"]);
        assert_eq!(
            nginx_errors("nginx: [emerg] unknown directive \"foo\" in /c/x:3"),
            vec!["unknown directive \"foo\" in /c/x:3"]
        );
        assert_eq!(nginx_errors("something else\nlast"), vec!["last"]);
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        path
    }

    /// Fakes: systemctl keeps the unit state in a file and logs its verbs (a
    /// reload fails while `fail-reload` exists); nginx -t refuses a set with
    /// "BAD" in a site, naming the file.
    fn paths(dir: &Path) -> Paths {
        let d = dir.display();
        let systemctl = script(
            dir,
            "systemctl",
            &format!(
                "[ \"$1\" = is-active ] || echo \"$1\" >> {d}/calls\ncase $1 in\n is-active) [ -e {d}/up ] && echo active && exit 0; echo inactive; exit 3;;\n start|restart) touch {d}/up;;\n stop) rm -f {d}/up;;\n reload) [ -e {d}/fail-reload ] && echo 'reload failed' >&2 && exit 1;;\nesac\nexit 0\n"
            ),
        );
        // args: -t -q -c <conf>
        let nginx = script(
            dir,
            "nginx",
            "root=$(dirname \"$4\")\necho \"$4\" >> \"$root/../../checked\"\nf=$(grep -l BAD \"$root\"/sites/* 2>/dev/null | head -1)\n\
             if [ -n \"$f\" ]; then echo \"2026/01/01 00:00:00 [emerg] 1#1: unknown directive \\\"BAD\\\" in $f:9\" >&2; \
             echo \"nginx: configuration file $4 test failed\" >&2; exit 1; fi\nexit 0\n",
        );
        Paths {
            etc: dir.join("etc"),
            log: dir.join("log"),
            temp: dir.join("lib"),
            pid: dir.join("nginx.pid"),
            live: dir.join("live"),
            acme: dir.join("acme"),
            nginx,
            systemctl,
            runner: vec![],
        }
    }

    fn calls(dir: &Path) -> Vec<String> {
        let c = std::fs::read_to_string(dir.join("calls")).unwrap_or_default();
        let _ = std::fs::remove_file(dir.join("calls"));
        c.lines().map(String::from).collect()
    }

    #[test]
    fn nginx_follows_the_set() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = paths(dir.path());
        let mut s = spec();
        let site = p.etc.join(format!("sites/{PROXY_PREFIX}{H1}.conf"));

        let r = apply_blocking(&p, &s);
        assert!(r.error.is_none() && r.started && r.changed.len() == 3, "{r:?}");
        assert_eq!(calls(dir.path()), vec!["start"]);
        let mode = std::fs::metadata(&site).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o644);
        assert!(std::fs::read_to_string(p.etc.join("nginx.conf")).unwrap_or_default().contains("Written by madmind"));
        // the check ran on a copy, removed afterwards
        let checked = std::fs::read_to_string(dir.path().join("checked")).unwrap_or_default();
        assert!(checked.contains("/etc/.check-"), "{checked}");
        assert!(
            !std::fs::read_dir(&p.etc)
                .map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().starts_with(".check")))
                .unwrap_or(true)
        );

        // the same: nothing written, no reload
        let r = apply_blocking(&p, &s);
        assert!(r.changed.is_empty() && !r.reloaded, "{r:?}");
        assert!(calls(dir.path()).is_empty());

        // an access list: snippet, htpasswd, the vhost; reload
        s.access_lists.push(acl());
        s.hosts[0].access_list = Some(A1.into());
        let r = apply_blocking(&p, &s);
        assert!(r.reloaded && r.changed.len() == 3, "{r:?}");
        assert_eq!(calls(dir.path()), vec!["reload"]);
        assert_eq!(
            std::fs::read_to_string(p.etc.join(format!("htpasswd/{A1}"))).unwrap_or_default(),
            "ann:$2b$12$abc\n"
        );

        // refused by nginx -t: nothing installed, nginx untouched, the real file named
        let before = std::fs::read_to_string(&site).unwrap_or_default();
        s.hosts[0].custom = "add_header BAD x;".into();
        let r = apply_blocking(&p, &s);
        let err = r.error.clone().unwrap_or_default();
        assert!(err.contains(&format!("unknown directive \"BAD\" in {}:9", site.display())), "{err}");
        assert_eq!(std::fs::read_to_string(&site).unwrap_or_default(), before);
        assert!(calls(dir.path()).is_empty());
        s.hosts[0].custom.clear();

        // a certificate whose files are missing: HTTP only, reported
        s.hosts[0].certificate = true;
        let r = apply_blocking(&p, &s);
        assert_eq!(r.without_certificate, vec![H1.to_string()]);
        assert!(r.changed.is_empty(), "{r:?}");
        // a restored one first, then certbot's own in its place
        let restored = p.etc.join("certs").join(H1);
        let lineage = p.live.join(format!("madmin-{H1}"));
        for dir in [&restored, &lineage] {
            std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("{e}"));
            for f in ["fullchain.pem", "privkey.pem"] {
                std::fs::write(dir.join(f), "x").unwrap_or_else(|e| panic!("{e}"));
            }
            let r = apply_blocking(&p, &s);
            assert!(r.without_certificate.is_empty() && r.reloaded, "{r:?}");
            let site = std::fs::read_to_string(&site).unwrap_or_default();
            assert!(site.contains("listen 443 ssl;"));
            assert!(site.contains(&format!("ssl_certificate {}/fullchain.pem;", dir.display())), "{site}");
        }
        assert!(!restored.exists());
        let _ = calls(dir.path());

        // nginx refuses the reload: the previous files back
        std::fs::write(dir.path().join("fail-reload"), "").unwrap_or_else(|e| panic!("{e}"));
        let before = std::fs::read_to_string(&site).unwrap_or_default();
        s.hosts[0].forward_port = 9090;
        let r = apply_blocking(&p, &s);
        assert!(r.error.as_deref().is_some_and(|e| e.contains("previous configuration restored")), "{r:?}");
        assert_eq!(std::fs::read_to_string(&site).unwrap_or_default(), before);
        assert_eq!(calls(dir.path()), vec!["reload"]);
        let _ = std::fs::remove_file(dir.path().join("fail-reload"));

        // host and list gone: their files removed; then stopped
        s.hosts.clear();
        s.access_lists.clear();
        let r = apply_blocking(&p, &s);
        assert!(r.reloaded && !site.exists() && !p.etc.join(format!("htpasswd/{A1}")).exists(), "{r:?}");
        assert!(p.etc.join(format!("sites/{ACME_FILE}")).exists());
        s.running = false;
        let r = apply_blocking(&p, &s);
        assert!(r.stopped, "{r:?}");
        assert_eq!(calls(dir.path()), vec!["reload", "stop"]);
    }
}
