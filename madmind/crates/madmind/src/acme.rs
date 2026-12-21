//! Certificates of the proxy hosts (`proxy_certificate`, `proxy_certificates`)
//! and what else holds ports 80 and 443 (`proxy_preflight`).
//!
//! certbot, `nginx -T` and `ss` each run in a transient unit: certbot needs
//! the network and writes under /etc/letsencrypt, `ss` looks into every
//! process. The lineage of a host is `madmin-<host id>`, never a path given
//! by the caller.

use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::revproxy::{
    ProxyCertificate, ProxyCertificateReply, ProxyCertificatesReply, ProxyHostCertificate, ProxyListener,
    ProxyPreflightReply, valid_id,
};
use tracing::{info, warn};

use crate::sysutil::{self, Output};
use crate::transient;

const CERTBOT_TIMEOUT: Duration = Duration::from_secs(180);
const CMD_TIMEOUT: Duration = Duration::from_secs(20);
const PREFIX: &str = "madmin-";

/// The real system, or a directory and fakes in the tests.
pub struct Acme {
    live: PathBuf,
    /// Certificates restored from a backup.
    certs: PathBuf,
    webroot: PathBuf,
    certbot: PathBuf,
    /// Commands in a transient unit (not in the tests).
    sandbox: bool,
}

impl Default for Acme {
    fn default() -> Self {
        Self {
            live: "/etc/letsencrypt/live".into(),
            certs: crate::revproxy::CERTS_DIR.into(),
            webroot: "/var/www/madmin-acme".into(),
            certbot: "/usr/bin/certbot".into(),
            sandbox: true,
        }
    }
}

/// The last words of a command that failed.
fn why(out: &Output) -> String {
    let text = if out.stderr.is_empty() { &out.stdout } else { &out.stderr };
    let skip = text.chars().count().saturating_sub(2000);
    let text: String = text.chars().skip(skip).collect();
    if text.is_empty() { "failed".into() } else { text }
}

/// `notAfter` of the first certificate of a PEM file, unix time.
pub fn not_after(path: &Path) -> Option<i64> {
    end_of(&std::fs::read(path).ok()?)
}

pub fn end_of(pem: &[u8]) -> Option<i64> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    Some(block.parse_x509().ok()?.validity().not_after.timestamp())
}

impl Acme {
    fn certbot(&self, args: &[&str]) -> Result<Output, String> {
        if !self.sandbox {
            return sysutil::run(&self.certbot, args, CERTBOT_TIMEOUT);
        }
        let props = [
            "ProtectSystem=strict",
            "ReadWritePaths=/etc/letsencrypt /var/lib/letsencrypt /var/log/letsencrypt /var/www/madmin-acme",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER",
        ];
        let bin = self.certbot.to_str().ok_or("certbot: not UTF-8")?;
        transient::run(&props, &[&[bin], args].concat(), None, CERTBOT_TIMEOUT)
    }

    fn perform(&self, task: &ProxyCertificate) -> Result<ProxyCertificateReply, String> {
        if !self.certbot.exists() {
            return Err("certbot is not installed".into());
        }
        match task {
            ProxyCertificate::Issue { host, domains } => {
                let name = format!("{PREFIX}{host}");
                let webroot = self.webroot.to_str().ok_or("webroot: not UTF-8")?;
                let mut args = vec![
                    "certonly",
                    "--webroot",
                    "-w",
                    webroot,
                    "--cert-name",
                    &name,
                    "--non-interactive",
                    "--agree-tos",
                    "--expand",
                    "--keep-until-expiring",
                    "--register-unsafely-without-email",
                ];
                for d in domains {
                    args.extend(["-d", d]);
                }
                let out = self.certbot(&args)?;
                if !out.success {
                    return Err(why(&out));
                }
                let dir = self.live.join(&name);
                if !(dir.join("fullchain.pem").exists() && dir.join("privkey.pem").exists()) {
                    return Err(format!("certbot ended well but left no certificate in {}", dir.display()));
                }
                info!("certificate {name} issued for {}", domains.join(" "));
                Ok(ProxyCertificateReply { expires_at: not_after(&dir.join("fullchain.pem")), warning: None })
            }
            ProxyCertificate::Revoke { host } => {
                let name = format!("{PREFIX}{host}");
                let live = self.live.join(&name).join("fullchain.pem");
                let restored = self.certs.join(host);
                let cert = if live.exists() { live.clone() } else { restored.join("fullchain.pem") };
                if !cert.exists() {
                    return Ok(ProxyCertificateReply::default());
                }
                let path = cert.to_str().ok_or("certificate: not UTF-8")?;
                let key = cert.with_file_name("privkey.pem");
                let mut revoke = vec![
                    "revoke",
                    "--non-interactive",
                    "--no-delete-after-revoke",
                    "--cert-path",
                    path,
                    "--reason",
                    "cessationofoperation",
                ];
                if !live.exists() {
                    // another machine's account asked for it: its own key says
                    // it may be revoked
                    revoke.extend(["--key-path", key.to_str().ok_or("certificate: not UTF-8")?]);
                }
                // an expired certificate cannot be revoked: its lineage goes
                // all the same, or certbot would keep renewing it
                let mut reply = ProxyCertificateReply::default();
                match self.certbot(&revoke) {
                    Ok(o) if o.success => {}
                    Ok(o) => reply.warning = Some(why(&o)),
                    Err(e) => reply.warning = Some(e),
                }
                if live.exists() {
                    let out = self.certbot(&["delete", "--non-interactive", "--cert-name", &name])?;
                    if !out.success {
                        return Err(why(&out));
                    }
                }
                sysutil::remove(&restored);
                match &reply.warning {
                    Some(w) => warn!("certificate {name} deleted but not revoked: {w}"),
                    None => info!("certificate {name} revoked and deleted"),
                }
                Ok(reply)
            }
        }
    }

    fn list(&self) -> ProxyCertificatesReply {
        let mut certificates: Vec<_> = std::fs::read_dir(&self.live)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let host = name.strip_prefix(PREFIX).filter(|h| valid_id(h))?.to_string();
                let expires_at = not_after(&e.path().join("fullchain.pem"))?;
                Some(ProxyHostCertificate { host, expires_at, renewed: true })
            })
            .collect();
        for (host, expires_at) in crate::files::restored(&self.certs) {
            if !certificates.iter().any(|c| c.host == host) {
                certificates.push(ProxyHostCertificate { host, expires_at, renewed: false });
            }
        }
        certificates.sort_by(|a, b| a.host.cmp(&b.host));
        ProxyCertificatesReply { certificates }
    }
}

pub async fn certificate(task: ProxyCertificate) -> Result<ProxyCertificateReply, String> {
    // certbot takes one run at a time
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.lock().await;
    tokio::task::spawn_blocking(move || Acme::default().perform(&task)).await.map_err(|e| format!("certbot: {e}"))?
}

pub async fn certificates() -> Result<ProxyCertificatesReply, String> {
    tokio::task::spawn_blocking(|| Acme::default().list()).await.map_err(|e| format!("certificates: {e}"))
}

// --- Ports 80 and 443 ----------------------------------------------------------------

const PORTS: [u16; 2] = [80, 443];

/// The `listen` directives on those ports in the output of `nginx -T`, with
/// the file they are in.
fn nginx_listeners(dump: &str) -> Vec<ProxyListener> {
    let mut out: Vec<ProxyListener> = Vec::new();
    let mut file = "";
    for line in dump.lines().map(str::trim) {
        if let Some(f) = line.strip_prefix("# configuration file ") {
            file = f.trim_end_matches(':');
            continue;
        }
        // a whole server block may be on one line
        for directive in line.split('#').next().unwrap_or("").split(['{', ';', '}']).map(str::trim) {
            let Some(value) = directive.strip_prefix("listen").filter(|r| r.starts_with([' ', '\t'])) else { continue };
            let address = value.trim().split([' ', '\t']).next().unwrap_or("");
            let port = address.rsplit(':').next().unwrap_or("").parse::<u16>();
            let found =
                port.ok().filter(|p| PORTS.contains(p)).map(|port| ProxyListener { port, by: file.to_string() });
            if let Some(l) = found
                && !out.contains(&l)
            {
                out.push(l);
            }
        }
    }
    out
}

/// Who listens on those ports in the output of `ss -ltnpH`; `own` tells the
/// processes of the instance.
fn process_listeners(text: &str, own: impl Fn(u32) -> bool) -> Vec<ProxyListener> {
    let mut out: Vec<ProxyListener> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(port) = fields.get(3).and_then(|a| a.rsplit(':').next()).and_then(|p| p.parse::<u16>().ok()) else {
            continue;
        };
        if !PORTS.contains(&port) {
            continue;
        }
        let users = fields.get(5..).unwrap_or_default().join(" ");
        let pids: Vec<u32> = users
            .split("pid=")
            .skip(1)
            .filter_map(|r| r.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
            .collect();
        if !pids.is_empty() && pids.iter().all(|p| own(*p)) {
            continue;
        }
        let l = ProxyListener { port, by: users };
        if !out.contains(&l) {
            out.push(l);
        }
    }
    out
}

fn of_the_instance(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).is_ok_and(|c| c.contains("/nginx-revproxy.service"))
}

pub async fn preflight() -> Result<ProxyPreflightReply, String> {
    tokio::task::spawn_blocking(|| {
        let nginx = [
            "ProtectSystem=yes",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_NET_BIND_SERVICE",
        ];
        let ss = [
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
            "CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
        ];
        // a configuration nginx cannot read is not a conflict
        let dump = transient::run(&nginx, &["/usr/sbin/nginx", "-T"], None, CMD_TIMEOUT)?;
        let list = transient::run(&ss, &["/usr/bin/ss", "-ltnpH"], None, CMD_TIMEOUT)?;
        if !list.success {
            warn!("ss: {}", why(&list));
        }
        Ok(ProxyPreflightReply {
            nginx: if dump.success { nginx_listeners(&dump.stdout) } else { Vec::new() },
            processes: process_listeners(&list.stdout, of_the_instance),
        })
    })
    .await
    .map_err(|e| format!("preflight: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";

    #[test]
    fn issue_list_revoke() {
        let t = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let d = t.path();
        let a = Acme {
            live: d.join("live"),
            certs: d.join("certs"),
            webroot: d.join("web"),
            certbot: d.join("certbot"),
            sandbox: false,
        };
        let issue = ProxyCertificate::Issue { host: ID.into(), domains: vec!["a.lab".into(), "b.lab".into()] };
        assert_eq!(a.perform(&issue), Err("certbot is not installed".into()));
        let key = rcgen::generate_simple_self_signed(["a.lab".to_string()]).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d.join("crt"), key.cert.pem()).unwrap_or_else(|e| panic!("{e}"));
        let script = format!(
            "#!/bin/sh\necho \"$@\" >> {d}/calls\ncase $1 in\n\
             certonly) mkdir -p {d}/live/madmin-{ID}; cd {d}/live/madmin-{ID}; cp {d}/crt fullchain.pem; touch privkey.pem;;\n\
             revoke) echo 'certificate expired' >&2; exit 1;;\ndelete) rm -r {d}/live/madmin-{ID};;\nesac\n",
            d = d.display()
        );
        sysutil::write_file(&a.certbot, script.as_bytes(), 0o755).unwrap_or_else(|e| panic!("{e}"));
        let reply = a.perform(&issue).unwrap_or_else(|e| panic!("{e}"));
        assert!(reply.expires_at.is_some_and(|t| t > 1_700_000_000), "{reply:?}");
        let calls = || std::fs::read_to_string(d.join("calls")).unwrap_or_default();
        assert!(calls().contains(&format!("--cert-name madmin-{ID} ")) && calls().contains("-d a.lab -d b.lab\n"));
        // a lineage that is not MADMIN's is not listed
        std::fs::create_dir(d.join("live/example.org")).unwrap_or_else(|e| panic!("{e}"));
        let list = a.list().certificates;
        assert_eq!((list.len(), list[0].host.as_str(), Some(list[0].expires_at)), (1, ID, reply.expires_at));
        // not revoked, deleted all the same
        let revoke = ProxyCertificate::Revoke { host: ID.into() };
        let r = a.perform(&revoke).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.warning.as_deref(), Some("certificate expired"));
        assert!(a.list().certificates.is_empty());
        assert_eq!(a.perform(&revoke), Ok(ProxyCertificateReply::default()));
        // one restored from a backup: listed as nobody's to renew, revoked
        // with its own key, not deleted by certbot
        let dir = d.join("certs").join(ID);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::copy(d.join("crt"), dir.join("fullchain.pem")).unwrap_or_else(|e| panic!("{e}"));
        let list = a.list().certificates;
        assert!(list.len() == 1 && !list[0].renewed, "{list:?}");
        assert!(a.perform(&revoke).is_ok_and(|r| r.warning.is_some()));
        let last = calls().lines().last().unwrap_or_default().to_string();
        assert!(last.starts_with("revoke ") && last.ends_with(&format!("--key-path {}/privkey.pem", dir.display())));
        assert!(!dir.exists());
    }

    #[test]
    fn ports() {
        let dump = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n# configuration file /etc/nginx/a.conf:\n\
                    server {\n    listen 80 default_server;\n    listen [::]:80;\n    listen 7443 ssl;\n\
                    \x20   listen_x 80;\n    listen 10.0.0.1:443 ssl;\n}\n\
                    # configuration file /etc/nginx/b.conf:\nserver { listen 127.0.0.9:80; } # listen 443;\n";
        let by = |port, f: &str| ProxyListener { port, by: f.into() };
        let (a, b) = ("/etc/nginx/a.conf", "/etc/nginx/b.conf");
        assert_eq!(nginx_listeners(dump), [by(80, a), by(443, a), by(80, b)]);
        let ss = "LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=7,fd=5),(\"nginx\",pid=8,fd=5))\n\
                  LISTEN 0 511 [::]:443 [::]:* users:((\"caddy\",pid=9,fd=6))\nLISTEN 0 5 0.0.0.0:22 0.0.0.0:*\n";
        assert_eq!(process_listeners(ss, |p| p < 9), [by(443, "users:((\"caddy\",pid=9,fd=6))")]);
        assert_eq!(process_listeners(ss, |p| p == 7).len(), 2);
    }
}
