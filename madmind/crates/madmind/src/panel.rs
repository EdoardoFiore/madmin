//! The panel's own nginx (`panel`): port, public downloads, certificate.
//!
//! Runs in a transient unit (`madmind panel-task`). Every change is checked
//! with `nginx -t` and reloaded; when either fails every file is put back.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::panel::{PanelReply, PanelTask};
use tracing::info;

use crate::{sysutil, transient};

const TIMEOUT: Duration = Duration::from_secs(90);
const CMD_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn run(task: PanelTask) -> Result<PanelReply, String> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.lock().await;
    let what = format!("{task:?}");
    let reply: PanelReply = tokio::task::spawn_blocking(move || {
        // nginx -t resolves names, opens its sockets and gives its temp
        // directories to the worker user
        let props = [
            "ProtectSystem=yes",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_NET_BIND_SERVICE",
        ];
        transient::run_self("panel-task", &task, &props, TIMEOUT)
    })
    .await
    .map_err(|e| format!("panel: {e}"))??;
    if reply.changed {
        info!("panel nginx changed: {what}");
    }
    Ok(reply)
}

/// The `panel-task` command, inside the transient unit.
pub fn command() -> Result<String, String> {
    let task: PanelTask = transient::read_task()?;
    task.check()?;
    let reply = Panel::default().perform(&task)?;
    serde_json::to_string(&reply).map_err(|e| e.to_string())
}

/// The files and commands: the system's, or a directory and fakes in the tests.
struct Panel {
    nginx_dir: PathBuf,
    ssl_dir: PathBuf,
    nginx: PathBuf,
    systemctl: PathBuf,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            nginx_dir: "/etc/nginx".into(),
            ssl_dir: "/etc/madmin/ssl".into(),
            nginx: "/usr/sbin/nginx".into(),
            systemctl: "/usr/bin/systemctl".into(),
        }
    }
}

/// What a file was before the change.
enum Before {
    Missing,
    File(Vec<u8>, u32),
    Link(PathBuf),
}

fn before(path: &Path) -> Result<Before, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let err = |e: io::Error| format!("{}: {e}", path.display());
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Before::Missing),
        Err(e) => Err(err(e)),
        Ok(m) if m.is_symlink() => std::fs::read_link(path).map(Before::Link).map_err(err),
        Ok(m) => Ok(Before::File(std::fs::read(path).map_err(err)?, m.permissions().mode() & 0o777)),
    }
}

/// The value of `name value;` on a line, if the line is that directive.
fn directive<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let rest = line.trim().strip_prefix(name)?;
    rest.starts_with([' ', '\t']).then(|| rest.trim().strip_suffix(';')).flatten().map(str::trim)
}

/// Every line through `f`: a new value for the directive, or None to keep it.
fn rewrite(conf: &str, f: impl Fn(&str) -> Option<String>) -> String {
    let mut out: String = conf
        .lines()
        .map(|l| match f(l) {
            Some(new) => format!("{}{new}\n", &l[..l.len() - l.trim_start().len()]),
            None => format!("{l}\n"),
        })
        .collect();
    if !conf.ends_with('\n') {
        out.pop();
    }
    out
}

impl Panel {
    fn conf(&self) -> PathBuf {
        self.nginx_dir.join("sites-available/madmin.conf")
    }
    fn public(&self) -> PathBuf {
        self.nginx_dir.join("sites-available/madmin-public.conf")
    }
    fn public_enabled(&self) -> PathBuf {
        self.nginx_dir.join("sites-enabled/madmin-public.conf")
    }
    fn crt(&self) -> PathBuf {
        self.ssl_dir.join("server.crt")
    }
    fn key(&self) -> PathBuf {
        self.ssl_dir.join("server.key")
    }

    fn perform(&self, task: &PanelTask) -> Result<PanelReply, String> {
        let files = [self.conf(), self.public(), self.public_enabled(), self.crt(), self.key()];
        let saved = files.iter().map(|p| before(p)).collect::<Result<Vec<_>, _>>()?;
        let result = self.change(task).and_then(|changed| {
            if changed {
                self.reload()?;
            }
            Ok(PanelReply { changed })
        });
        if result.is_err() {
            for (path, old) in files.iter().zip(&saved) {
                if let Err(e) = restore(path, old) {
                    eprintln!("madmind: {} not put back: {e}", path.display());
                }
            }
        }
        result
    }

    fn change(&self, task: &PanelTask) -> Result<bool, String> {
        match task {
            PanelTask::Setup {} => self.setup(),
            PanelTask::Port { port } => self.port(*port),
            PanelTask::Public { port } => self.public_downloads(*port),
            PanelTask::Certificate { certificate, key } => {
                let a = write(&self.key(), key.as_bytes(), 0o600)?;
                let b = write(&self.crt(), certificate.as_bytes(), 0o644)?;
                let c = self.point_to_certificate()?;
                Ok(a || b || c)
            }
        }
    }

    fn read_conf(&self) -> Result<String, String> {
        std::fs::read_to_string(self.conf()).map_err(|e| format!("{}: {e}", self.conf().display()))
    }

    /// The certificate nginx uses, copied where only root writes.
    fn setup(&self) -> Result<bool, String> {
        let conf = self.read_conf()?;
        for (name, to, mode) in [("ssl_certificate", self.crt(), 0o644), ("ssl_certificate_key", self.key(), 0o600)] {
            let Some(from) = conf.lines().find_map(|l| directive(l, name)) else {
                return Err(format!("{}: no {name}", self.conf().display()));
            };
            if Path::new(from) != to {
                let content = std::fs::read(from).map_err(|e| format!("{from}: {e}"))?;
                write(&to, &content, mode)?;
            }
        }
        self.point_to_certificate()
    }

    /// Both sites on the certificate of the ssl directory.
    fn point_to_certificate(&self) -> Result<bool, String> {
        let mut changed = false;
        for path in [self.conf(), self.public()] {
            let Ok(conf) = std::fs::read_to_string(&path) else { continue };
            let new = rewrite(&conf, |l| {
                [("ssl_certificate", self.crt()), ("ssl_certificate_key", self.key())]
                    .into_iter()
                    .find(|(name, _)| directive(l, name).is_some())
                    .map(|(name, file)| format!("{name} {};", file.display()))
            });
            if new != conf {
                changed |= write(&path, new.as_bytes(), 0o644)?;
            }
        }
        Ok(changed)
    }

    /// The first `listen <port>[ ssl]` of the panel's site.
    fn port(&self, port: u16) -> Result<bool, String> {
        let conf = self.read_conf()?;
        let found = conf.lines().position(|l| {
            directive(l, "listen")
                .is_some_and(|v| v.strip_suffix("ssl").unwrap_or(v).trim().bytes().all(|b| b.is_ascii_digit()))
        });
        let Some(at) = found else { return Err("no listen directive in the panel's site".into()) };
        let line = std::cell::Cell::new(0usize);
        let new = rewrite(&conf, |l| {
            let n = line.get();
            line.set(n + 1);
            let ssl = if n == at { directive(l, "listen")?.ends_with("ssl") } else { return None };
            Some(format!("listen {port}{};", if ssl { " ssl" } else { "" }))
        });
        if new == conf { Ok(false) } else { write(&self.conf(), new.as_bytes(), 0o644) }
    }

    fn public_downloads(&self, port: Option<u16>) -> Result<bool, String> {
        let (path, link) = (self.public(), self.public_enabled());
        let Some(port) = port else {
            let there = path.exists() || link.is_symlink();
            for p in [&link, &path] {
                sysutil::remove(p);
            }
            return Ok(there);
        };
        // an install older than the snippet has none: nginx would refuse it
        let headers = self.nginx_dir.join("snippets/madmin-security-headers.conf");
        let headers = if headers.exists() { format!("    include {};\n", headers.display()) } else { String::new() };
        let site = format!(
            "# Written by madmind (MADMIN): any change here is overwritten\n\
             server {{\n    listen {port} ssl;\n    server_name _;\n\n\
             \x20   ssl_certificate {};\n    ssl_certificate_key {};\n\
             \x20   ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n\
             \x20   server_tokens off;\n{headers}\n\
             \x20   location / {{ return 403; }}\n\n\
             \x20   # Module downloads (magic token): the landing page, its file and QR\n\
             \x20   location ~* ^/api/modules/[a-z0-9_-]+/download(/|$) {{\n\
             \x20       proxy_pass http://127.0.0.1:8000;\n        proxy_http_version 1.1;\n\
             \x20       proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n\
             \x20       proxy_set_header X-Forwarded-Proto $scheme;\n    }}\n}}\n",
            self.crt().display(),
            self.key().display(),
        );
        let mut changed = write(&path, site.as_bytes(), 0o644)?;
        if std::fs::read_link(&link).ok().as_deref() != Some(path.as_path()) {
            sysutil::remove(&link);
            std::os::unix::fs::symlink(&path, &link).map_err(|e| format!("{}: {e}", link.display()))?;
            changed = true;
        }
        Ok(changed)
    }

    fn reload(&self) -> Result<(), String> {
        for (bin, args) in [(&self.nginx, &["-t", "-q"][..]), (&self.systemctl, &["reload", "nginx.service"][..])] {
            let out = sysutil::run(bin, args, CMD_TIMEOUT)?;
            if !out.success {
                return Err(format!("nginx: {}", if out.stderr.is_empty() { "refused" } else { &out.stderr }));
            }
        }
        Ok(())
    }
}

fn write(path: &Path, content: &[u8], mode: u32) -> Result<bool, String> {
    sysutil::write_file(path, content, mode).map_err(|e| format!("{}: {e}", path.display()))
}

fn restore(path: &Path, old: &Before) -> io::Result<()> {
    match old {
        Before::Missing => {
            sysutil::remove(path);
            Ok(())
        }
        Before::File(content, mode) => sysutil::write_file(path, content, *mode).map(|_| ()),
        Before::Link(to) => {
            if std::fs::read_link(path).ok().as_ref() == Some(to) {
                return Ok(());
            }
            sysutil::remove(path);
            std::os::unix::fs::symlink(to, path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const CONF: &str = "limit_req_zone $x zone=a:1m rate=1r/m;\n\nserver {\n    listen 7443 ssl;\n    server_name _;\n\n\
                        \x20   ssl_certificate OLD/server.crt;\n    ssl_certificate_key OLD/server.key;\n}\n";

    fn script(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
    }

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap_or_default()
    }

    /// nginx refuses port 666; a reload is noted.
    fn panel(dir: &Path) -> Panel {
        let p = Panel {
            nginx_dir: dir.join("nginx"),
            ssl_dir: dir.join("ssl"),
            nginx: dir.join("nginx.sh"),
            systemctl: dir.join("systemctl.sh"),
        };
        for d in ["nginx/sites-available", "nginx/sites-enabled", "old"] {
            std::fs::create_dir_all(dir.join(d)).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(p.conf(), CONF.replace("OLD", &dir.join("old").display().to_string()))
            .unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("old/server.crt"), "CRT").unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("old/server.key"), "KEY").unwrap_or_else(|e| panic!("{e}"));
        let sites = p.nginx_dir.join("sites-available");
        script(
            &p.nginx,
            &format!("! grep -q 'listen 666' {}/*.conf || {{ echo 'bad port' >&2; exit 1; }}", sites.display()),
        );
        script(&p.systemctl, &format!("echo \"$@\" >> {}/reloads", dir.display()));
        p
    }

    fn reloads(dir: &Path) -> usize {
        read(&dir.join("reloads")).lines().count()
    }

    #[test]
    fn port_setup_certificate() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = panel(dir.path());
        let done = |t: PanelTask| p.perform(&t).map(|r| r.changed);
        assert_eq!(done(PanelTask::Port { port: 7443 }), Ok(false));
        assert_eq!(done(PanelTask::Port { port: 8443 }), Ok(true));
        assert!(read(&p.conf()).contains("\n    listen 8443 ssl;\n    server_name _;\n"));
        // refused: as before
        let was = read(&p.conf());
        assert!(done(PanelTask::Port { port: 666 }).is_err_and(|e| e.contains("bad port")));
        assert_eq!(read(&p.conf()), was);
        assert_eq!(reloads(dir.path()), 1);

        // the certificate moves once
        assert_eq!(done(PanelTask::Setup {}), Ok(true));
        assert_eq!(done(PanelTask::Setup {}), Ok(false));
        assert_eq!((read(&p.crt()).as_str(), read(&p.key()).as_str()), ("CRT", "KEY"));
        let conf = read(&p.conf());
        assert!(conf.contains(&format!("ssl_certificate {};", p.crt().display())), "{conf}");
        assert!(conf.contains(&format!("ssl_certificate_key {};", p.key().display())), "{conf}");
        assert!(!conf.contains("/old/"));

        let new = PanelTask::Certificate { certificate: "CRT2".into(), key: "KEY2".into() };
        assert_eq!(done(new.clone()), Ok(true));
        assert_eq!(read(&p.key()), "KEY2");
        let mode = std::fs::metadata(p.key()).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o600);
        assert_eq!(done(new), Ok(false));
        // nginx does not take the certificate: the old pair is back
        script(&p.nginx, "exit 1");
        assert!(done(PanelTask::Certificate { certificate: "CRT3".into(), key: "KEY3".into() }).is_err());
        assert_eq!((read(&p.crt()).as_str(), read(&p.key()).as_str()), ("CRT2", "KEY2"));
    }

    #[test]
    fn public_site() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let p = panel(dir.path());
        let done = |port| p.perform(&PanelTask::Public { port }).map(|r| r.changed);
        assert_eq!(done(None), Ok(false));
        // refused: nothing left
        assert!(done(Some(666)).is_err());
        assert!(!p.public().exists() && !p.public_enabled().is_symlink());
        assert_eq!(done(Some(9443)), Ok(true));
        assert_eq!(done(Some(9443)), Ok(false));
        let site = read(&p.public_enabled());
        assert!(site.contains("    listen 9443 ssl;\n") && site.contains("    location / { return 403; }\n"), "{site}");
        assert!(!site.contains("include"), "{site}");
        assert!(done(Some(666)).is_err());
        assert_eq!(read(&p.public_enabled()), site);
        assert_eq!(done(None), Ok(true));
        assert!(!p.public().exists() && !p.public_enabled().is_symlink());
    }
}
