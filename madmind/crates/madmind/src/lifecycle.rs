//! A module's activation, takeover and deactivation ([`ModuleTask`]): the
//! units, directories and files around its service.
//!
//! madmind's own sandbox cannot do this work, and is not widened for it:
//! `systemctl disable` rewrites the SysV links under /etc, and a purge empties
//! directories madmind otherwise never writes. The task runs in a transient
//! unit (systemd-run), where this same binary is started as `madmind
//! module-task`: what it touches is fixed below, only the
//! names of the interfaces come from outside, checked twice.

use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::modules::{ManagedModule, ModuleAction, ModuleTask, ModuleTaskReply};
use madmind_api::revproxy::valid_id;
use tracing::{info, warn};

use crate::{sysutil, transient};

/// The whole task (stopping an OpenVPN or wg-quick unit can take a while).
const TASK_TIMEOUT: Duration = Duration::from_secs(280);
const CMD_TIMEOUT: Duration = Duration::from_secs(90);

/// charon's log: IKE at level 2 with the connection's name on each line.
const CHARON_LOG: &str = "\
# Written by madmind (MADMIN)
charon {
    journal {
        default = 1
        ike = 2
        cfg = 2
        net = 1
        ike_name = yes
    }
    syslog {
        default = 1
        ike = 2
        cfg = 2
        ike_name = yes
    }
}

charon-systemd {
    journal {
        default = 1
        ike = 2
        cfg = 2
        ike_name = yes
    }
}
";

const PROXY_UNIT: &str = "\
# Written by madmind (MADMIN): any change here is overwritten
[Unit]
Description=MADMIN reverse proxy (dedicated nginx instance)
Documentation=man:nginx(8)
After=network-online.target remote-fs.target nss-lookup.target
Wants=network-online.target

[Service]
Type=forking
PIDFile=/run/nginx-revproxy.pid
ExecStartPre=/usr/sbin/nginx -t -q -c /etc/nginx-revproxy/nginx.conf
ExecStart=/usr/sbin/nginx -c /etc/nginx-revproxy/nginx.conf
ExecReload=/usr/sbin/nginx -t -q -c /etc/nginx-revproxy/nginx.conf
ExecReload=/usr/sbin/nginx -c /etc/nginx-revproxy/nginx.conf -s reload
ExecStop=-/sbin/start-stop-daemon --quiet --stop --retry QUIT/5 --pidfile /run/nginx-revproxy.pid
TimeoutStopSec=5
KillMode=mixed
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
";

const PROXY_LOGROTATE: &str = "\
# Written by madmind (MADMIN): any change here is overwritten
/var/log/nginx-revproxy/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    sharedscripts
    postrotate
        [ -s /run/nginx-revproxy.pid ] && kill -USR1 \"$(cat /run/nginx-revproxy.pid)\" || true
    endscript
}
";

/// certbot renews on its own timer: the instance then reads the new files.
const PROXY_RENEWED: &str = "\
#!/bin/sh
# Written by madmind (MADMIN): any change here is overwritten
systemctl reload nginx-revproxy.service
";

const PROXY_UNIT_FILE: &str = "etc/systemd/system/nginx-revproxy.service";
const PROXY_LOGROTATE_FILE: &str = "etc/logrotate.d/nginx-revproxy";
const PROXY_RENEWED_FILE: &str = "etc/letsencrypt/renewal-hooks/deploy/madmin-revproxy-reload.sh";

/// Run `task` in a transient unit.
pub async fn run(task: ModuleTask) -> Result<ModuleTaskReply, String> {
    let unit = task.clone();
    let reply =
        tokio::task::spawn_blocking(move || in_unit(&unit)).await.map_err(|e| format!("module task: {e}"))??;
    for d in &reply.done {
        info!("{:?} {:?}: {d}", task.module, task.action);
    }
    for w in &reply.warnings {
        warn!("{:?} {:?}: {w}", task.module, task.action);
    }
    Ok(reply)
}

fn in_unit(task: &ModuleTask) -> Result<ModuleTaskReply, String> {
    // ProtectSystem=yes: /usr and /boot read-only, /etc is what it works on.
    // wg-quick down takes away addresses, routes and its nft table.
    let props = [
        "ProtectSystem=yes",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "NoNewPrivileges=yes",
        "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
        "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_NET_ADMIN",
    ];
    transient::run_self("module-task", task, &props, TASK_TIMEOUT)
}

/// The `module-task` command, inside the transient unit: the reply as JSON.
pub fn command() -> Result<String, String> {
    let task: ModuleTask = transient::read_task()?;
    task.check()?;
    serde_json::to_string(&System::default().perform(&task)).map_err(|e| e.to_string())
}

/// The real system, or a directory and fakes in the tests.
struct System {
    root: PathBuf,
    systemctl: PathBuf,
    ip: PathBuf,
    wg_quick: PathBuf,
    /// Of one command.
    timeout: Duration,
    reply: ModuleTaskReply,
}

impl Default for System {
    fn default() -> Self {
        Self {
            root: "/".into(),
            systemctl: "/usr/bin/systemctl".into(),
            ip: crate::sessions::IP.into(),
            wg_quick: "/usr/bin/wg-quick".into(),
            timeout: CMD_TIMEOUT,
            reply: ModuleTaskReply::default(),
        }
    }
}

impl System {
    fn perform(mut self, task: &ModuleTask) -> ModuleTaskReply {
        use ManagedModule::{Dhcp, Dns, Openvpn, Reverseproxy, Strongswan, Wireguard};
        use ModuleAction::{Migrate, Purge, Setup};
        match (task.module, task.action) {
            // the kernel loads its module with the first link, the directory
            // is the package's, forwarding is MADMIN's own sysctl
            (Wireguard, Setup) | (Dns | Reverseproxy, Migrate) => {}
            (Wireguard, Migrate) => {
                for i in &task.interfaces {
                    self.wg_down(i.as_str(), false);
                }
            }
            (Wireguard, Purge) => {
                self.disable_matching(&["wg-quick@*"]);
                for i in self.wg_links() {
                    self.wg_down(&i, true);
                }
                self.empty("etc/wireguard");
                self.remove("etc/sysctl.d/99-wireguard.conf");
            }
            (Openvpn, Setup) => {
                // openvpn opens its log before anything else and the package
                // does not make the directory
                for d in ["etc/openvpn/server", "etc/openvpn/client", "var/log/openvpn"] {
                    self.mkdir(d);
                }
            }
            (Openvpn, Migrate) => {
                // create_client wrote a second copy inside the instance directory
                for dir in self.entries("etc/openvpn/server", |_| true) {
                    if let Some(name) = dir.file_name().and_then(|n| n.to_str()).map(str::to_owned) {
                        self.remove_at(&dir.join(format!("{name}.conf")));
                    }
                }
                for f in self.entries("var/log/openvpn", |n| n.starts_with("status_") && n.ends_with(".log")) {
                    self.remove_at(&f);
                }
            }
            (Openvpn, Purge) => {
                self.disable_matching(&["openvpn-server@*", "openvpn-client@*", "openvpn@*"]);
                for d in ["etc/openvpn/server", "etc/openvpn/client", "var/log/openvpn"] {
                    self.empty(d);
                }
                let left = self
                    .entries("etc/openvpn", |n| n.ends_with(".conf"))
                    .into_iter()
                    .chain(self.entries("run/openvpn-server", |n| n.starts_with("status-")))
                    .chain(self.entries("run/openvpn-client", |n| n.starts_with("status-")))
                    .chain(self.entries("run/openvpn", |n| n.starts_with("mgmt_") && n.ends_with(".sock")))
                    .collect::<Vec<_>>();
                for f in left {
                    self.remove_at(&f);
                }
                self.remove("etc/sysctl.d/99-openvpn.conf");
            }
            (Strongswan, Setup) => {
                self.put("etc/strongswan.d/charon-systemd.conf", CHARON_LOG, 0o644);
                // the old starter daemon and charon-systemd exclude each other
                self.stop_and_disable("strongswan-starter.service");
                self.unit("enable", "strongswan.service");
                // restarted, not just started: the log settings and the plugins
                self.unit("restart", "strongswan.service");
            }
            (Strongswan, Migrate) => self.swanctl_fragments(),
            (Strongswan, Purge) => {
                // certificates and keys under /etc/swanctl stay
                self.swanctl_fragments();
                self.unit("stop", "strongswan.service");
                self.remove("etc/sysctl.d/99-strongswan.conf");
            }
            // madmind starts named and Kea, from its own last configuration
            (Dns, Setup | Purge) => self.stop_and_disable("named.service"),
            (Dhcp, Setup | Purge) => {
                self.stop_and_disable("isc-dhcp-server.service");
                self.stop_and_disable("kea-dhcp4-server.service");
            }
            (Dhcp, Migrate) => {
                self.stop_and_disable("isc-dhcp-server.service");
                // it may be serving already: only its start at boot goes
                if self.known("kea-dhcp4-server.service") {
                    self.unit("disable", "kea-dhcp4-server.service");
                }
            }
            (Reverseproxy, Setup) => self.proxy_setup(),
            (Reverseproxy, Purge) => self.proxy_purge(),
        }
        self.reply
    }

    /// The dedicated nginx instance: what its configuration (revproxy.rs)
    /// and certbot (acme.rs) need around them. At every start of MADMIN too.
    fn proxy_setup(&mut self) {
        for d in [
            "etc/nginx-revproxy/sites",
            "etc/nginx-revproxy/snippets",
            "etc/nginx-revproxy/htpasswd",
            "var/log/nginx-revproxy",
            "var/lib/nginx-revproxy",
            "var/www/madmin-acme",
            "var/lib/letsencrypt",
            "var/log/letsencrypt",
        ] {
            self.mkdir(d);
        }
        // the files in it are 0644: this keeps the hashes from anyone but
        // root and nginx's workers
        self.restrict("etc/nginx-revproxy/htpasswd", 0o750, "www-data");
        self.put(PROXY_LOGROTATE_FILE, PROXY_LOGROTATE, 0o644);
        self.put(PROXY_RENEWED_FILE, PROXY_RENEWED, 0o755);
        self.proxy_orphans();
        // where versions before 2.35.0 noted a port conflict
        self.remove("etc/madmin/reverseproxy");
        if self.put(PROXY_UNIT_FILE, PROXY_UNIT, 0o644) {
            self.daemon_reload();
        }
        if !self.enabled("nginx-revproxy.service") {
            self.unit("enable", "nginx-revproxy.service");
        }
    }

    /// Lineages that versions before 2.37.0 restored from a backup inside
    /// certbot's directories: without its renewal configuration certbot
    /// neither renews them nor makes one of that name. They go where the
    /// restored certificates are (revproxy.rs).
    fn proxy_orphans(&mut self) {
        for live in self.entries("etc/letsencrypt/live", |n| n.strip_prefix("madmin-").is_some_and(valid_id)) {
            let name = live.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if self.root.join("etc/letsencrypt/renewal").join(format!("{name}.conf")).exists() {
                continue;
            }
            let to = format!("etc/nginx-revproxy/certs/{}", name.trim_start_matches("madmin-"));
            let files: Vec<_> = [("fullchain.pem", 0o644), ("privkey.pem", 0o600)]
                .into_iter()
                .filter_map(|(f, mode)| Some((f, mode, std::fs::read_to_string(live.join(f)).ok()?)))
                .collect();
            if files.len() != 2 {
                continue;
            }
            for (f, mode, content) in &files {
                self.put(&format!("{to}/{f}"), content, *mode);
            }
            if files.iter().all(|(f, _, _)| self.root.join(&to).join(f).is_file()) {
                self.remove_at(&live);
                self.remove(&format!("etc/letsencrypt/archive/{name}"));
            }
        }
    }

    /// Its logs stay (logrotate's policy for them goes), and so do certbot's
    /// certificates.
    fn proxy_purge(&mut self) {
        self.stop_and_disable("nginx-revproxy.service");
        for f in [PROXY_UNIT_FILE, PROXY_LOGROTATE_FILE, PROXY_RENEWED_FILE] {
            self.remove(f);
        }
        self.daemon_reload();
        for d in ["etc/nginx-revproxy", "var/lib/nginx-revproxy", "etc/madmin/reverseproxy"] {
            self.remove(d);
        }
    }

    fn did(&mut self, what: String) {
        self.reply.done.push(what);
    }

    fn warn(&mut self, what: String) {
        self.reply.warnings.push(what);
    }

    // --- Units ---

    fn unit(&mut self, verb: &str, unit: &str) {
        match sysutil::run(&self.systemctl, &[verb, unit], self.timeout) {
            Ok(o) if o.success => self.did(format!("{unit}: {verb}")),
            Ok(o) => self.warn(format!("systemctl {verb} {unit}: {}", o.stderr)),
            Err(e) => self.warn(e),
        }
    }

    fn daemon_reload(&mut self) {
        match sysutil::run(&self.systemctl, &["daemon-reload"], self.timeout) {
            Ok(o) if o.success => {}
            Ok(o) => self.warn(format!("systemctl daemon-reload: {}", o.stderr)),
            Err(e) => self.warn(e),
        }
    }

    fn enabled(&self, unit: &str) -> bool {
        sysutil::run(&self.systemctl, &["is-enabled", unit], self.timeout).is_ok_and(|o| o.success)
    }

    /// Whether systemd has a file for `unit` (a package not installed is
    /// nothing to warn about).
    fn known(&self, unit: &str) -> bool {
        sysutil::run(&self.systemctl, &["show", "-p", "LoadState", "--value", unit], self.timeout)
            .is_ok_and(|o| !matches!(o.stdout.as_str(), "" | "not-found"))
    }

    fn stop_and_disable(&mut self, unit: &str) {
        if self.known(unit) {
            // two commands: a unit that cannot be disabled still stops
            self.unit("stop", unit);
            self.unit("disable", unit);
        }
    }

    /// Every instance of the given templates, loaded or only enabled.
    fn disable_matching(&mut self, patterns: &[&str]) {
        let mut units = std::collections::BTreeSet::new();
        for list in [&["list-units", "--all"][..], &["list-unit-files"][..]] {
            let args = [list, &["--plain", "--no-legend"], patterns].concat();
            match sysutil::run(&self.systemctl, &args, self.timeout) {
                // the template itself (x@.service) is not an instance
                Ok(o) => units.extend(
                    o.stdout
                        .lines()
                        .filter_map(|l| l.split_whitespace().next())
                        .filter(|u| !u.contains("@."))
                        .map(str::to_owned),
                ),
                Err(e) => self.warn(e),
            }
        }
        for u in units {
            self.unit("stop", &u);
            self.unit("disable", &u);
        }
    }

    // --- WireGuard ---

    fn wg_links(&mut self) -> Vec<String> {
        #[derive(serde::Deserialize)]
        struct Link {
            // `ip -j` prints an empty object for a link it filtered out
            ifname: Option<String>,
        }
        let out = match sysutil::run(&self.ip, &["-j", "link", "show", "type", "wireguard"], self.timeout) {
            Ok(o) if o.success => o.stdout,
            Ok(o) => {
                self.warn(format!("ip link: {}", o.stderr));
                return Vec::new();
            }
            Err(e) => {
                self.warn(e);
                return Vec::new();
            }
        };
        if out.is_empty() {
            return Vec::new();
        }
        match serde_json::from_str::<Vec<Link>>(&out) {
            Ok(l) => l.into_iter().filter_map(|l| l.ifname).collect(),
            Err(e) => {
                self.warn(format!("ip link: {e}"));
                Vec::new()
            }
        }
    }

    /// Down through wg-quick when it has its configuration (routes, rules and
    /// nft table go too); `force` then removes a link still there.
    fn wg_down(&mut self, iface: &str, force: bool) {
        let link = self.root.join("sys/class/net").join(iface);
        if self.root.join("etc/wireguard").join(format!("{iface}.conf")).is_file() && link.exists() {
            match sysutil::run(&self.wg_quick, &["down", iface], self.timeout) {
                Ok(o) if o.success => self.did(format!("{iface}: wg-quick down")),
                Ok(o) => self.warn(format!("wg-quick down {iface}: {}", o.stderr)),
                Err(e) => self.warn(e),
            }
        }
        if force && link.exists() {
            match sysutil::run(&self.ip, &["link", "delete", "dev", iface], self.timeout) {
                Ok(o) if o.success => self.did(format!("{iface}: link removed")),
                Ok(o) => self.warn(format!("ip link delete {iface}: {}", o.stderr)),
                Err(e) => self.warn(e),
            }
        }
    }

    // --- Files ---

    fn swanctl_fragments(&mut self) {
        for f in self.entries("etc/swanctl/conf.d", |n| n.starts_with("madmin_") && n.ends_with(".conf")) {
            self.remove_at(&f);
        }
    }

    /// The entries of a directory whose name satisfies `keep`; none when it
    /// is not there.
    fn entries(&mut self, dir: &str, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
        let dir = self.root.join(dir);
        match std::fs::read_dir(&dir) {
            Ok(list) => {
                let mut found: Vec<_> =
                    list.flatten().filter(|e| keep(&e.file_name().to_string_lossy())).map(|e| e.path()).collect();
                found.sort();
                found
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                self.warn(format!("{}: {e}", dir.display()));
                Vec::new()
            }
        }
    }

    /// True when the file was written.
    fn put(&mut self, path: &str, content: &str, mode: u32) -> bool {
        let path = self.root.join(path);
        match sysutil::write_file(&path, content.as_bytes(), mode) {
            Ok(true) => {
                self.did(format!("{} written", path.display()));
                true
            }
            Ok(false) => false,
            Err(e) => {
                self.warn(format!("{}: {e}", path.display()));
                false
            }
        }
    }

    /// A directory's mode and group.
    fn restrict(&mut self, dir: &str, mode: u32, group: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let path = self.root.join(dir);
        let groups = std::fs::read_to_string(self.root.join("etc/group")).unwrap_or_default();
        let gid = groups.lines().find_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(group)).then(|| f.nth(1)?.parse::<u32>().ok()).flatten()
        });
        let Some(gid) = gid else { return self.warn(format!("group {group}: not found")) };
        let done = std::os::unix::fs::chown(&path, None, Some(gid))
            .and_then(|()| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)));
        if let Err(e) = done {
            self.warn(format!("{}: {e}", path.display()));
        }
    }

    fn mkdir(&mut self, dir: &str) {
        use std::os::unix::fs::DirBuilderExt as _;
        let dir = self.root.join(dir);
        if dir.is_dir() {
            return;
        }
        match std::fs::DirBuilder::new().recursive(true).mode(0o755).create(&dir) {
            Ok(()) => self.did(format!("{} created", dir.display())),
            Err(e) => self.warn(format!("{}: {e}", dir.display())),
        }
    }

    /// Every entry of a directory, the directory itself kept.
    fn empty(&mut self, dir: &str) {
        for e in self.entries(dir, |_| true) {
            self.remove_at(&e);
        }
    }

    fn remove(&mut self, path: &str) {
        self.remove_at(&self.root.join(path));
    }

    /// A file, or a tree. A symbolic link goes, what it points to stays.
    fn remove_at(&mut self, path: &Path) {
        let done = match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
            Ok(_) => std::fs::remove_file(path),
            Err(e) => Err(e),
        };
        match done {
            Ok(()) => self.did(format!("{} removed", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => self.warn(format!("{}: {e}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        sysutil::write_file(&p, format!("#!/bin/sh\n{body}\n").as_bytes(), 0o755).unwrap_or_else(|e| panic!("{e}"));
        p
    }

    /// A root of its own; systemctl, ip and wg-quick log their arguments.
    fn system(dir: &Path) -> System {
        let log = dir.join("calls");
        let log = log.display();
        System {
            root: dir.into(),
            systemctl: script(
                dir,
                "systemctl",
                &format!(
                    "case \"$1\" in\n\
                     show) [ \"$5\" = isc-dhcp-server.service ] && echo not-found || echo loaded;;\n\
                     list-units) echo 'openvpn-server@a.service loaded active running x';;\n\
                     list-unit-files) echo 'openvpn-server@.service disabled'; echo 'openvpn@old.service enabled';;\n\
                     is-enabled) exit 1;;\n\
                     *) echo \"$@\" >> {log};;\nesac"
                ),
            ),
            ip: script(
                dir,
                "ip",
                &format!("[ \"$1\" = -j ] && echo '[{{\"ifname\":\"wg0\"}},{{}}]' || echo \"ip $@\" >> {log}"),
            ),
            wg_quick: script(dir, "wg-quick", &format!("echo \"wg-quick $@\" >> {log}")),
            timeout: Duration::from_secs(10),
            reply: ModuleTaskReply::default(),
        }
    }

    fn put(dir: &Path, files: &[&str]) {
        for f in files {
            sysutil::write_file(&dir.join(f), b"x\n", 0o600).unwrap_or_else(|e| panic!("{e}"));
        }
    }

    fn perform(dir: &Path, module: ManagedModule, action: ModuleAction, interfaces: &[&str]) -> ModuleTaskReply {
        let interfaces = interfaces.iter().map(|i| i.parse().unwrap_or_else(|e| panic!("{e:?}"))).collect();
        system(dir).perform(&ModuleTask { module, action, interfaces })
    }

    fn calls(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("calls")).unwrap_or_default().lines().map(str::to_owned).collect()
    }

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn reverseproxy_set_up_and_purged() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let t = tmp();
        let d = t.path();
        let gid = std::fs::metadata(d).map(|m| m.gid()).unwrap_or(0);
        put(d, &["etc/madmin/reverseproxy/.disabled-due-to-conflict", "etc/letsencrypt/live/x/fullchain.pem"]);
        sysutil::write_file(&d.join("etc/group"), format!("root:x:0:\nwww-data:x:{gid}:\n").as_bytes(), 0o644)
            .unwrap_or_else(|e| panic!("{e}"));
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        let own = "1f8fad5b-d9cb-469f-a165-70867728950e";
        put(d, &[&format!("etc/letsencrypt/archive/madmin-{id}/privkey1.pem")]);
        for f in ["fullchain.pem", "privkey.pem"] {
            // one restored by an older version, one of certbot's own
            put(
                d,
                &[&format!("etc/letsencrypt/live/madmin-{id}/{f}"), &format!("etc/letsencrypt/live/madmin-{own}/{f}")],
            );
        }
        put(d, &[&format!("etc/letsencrypt/renewal/madmin-{own}.conf")]);
        let setup = || perform(d, ManagedModule::Reverseproxy, ModuleAction::Setup, &[]);
        let r = setup();
        assert!(r.warnings.is_empty(), "{r:?}");
        let mode = |f: &str| std::fs::metadata(d.join(f)).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!((mode("etc/nginx-revproxy/htpasswd"), mode(PROXY_RENEWED_FILE)), (0o750, 0o755));
        assert!(!d.join("etc/madmin/reverseproxy").exists());
        assert_eq!(mode(&format!("etc/nginx-revproxy/certs/{id}/privkey.pem")), 0o600);
        assert!(!d.join(format!("etc/letsencrypt/live/madmin-{id}")).exists());
        assert!(!d.join(format!("etc/letsencrypt/archive/madmin-{id}")).exists());
        assert!(d.join(format!("etc/letsencrypt/live/madmin-{own}/privkey.pem")).exists());
        assert_eq!(calls(d), ["daemon-reload", "enable nginx-revproxy.service"]);
        // again at the next start: nothing written
        assert_eq!(setup().done, ["nginx-revproxy.service: enable"]);
        let r = perform(d, ManagedModule::Reverseproxy, ModuleAction::Purge, &[]);
        assert!(r.warnings.is_empty(), "{r:?}");
        for gone in ["etc/nginx-revproxy", "var/lib/nginx-revproxy", PROXY_UNIT_FILE, PROXY_LOGROTATE_FILE] {
            assert!(!d.join(gone).exists(), "{gone}");
        }
        for kept in ["var/log/nginx-revproxy", "etc/letsencrypt/live/x/fullchain.pem"] {
            assert!(d.join(kept).exists(), "{kept}");
        }
    }

    #[test]
    fn openvpn_purge_leaves_the_package_files() {
        let t = tmp();
        let d = t.path();
        put(
            d,
            &[
                "etc/openvpn/server/a.conf",
                "etc/openvpn/server/a/ca.crt",
                "etc/openvpn/client/b.conf",
                "etc/openvpn/old.conf",
                "etc/openvpn/update-resolv-conf",
                "var/log/openvpn/a.log",
                "run/openvpn/mgmt_a.sock",
                "etc/sysctl.d/99-openvpn.conf",
                "etc/sysctl.d/99-madmin.conf",
            ],
        );
        let r = perform(d, ManagedModule::Openvpn, ModuleAction::Purge, &[]);
        assert!(r.warnings.is_empty(), "{r:?}");
        for gone in [
            "etc/openvpn/server/a.conf",
            "etc/openvpn/server/a",
            "etc/openvpn/client/b.conf",
            "etc/openvpn/old.conf",
            "var/log/openvpn/a.log",
            "run/openvpn/mgmt_a.sock",
            "etc/sysctl.d/99-openvpn.conf",
        ] {
            assert!(!d.join(gone).exists(), "{gone}");
        }
        for kept in ["etc/openvpn/server", "etc/openvpn/update-resolv-conf", "etc/sysctl.d/99-madmin.conf"] {
            assert!(d.join(kept).exists(), "{kept}");
        }
        assert_eq!(
            calls(d),
            [
                "stop openvpn-server@a.service",
                "disable openvpn-server@a.service",
                "stop openvpn@old.service",
                "disable openvpn@old.service"
            ]
        );
    }

    #[test]
    fn a_link_goes_but_not_its_target() {
        let t = tmp();
        let d = t.path();
        put(d, &["home/keep/secret", "etc/wireguard/wg0.conf"]);
        std::os::unix::fs::symlink(d.join("home/keep"), d.join("etc/wireguard/link")).unwrap_or_else(|e| panic!("{e}"));
        put(d, &["sys/class/net/wg0/address"]);
        perform(d, ManagedModule::Wireguard, ModuleAction::Purge, &[]);
        assert!(d.join("home/keep/secret").exists());
        assert_eq!(std::fs::read_dir(d.join("etc/wireguard")).map(Iterator::count).unwrap_or(9), 0);
        let c = calls(d);
        assert!(
            c.contains(&"wg-quick down wg0".to_string()) && c.contains(&"ip link delete dev wg0".to_string()),
            "{c:?}"
        );
    }

    #[test]
    fn wireguard_migration_takes_only_what_is_named() {
        let t = tmp();
        let d = t.path();
        put(
            d,
            &[
                "etc/wireguard/wg0.conf",
                "etc/wireguard/wg1.conf",
                "sys/class/net/wg0/address",
                "sys/class/net/wg1/address",
            ],
        );
        perform(d, ManagedModule::Wireguard, ModuleAction::Migrate, &["wg0", "wg7"]);
        assert_eq!(calls(d), ["wg-quick down wg0"]);
        assert!(d.join("etc/wireguard/wg0.conf").exists(), "kept for a rollback");
    }

    #[test]
    fn dhcp_migration_keeps_kea_serving() {
        let t = tmp();
        let r = perform(t.path(), ManagedModule::Dhcp, ModuleAction::Migrate, &[]);
        assert_eq!(calls(t.path()), ["disable kea-dhcp4-server.service"], "isc-dhcp-server is not installed");
        assert!(r.warnings.is_empty(), "{r:?}");
    }

    #[test]
    fn strongswan_setup_and_purge() {
        let t = tmp();
        let d = t.path();
        put(d, &["etc/swanctl/conf.d/madmin_x.conf", "etc/swanctl/conf.d/mine.conf", "etc/swanctl/private/k.pem"]);
        perform(d, ManagedModule::Strongswan, ModuleAction::Setup, &[]);
        assert_eq!(
            std::fs::read_to_string(d.join("etc/strongswan.d/charon-systemd.conf")).unwrap_or_default(),
            CHARON_LOG
        );
        assert_eq!(calls(d).last().map(String::as_str), Some("restart strongswan.service"));
        perform(d, ManagedModule::Strongswan, ModuleAction::Purge, &[]);
        assert!(!d.join("etc/swanctl/conf.d/madmin_x.conf").exists());
        assert!(d.join("etc/swanctl/conf.d/mine.conf").exists() && d.join("etc/swanctl/private/k.pem").exists());
        assert_eq!(calls(d).last().map(String::as_str), Some("stop strongswan.service"));
    }
}
