//! Netplan files, the /32 addresses of the IP pools, MADMIN's own restart
//! (`netplan_*`, `pool_addresses`, `madmin_restart`).
//!
//! `netplan generate` and `netplan apply` run in a transient unit: they write
//! /run and talk to networkd and udev, which madmind's sandbox does not allow.

use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::network::{
    NetplanChangeReply, NetplanDelete, NetplanFile, NetplanReadReply, NetplanSet, PoolAddress, PoolAddresses,
    PoolAddressesReply,
};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::sysutil;

const GENERATE_TIMEOUT: Duration = Duration::from_secs(70);
const APPLY_TIMEOUT: Duration = Duration::from_secs(130);
const IP_TIMEOUT: Duration = Duration::from_secs(10);
const FILE_MAX: u64 = 1 << 20;
/// A file with one of these holds (or may hold) credentials.
const SECRETS: &[&str] = &["password", "wifis", "auth", "tunnels", "private", "psk", "modems"];

/// One change of the system's network at a time.
static LOCK: Mutex<()> = Mutex::const_new(());

/// Where things are: the system, or a directory and fakes in the tests.
#[derive(Debug, Clone)]
pub struct Network {
    netplan_dir: PathBuf,
    /// What runs netplan; the subcommand follows.
    netplan: Vec<String>,
    ip: PathBuf,
    systemctl: PathBuf,
}

impl Default for Network {
    fn default() -> Self {
        // netplan writes /run and, through networkd and udev, /sys: only what
        // it never needs is taken away
        let netplan = [
            "/usr/bin/systemd-run",
            "--wait",
            "--pipe",
            "--quiet",
            "--collect",
            "-p",
            "ProtectHome=yes",
            "-p",
            "PrivateTmp=yes",
            "-p",
            "RuntimeMaxSec=120",
            "--",
            "/usr/sbin/netplan",
        ];
        Self {
            netplan_dir: "/etc/netplan".into(),
            netplan: netplan.iter().map(|s| (*s).to_string()).collect(),
            ip: crate::sessions::IP.into(),
            systemctl: "/usr/bin/systemctl".into(),
        }
    }
}

/// The file of one interface. Every value is typed and checked: quoting is
/// for YAML's own readings of a name ("on", "1e5").
fn render(req: &NetplanSet) -> String {
    let mut y = String::from("# Written by madmind (MADMIN): any change here is overwritten\nnetwork:\n  version: 2\n");
    y.push_str(&format!("  ethernets:\n    \"{}\":\n      dhcp4: {}\n", req.interface.as_str(), req.dhcp4));
    if !req.addresses.is_empty() {
        y.push_str("      addresses:\n");
        for a in &req.addresses {
            y.push_str(&format!("      - \"{a}\"\n"));
        }
    }
    if let Some(g) = req.gateway {
        y.push_str(&format!("      routes:\n      - to: default\n        via: \"{g}\"\n"));
    }
    if !req.dns_servers.is_empty() {
        y.push_str("      nameservers:\n        addresses:\n");
        for d in &req.dns_servers {
            y.push_str(&format!("        - \"{d}\"\n"));
        }
    }
    if let Some(m) = req.mtu {
        y.push_str(&format!("      mtu: {m}\n"));
    }
    y
}

impl Network {
    fn file(&self, interface: &str) -> PathBuf {
        self.netplan_dir.join(format!("99-madmin-{interface}.yaml"))
    }

    fn netplan(&self, command: &str, timeout: Duration) -> Result<(), String> {
        let (bin, args) = self.netplan.split_first().ok_or("netplan: no command")?;
        let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
        args.push(command);
        let out = sysutil::run(Path::new(bin), &args, timeout)?;
        if out.success {
            return Ok(());
        }
        let why = if out.stderr.is_empty() { out.stdout } else { out.stderr };
        Err(format!("netplan {command}: {}", if why.is_empty() { "failed" } else { &why }))
    }

    fn set(&self, req: &NetplanSet) -> Result<NetplanChangeReply, String> {
        let path = self.file(req.interface.as_str());
        let old = std::fs::read(&path).ok();
        let changed = sysutil::write_file(&path, render(req).as_bytes(), 0o600)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        // netplan reads every file: one it refuses would break the next
        // apply, and the next boot
        if let Err(e) = self.netplan("generate", GENERATE_TIMEOUT) {
            if changed {
                match &old {
                    Some(content) => {
                        if let Err(e) = sysutil::write_file(&path, content, 0o600) {
                            warn!("{}: not put back: {e}", path.display());
                        }
                    }
                    None => sysutil::remove(&path),
                }
            }
            return Err(e);
        }
        if changed {
            info!("netplan: {} written", path.display());
        }
        Ok(NetplanChangeReply { changed })
    }

    fn delete(&self, req: &NetplanDelete) -> Result<NetplanChangeReply, String> {
        let path = self.file(req.interface.as_str());
        match std::fs::remove_file(&path) {
            Ok(()) => {
                info!("netplan: {} deleted", path.display());
                Ok(NetplanChangeReply { changed: true })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NetplanChangeReply { changed: false }),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn read(&self) -> NetplanReadReply {
        let mut paths: Vec<PathBuf> = std::fs::read_dir(&self.netplan_dir)
            .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "yaml")).collect())
            .unwrap_or_default();
        paths.sort();
        let mut reply = NetplanReadReply::default();
        for p in paths {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let small = std::fs::metadata(&p).is_ok_and(|m| m.is_file() && m.len() <= FILE_MAX);
            let content = if small { std::fs::read_to_string(&p).ok() } else { None };
            match content {
                Some(c) if !holds_secrets(&c) => reply.files.push(NetplanFile { name, content: c }),
                _ => reply.withheld.push(name),
            }
        }
        reply
    }

    fn address(&self, command: &str, a: &PoolAddress) -> bool {
        let ip = format!("{}/32", a.ip);
        let failed = match sysutil::run(&self.ip, &["-4", "addr", command, &ip, "dev", a.dev.as_str()], IP_TIMEOUT) {
            Ok(o) if o.success => return true,
            Ok(o) => o.stderr,
            Err(e) => e,
        };
        warn!("IP pool address {ip} on {}, {command}: {failed}", a.dev.as_str());
        false
    }

    fn pool(&self, req: PoolAddresses) -> PoolAddressesReply {
        let mut failed = Vec::new();
        for (command, list) in [("add", req.add), ("del", req.remove)] {
            failed.extend(list.into_iter().filter(|a| !self.address(command, a)));
        }
        PoolAddressesReply { failed }
    }
}

/// Comments do not count; anything else that names a credential does.
fn holds_secrets(content: &str) -> bool {
    content
        .lines()
        .map(|l| l.trim_start())
        .filter(|l| !l.starts_with('#'))
        .any(|l| SECRETS.iter().any(|s| l.to_ascii_lowercase().contains(s)))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce(&Network) -> T + Send + 'static) -> Result<T, String> {
    let _guard = LOCK.lock().await;
    tokio::task::spawn_blocking(move || f(&Network::default())).await.map_err(|e| format!("network: {e}"))
}

pub async fn set(req: NetplanSet) -> Result<NetplanChangeReply, String> {
    blocking(move |n| n.set(&req)).await?
}

pub async fn delete(req: NetplanDelete) -> Result<NetplanChangeReply, String> {
    blocking(move |n| n.delete(&req)).await?
}

pub async fn apply() -> Result<(), String> {
    blocking(|n| {
        n.netplan("generate", GENERATE_TIMEOUT)?;
        n.netplan("apply", APPLY_TIMEOUT)?;
        info!("netplan applied");
        Ok(())
    })
    .await?
}

pub async fn read() -> Result<NetplanReadReply, String> {
    blocking(|n| n.read()).await
}

pub async fn pool_addresses(req: PoolAddresses) -> Result<PoolAddressesReply, String> {
    blocking(move |n| n.pool(req)).await
}

/// Queue MADMIN's restart (madmind restarts with it, PartOf=): systemd
/// answers at once, the caller has its reply before the stop arrives.
pub async fn restart_madmin() -> Result<(), String> {
    blocking(|n| {
        let out = sysutil::run(&n.systemctl, &["--no-block", "restart", "madmin.service"], IP_TIMEOUT)?;
        if out.success { Ok(()) } else { Err(format!("systemctl: {}", out.stderr)) }
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        p
    }

    fn net(dir: &Path) -> Network {
        let etc = dir.join("netplan");
        std::fs::create_dir_all(&etc).unwrap_or_else(|e| panic!("{e}"));
        // refuses a file with mtu 9000, as netplan would a broken one
        let netplan = script(
            dir,
            "netplan.sh",
            &format!("! grep -q 'mtu: 9000' {}/*.yaml || {{ echo 'bad mtu' >&2; exit 1; }}", etc.display()),
        );
        Network {
            netplan_dir: etc,
            netplan: vec!["/bin/sh".into(), netplan.display().to_string()],
            ip: script(
                dir,
                "ip",
                &format!("echo \"$@\" >> {}/calls; case \"$4\" in *.9/32) exit 2;; esac", dir.display()),
            ),
            systemctl: dir.join("no-systemctl"),
        }
    }

    fn req(v: serde_json::Value) -> NetplanSet {
        serde_json::from_value(v).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn netplan_files() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let n = net(dir.path());
        let r = req(json!({"interface": "eth1", "dhcp4": false, "addresses": ["192.168.5.1/24"],
                           "gateway": "192.168.5.254", "dns_servers": ["1.1.1.1"], "mtu": 1400}));
        assert_eq!(n.set(&r), Ok(NetplanChangeReply { changed: true }));
        assert_eq!(n.set(&r), Ok(NetplanChangeReply { changed: false }));
        let file = n.file("eth1");
        let good = std::fs::read_to_string(&file).unwrap_or_default();
        assert_eq!(
            good,
            "# Written by madmind (MADMIN): any change here is overwritten\n\
             network:\n  version: 2\n  ethernets:\n    \"eth1\":\n      dhcp4: false\n      addresses:\n      \
             - \"192.168.5.1/24\"\n      routes:\n      - to: default\n        via: \"192.168.5.254\"\n      \
             nameservers:\n        addresses:\n        - \"1.1.1.1\"\n      mtu: 1400\n"
        );
        let mode = std::fs::metadata(&file).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o600);
        // refused: the previous file is back, a new one is gone
        let refused = n.set(&req(json!({"interface": "eth1", "dhcp4": true, "mtu": 9000})));
        assert!(refused.as_ref().is_err_and(|e| e.contains("bad mtu")), "{refused:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap_or_default(), good);
        assert!(n.set(&req(json!({"interface": "eth2", "dhcp4": true, "mtu": 9000}))).is_err());
        assert!(!n.file("eth2").exists());

        // others' files are read, never those with credentials
        std::fs::write(n.netplan_dir.join("50-cloud-init.yaml"), "network: {}\n# password: no\n").unwrap_or_default();
        std::fs::write(n.netplan_dir.join("60-wifi.yaml"), "network:\n  wifis: {}\n").unwrap_or_default();
        std::fs::write(n.netplan_dir.join("notes.txt"), "x").unwrap_or_default();
        let r = n.read();
        assert_eq!(
            r.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["50-cloud-init.yaml", "99-madmin-eth1.yaml"]
        );
        assert_eq!(r.withheld, ["60-wifi.yaml"]);

        let del: NetplanDelete = serde_json::from_value(json!({"interface": "eth1"})).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(n.delete(&del), Ok(NetplanChangeReply { changed: true }));
        assert_eq!(n.delete(&del), Ok(NetplanChangeReply { changed: false }));
        assert!(n.netplan_dir.join("50-cloud-init.yaml").exists());
    }

    #[test]
    fn pool_addresses_one_by_one() {
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let n = net(dir.path());
        let req: PoolAddresses = serde_json::from_value(json!({
            "add": [{"ip": "203.0.113.8", "dev": "eth0"}, {"ip": "203.0.113.9", "dev": "eth0"}],
            "remove": [{"ip": "203.0.113.7", "dev": "eth0"}]
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        let failed = n.pool(req).failed;
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].ip.to_string(), "203.0.113.9");
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
        assert_eq!(
            calls.lines().collect::<Vec<_>>(),
            [
                "-4 addr add 203.0.113.8/32 dev eth0",
                "-4 addr add 203.0.113.9/32 dev eth0",
                "-4 addr del 203.0.113.7/32 dev eth0",
            ]
        );
    }
}
