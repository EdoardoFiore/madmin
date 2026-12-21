//! The machine itself (`host_task`, `host_query`, `host_state`): MADMIN's
//! update, OS packages, reboot, automatic updates' time, OpenSSH for the
//! manager's support access.
//!
//! Tasks run in a transient unit (`madmind host-task`); an update or an OS
//! upgrade goes on in another one, which outlives the restart of MADMIN and
//! madmind. The work on releases, packages and kernels is madmin-update's.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::host::{
    HostQuery, HostQueryReply, HostReply, HostStateQuery, HostStateReply, HostTask, UpgradeScope, valid_service,
};
use serde_json::Value;
use tracing::info;

use crate::sysutil::{self, Output};
use crate::transient;

const CMD_TIMEOUT: Duration = Duration::from_secs(60);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(240);
const REFRESH_TIMEOUT: Duration = Duration::from_secs(900);
const QUERY_TIMEOUT: Duration = Duration::from_secs(120);
/// A task that only waits for commands of [`CMD_TIMEOUT`].
const TASK_TIMEOUT: Duration = Duration::from_secs(200);

const STATE_DIR: &str = "opt/madmin/state";
const DOWNLOADS: &str = "opt/madmin/data/downloads";
/// The signed release index and its signature, as madmin-update takes them.
/// The signature may hold several (protocol "Release signatures", SIG_MAX).
const INDEX_FILES: [(&str, u64); 2] = [("index.json", 1 << 20), ("index.json.sig", 16384)];
/// Start of an error that only says to try later.
const BUSY: &str = "busy: ";
/// Upper bound on a release copy, so a huge file cannot fill root-reserved disk
/// before the sha256 is even checked (audit lead 19).
const MAX_RELEASE: u64 = 2 << 30;
/// Upper bound on an SSH support grant's lifetime (audit lead 1).
const MAX_GRANT_SECS: i64 = 24 * 3600;
/// Root-only one-time authorization for ssh_trust, and how long it
/// stays valid after the root CLI drops it (audit lead 1).
const SSH_AUTHZ: &str = "opt/madmin/state/ssh_authz";
const SSH_AUTHZ_MAX_AGE: u64 = 600;

/// Open a file without following a final symlink (O_NOFOLLOW): the leaf must be
/// a real file, not a link swapped in after a check (TOCTOU). Linux-only.
fn open_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path)
}

pub enum HostError {
    Busy(String),
    Failed(String),
}

impl From<String> for HostError {
    fn from(e: String) -> Self {
        match e.strip_prefix(BUSY) {
            Some(why) => Self::Busy(why.to_string()),
            None => Self::Failed(e),
        }
    }
}

fn timeout(task: &HostTask) -> Duration {
    match task {
        HostTask::Refresh {} => REFRESH_TIMEOUT,
        HostTask::Update { .. } => VERIFY_TIMEOUT + CMD_TIMEOUT,
        _ => TASK_TIMEOUT,
    }
}

pub async fn run(task: HostTask) -> Result<HostReply, HostError> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    // OpenSSH's files and the timer's, one change at a time; the updater has
    // its own lock for the rest
    let small = matches!(
        task,
        HostTask::Autoupdate { .. }
            | HostTask::SshTrust { .. }
            | HostTask::SshGrant { .. }
            | HostTask::SshRevoke {}
            | HostTask::SshForget {}
    );
    let _guard = if small { Some(LOCK.lock().await) } else { None };
    let what = format!("{task:?}");
    let reply: HostReply = tokio::task::spawn_blocking(move || {
        let strict = [
            "ProtectSystem=yes",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE",
        ];
        // apt, grub and shutdown need the whole machine
        let props: &[&str] = if small { &strict } else { &[] };
        transient::run_self("host-task", &task, props, timeout(&task))
    })
    .await
    .map_err(|e| HostError::Failed(format!("host: {e}")))??;
    if reply.changed {
        info!("host: {what}");
    }
    Ok(reply)
}

/// The `host-task` command, inside the transient unit.
pub fn command() -> Result<String, String> {
    let task: HostTask = transient::read_task()?;
    task.check()?;
    serde_json::to_string(&Host::default().perform(&task)?).map_err(|e| e.to_string())
}

pub async fn query(q: HostQuery) -> Result<HostQueryReply, String> {
    tokio::task::spawn_blocking(move || {
        let (bin, args, props): (&str, &[&str], &[&str]) = match q {
            // sshd -T wants its run directory, which only the service makes
            HostQuery::Sshd {} => (
                "/usr/sbin/sshd",
                &["-T"],
                &[
                    "RuntimeDirectory=sshd",
                    "RuntimeDirectoryMode=0755",
                    "RuntimeDirectoryPreserve=yes",
                    "ProtectSystem=strict",
                    "ProtectHome=yes",
                    "PrivateTmp=yes",
                    "PrivateDevices=yes",
                    "NoNewPrivileges=yes",
                    "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
                ],
            ),
            HostQuery::Needrestart {} => ("/usr/sbin/needrestart", &["-b", "-r", "l"], &["NoNewPrivileges=yes"]),
            // in a mount namespace of its own apt ignores the phasing of
            // Ubuntu's updates, as in a chroot: no sandbox of files here
            HostQuery::Upgrades {} => (
                "/usr/bin/apt-get",
                &["-s", "-o", "Debug::NoLocking=1", "--with-new-pkgs", "upgrade"],
                &["NoNewPrivileges=yes"],
            ),
        };
        if !Path::new(bin).exists() {
            return Ok(HostQueryReply {
                installed: false,
                success: false,
                output: String::new(),
                error: String::new(),
            });
        }
        let out = transient::run(props, &[&[bin], args].concat(), None, QUERY_TIMEOUT)?;
        Ok(HostQueryReply { installed: true, success: out.success, output: out.stdout, error: out.stderr })
    })
    .await
    .map_err(|e| format!("host: {e}"))?
}

pub fn state(q: &HostStateQuery) -> HostStateReply {
    Host::default().state(q)
}

/// The system, or a directory and fakes in the tests.
struct Host {
    root: PathBuf,
    python: PathBuf,
    systemd_run: PathBuf,
    systemctl: PathBuf,
    sshd: PathBuf,
    needrestart: PathBuf,
    apt_get: PathBuf,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            root: "/".into(),
            python: "/usr/bin/python3".into(),
            systemd_run: "/usr/bin/systemd-run".into(),
            systemctl: "/usr/bin/systemctl".into(),
            sshd: "/usr/sbin/sshd".into(),
            needrestart: "/usr/sbin/needrestart".into(),
            apt_get: "/usr/bin/apt-get".into(),
        }
    }
}

const SSH_CA: &str = "etc/ssh/madmin_manager_ca.pub";
const SSH_PRINCIPALS: &str = "etc/ssh/madmin_principals";
const SSH_DROPIN: &str = "etc/ssh/sshd_config.d/20-madmin-manager.conf";
/// For certificate logins only: passwords and authorized_keys stay as they are.
const SSH_DROPIN_TEXT: &str = "\
# Managed by MADMIN (manager support access). Removed on unenroll.
TrustedUserCAKeys /etc/ssh/madmin_manager_ca.pub
AuthorizedPrincipalsFile /etc/ssh/madmin_principals/%u
";
const TIMER_DROPIN: &str = "etc/systemd/system/apt-daily-upgrade.timer.d/50-madmin.conf";

fn tail(out: &Output) -> String {
    let text = if out.stderr.is_empty() { &out.stdout } else { &out.stderr };
    let skip = text.chars().count().saturating_sub(800);
    let text: String = text.chars().skip(skip).collect();
    if text.is_empty() { "failed".into() } else { text }
}

/// `YYYYMMDDHHMMSSZ`, as OpenSSH's expiry-time.
fn stamp(unix: i64) -> Result<String, String> {
    let t = time::OffsetDateTime::from_unix_timestamp(unix).map_err(|e| e.to_string())?;
    let mut s = String::new();
    let _ = write!(
        s,
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    );
    Ok(s)
}

impl Host {
    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn updater(&self) -> Result<String, String> {
        let p = self.path("opt/madmin/updater/madmin-update");
        if !p.exists() {
            return Err("madmin-update is not installed".into());
        }
        Ok(p.to_string_lossy().into_owned())
    }

    fn update_cmd(&self, args: &[&str], timeout: Duration) -> Result<Output, String> {
        let updater = self.updater()?;
        let out = sysutil::run(&self.python, &[&[updater.as_str()], args].concat(), timeout)?;
        if !out.success {
            let why = tail(&out);
            let busy = if why.contains("another update is running") { BUSY } else { "" };
            return Err(format!("{busy}{why}"));
        }
        Ok(out)
    }

    /// Start `command` in a unit that goes on by itself.
    fn start(&self, unit: &str, description: &str, more: &[&str], command: &[&str]) -> Result<(), String> {
        let (unit, description) = (format!("--unit={unit}"), format!("--description={description}"));
        let args = [&[unit.as_str(), "--collect", description.as_str()], more, command].concat();
        let out = sysutil::run(&self.systemd_run, &args, CMD_TIMEOUT)?;
        if out.success { Ok(()) } else { Err(format!("unit not started: {}", tail(&out))) }
    }

    fn systemctl(&self, args: &[&str]) -> Result<(), String> {
        let out = sysutil::run(&self.systemctl, args, CMD_TIMEOUT)?;
        if out.success { Ok(()) } else { Err(format!("systemctl {}: {}", args.join(" "), tail(&out))) }
    }

    fn write(&self, rel: &str, text: &str, mode: u32) -> Result<bool, String> {
        sysutil::write_file(&self.path(rel), text.as_bytes(), mode).map_err(|e| format!("/{rel}: {e}"))
    }

    fn json(&self, name: &str) -> Value {
        std::fs::read(self.path(STATE_DIR).join(name))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null)
    }

    fn state(&self, q: &HostStateQuery) -> HostStateReply {
        HostStateReply {
            update: self.json("update.json"),
            kernel: self.json("kernel-trial.json"),
            job: q.job.as_ref().map_or(Value::Null, |j| self.json(&format!("os-{j}.json"))),
        }
    }

    fn perform(&self, task: &HostTask) -> Result<HostReply, String> {
        let mut reply = HostReply::default();
        match task {
            HostTask::Update { release_id, sha256, command_id, deadline, index, manual } => {
                let file = self.take_release(release_id, sha256)?;
                let name = file.to_string_lossy().into_owned();
                // from a repository: the updater wants its index once it
                // accepted one (no going back to unindexed releases)
                let mut source = if *manual { vec![] } else { vec!["--from-repo".to_string()] };
                if *index && !*manual {
                    let taken = self.take_index().map_err(|e| {
                        sysutil::remove(&file);
                        format!("release refused: {e}")
                    })?;
                    source.extend(["--index".to_string(), taken.to_string_lossy().into_owned()]);
                }
                let source: Vec<&str> = source.iter().map(String::as_str).collect();
                let verify = [&["verify", name.as_str()][..], &source[..]].concat();
                if let Err(e) = self.update_cmd(&verify, VERIFY_TIMEOUT) {
                    sysutil::remove(&file);
                    return Err(format!("release refused: {e}"));
                }
                let unit = format!("madmin-update-{}", &command_id[..8]);
                let python = self.python.to_string_lossy();
                let (updater, command) = (self.updater()?, format!("--command-id={command_id}"));
                let deadline = deadline.map(|d| format!("--deadline={d}"));
                let mut cmd = vec![&*python, &updater, "install", &name, &command];
                cmd.extend(deadline.as_deref());
                cmd.extend(source.iter().copied());
                // a file the local administrator uploaded (often because the
                // manager is not reachable): health gate on this machine only
                if *manual {
                    cmd.push("--no-manager");
                }
                self.start(&unit, "MADMIN update", &[], &cmd)?;
                reply.unit = Some(unit);
            }
            HostTask::UpdateConfirm { release_id } => {
                let update = self.json("update.json");
                if update["result"] != "verifying" || update["release_id"] != release_id.as_str() {
                    return Ok(reply);
                }
                self.write(&format!("{STATE_DIR}/update-confirm"), release_id, 0o600)?;
            }
            HostTask::Refresh {} => {
                let out = sysutil::run(
                    &self.apt_get,
                    &["-o", "DPkg::Lock::Timeout=300", "-q", "update"],
                    REFRESH_TIMEOUT.saturating_sub(Duration::from_secs(20)),
                )?;
                if !out.success {
                    return Err(format!("apt-get update: {}", tail(&out)));
                }
            }
            HostTask::Upgrade { command_id, scope } => {
                let job = self.path(STATE_DIR).join(format!("os-{command_id}.json"));
                if job.exists() {
                    return Ok(reply);
                }
                let unit = format!("madmin-os-{}", &command_id[..8]);
                let (python, updater) = (self.python.to_string_lossy(), self.updater()?);
                let scope = match scope {
                    UpgradeScope::Security => "--scope=security",
                    UpgradeScope::All => "--scope=all",
                };
                let job = format!("--job={}", job.display());
                self.start(&unit, "MADMIN OS upgrade", &[], &[&*python, &updater, "os-upgrade", scope, &job])?;
                reply.unit = Some(unit);
            }
            HostTask::Reboot { delay_minutes, reason } => {
                self.prune_jobs();
                let (delay, reason) = (format!("--delay={delay_minutes}"), format!("--reason={reason}"));
                let out = self.update_cmd(&["reboot", &delay, &reason], TASK_TIMEOUT)?;
                let data: Value =
                    out.stdout.lines().last().and_then(|l| serde_json::from_str(l).ok()).unwrap_or(Value::Null);
                reply.reboot_at = data["at"].as_i64();
                reply.kernel_trial = data["kernel_trial"].as_str().map(str::to_string);
            }
            HostTask::RebootCancel {} => {
                self.update_cmd(&["reboot-cancel"], TASK_TIMEOUT)?;
            }
            HostTask::KernelConfirm { kernel } => {
                self.update_cmd(&["kernel-confirm", &format!("--kernel={kernel}")], TASK_TIMEOUT)?;
            }
            HostTask::RestartServices { command_id, services } => {
                let out = sysutil::run(&self.needrestart, &["-b", "-r", "l"], CMD_TIMEOUT)?;
                let mut wanted: Vec<String> = out
                    .stdout
                    .lines()
                    .filter_map(|l| l.strip_prefix("NEEDRESTART-SVC:").map(str::trim))
                    .filter(|s| valid_service(s) && services.as_ref().is_none_or(|w| w.iter().any(|n| n == s)))
                    .map(str::to_string)
                    .collect();
                // MADMIN last: it waits for the answer to this
                wanted.sort_by_key(|s| (s == "madmin.service", s.clone()));
                wanted.dedup();
                if wanted.is_empty() {
                    return Ok(reply);
                }
                let unit = format!("madmin-svc-{}", &command_id[..8]);
                let systemctl = self.systemctl.to_string_lossy();
                let mut cmd = vec![&*systemctl, "restart"];
                cmd.extend(wanted.iter().map(String::as_str));
                self.start(&unit, "MADMIN service restart", &["--on-active=2"], &cmd)?;
                reply.unit = Some(unit);
                reply.services = wanted;
            }
            HostTask::Autoupdate { time, tz, randomize_minutes } => {
                if !self.path("usr/share/zoneinfo").join(tz).is_file() {
                    return Err(format!("time zone {tz}: not known"));
                }
                let text = format!(
                    "# MADMIN Manager: time of the automatic security updates (os.autoupdate.set)\n\
                     [Timer]\nOnCalendar=\nOnCalendar=*-*-* {time} {tz}\nRandomizedDelaySec={randomize_minutes}m\n"
                );
                if !self.write(TIMER_DROPIN, &text, 0o644)? {
                    return Ok(reply);
                }
                self.systemctl(&["daemon-reload"])?;
                self.systemctl(&["restart", "apt-daily-upgrade.timer"])?;
            }
            HostTask::SshTrust { ca } => {
                self.consume_ssh_authz()?;
                if !self.ssh_trust(ca)? {
                    return Ok(reply);
                }
            }
            HostTask::SshGrant { instance_id, expires_at } => {
                if !self.path(SSH_DROPIN).exists() {
                    return Err("OpenSSH does not trust the manager's CA yet".into());
                }
                // A grant is root-equivalent SSH access: bound its lifetime so a
                // caller cannot open an indefinite window (audit lead 1). The
                // backend's support flow uses hours; 24h is the ceiling. Only the
                // upper bound matters: a past/near expiry just yields an
                // immediately-expired principal, which sshd rejects on its own.
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                if *expires_at > now + MAX_GRANT_SECS {
                    return Err(format!("ssh grant expiry must be within {}h", MAX_GRANT_SECS / 3600));
                }
                let line = format!(
                    "expiry-time=\"{}\",from=\"127.0.0.1\" madmin-support-{instance_id}\n",
                    stamp(*expires_at)?
                );
                self.write(&format!("{SSH_PRINCIPALS}/root"), &line, 0o644)?;
            }
            HostTask::SshRevoke {} => {
                let file = self.path(SSH_PRINCIPALS).join("root");
                if !file.exists() {
                    return Ok(reply);
                }
                std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            }
            HostTask::SshForget {} => {
                let files = [SSH_DROPIN, SSH_CA, SSH_PRINCIPALS];
                if !files.iter().any(|f| self.path(f).exists()) {
                    return Ok(reply);
                }
                // No authorization here: it only takes trust away, and an
                // instance that leaves its manager from the panel (or is
                // revoked by it) must not keep trusting the manager's CA.
                for f in files {
                    sysutil::remove(&self.path(f));
                }
                self.ssh_reload();
            }
        }
        reply.changed = true;
        Ok(reply)
    }

    /// The signed release index from the backend's downloads next to the
    /// release taken by `take_release` (which empties the directory first).
    /// Only copied: the updater checks it (signature, serial, expiry, the
    /// release's size and sha256) before it opens the release.
    fn take_index(&self) -> Result<PathBuf, String> {
        use std::io::Read as _;
        let dir = self.path(STATE_DIR).join("downloads");
        for (name, max) in INDEX_FILES {
            let from = self.path(DOWNLOADS).join(name);
            let err = |e: std::io::Error| format!("{name}: {e}");
            if !std::fs::symlink_metadata(&from).map_err(err)?.is_file() {
                return Err(format!("{name}: not a file"));
            }
            // O_NOFOLLOW: a symlink swapped in after the check above must make
            // the open fail, not resolve to another file (TOCTOU, audit lead 19).
            let f = open_nofollow(&from).map_err(err)?;
            if !f.metadata().map_err(err)?.file_type().is_file() {
                return Err(format!("{name}: not a regular file"));
            }
            let mut data = Vec::new();
            f.take(max + 1).read_to_end(&mut data).map_err(err)?;
            if data.len() as u64 > max {
                return Err(format!("{name}: too large"));
            }
            sysutil::write_file(&dir.join(name), &data, 0o600).map_err(err)?;
        }
        Ok(dir.join(INDEX_FILES[0].0))
    }

    /// The release from the backend's downloads into a directory only root
    /// writes: what is checked is what gets installed.
    fn take_release(&self, release_id: &str, sha256: &str) -> Result<PathBuf, String> {
        use sha2::Digest as _;
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let name = format!("{release_id}.release");
        let from = self.path(DOWNLOADS).join(&name);
        let err = |e: std::io::Error| format!("{name}: {e}");
        // not through a link: the file is copied with root's rights
        if !std::fs::symlink_metadata(&from).map_err(err)?.is_file() {
            return Err(format!("{name}: not a file"));
        }
        // O_NOFOLLOW closes the TOCTOU between that check and the open — a symlink
        // swapped in by uid madmin must make the open fail, not resolve, and the
        // opened descriptor must still be a regular file (audit lead 19).
        let mut input = open_nofollow(&from).map_err(err)?;
        if !input.metadata().map_err(err)?.file_type().is_file() {
            return Err(format!("{name}: not a regular file"));
        }
        let dir = self.path(STATE_DIR).join("downloads");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).map_err(err)?;
        // one release at a time
        for old in std::fs::read_dir(&dir).map_err(err)?.flatten() {
            sysutil::remove(&old.path());
        }
        let to = dir.join(&name);
        let mut output = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&to).map_err(err)?;
        let mut hash = sha2::Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut total: u64 = 0;
        loop {
            let n = input.read(&mut buf).map_err(err)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > MAX_RELEASE {
                sysutil::remove(&to);
                return Err(format!("{name}: too large (over {} MiB)", MAX_RELEASE >> 20));
            }
            hash.update(&buf[..n]);
            output.write_all(&buf[..n]).map_err(err)?;
        }
        output.sync_all().map_err(err)?;
        let mut found = String::new();
        for b in hash.finalize() {
            let _ = write!(found, "{b:02x}");
        }
        if found != sha256 {
            sysutil::remove(&to);
            return Err(format!("{name}: not the file that was announced (sha256)"));
        }
        Ok(to)
    }

    /// Job files of old upgrades.
    fn prune_jobs(&self) {
        let Ok(files) = std::fs::read_dir(self.path(STATE_DIR)) else { return };
        for f in files.flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            let old = f
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|e| e > Duration::from_secs(30 * 86_400)));
            if old && name.starts_with("os-") && (name.ends_with(".json") || name.ends_with(".log")) {
                sysutil::remove(&f.path());
            }
        }
    }

    /// With socket activation and no connection open, the next one starts sshd
    /// on the new configuration anyway.
    fn ssh_reload(&self) {
        if let Err(e) = self.systemctl(&["try-reload-or-restart", "ssh.service"]) {
            eprintln!("{e}");
        }
    }

    /// Require and consume the root-only authorization for changing the SSH
    /// trust anchor (audit lead 1). The root manager CLI drops it before giving
    /// up root; the running backend (uid madmin) cannot create it, so it cannot
    /// make sshd trust a CA of its own. One-time, fresh, root-owned, 0600.
    fn consume_ssh_authz(&self) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt as _;
        let path = self.path(SSH_AUTHZ);
        let deny = "ssh trust change not authorized: run `python -m core.manager ssh-refresh` as root";
        let meta = std::fs::symlink_metadata(&path).map_err(|_| deny.to_string())?;
        // Owned by the same uid as its parent directory (root in production),
        // 0600, and a regular file. /opt/madmin/state is root's and the backend
        // (uid madmin) cannot create a file there, so a valid authz can only have
        // been dropped by the root CLI. (safe, no euid syscall)
        let dir_uid = path.parent().and_then(|p| std::fs::symlink_metadata(p).ok()).map(|m| m.uid());
        if !meta.file_type().is_file() || Some(meta.uid()) != dir_uid || meta.mode() & 0o777 != 0o600 {
            return Err(deny.into());
        }
        let age =
            meta.modified().ok().and_then(|m| std::time::SystemTime::now().duration_since(m).ok()).map(|d| d.as_secs());
        if age.is_none_or(|s| s > SSH_AUTHZ_MAX_AGE) {
            let _ = std::fs::remove_file(&path);
            return Err(deny.into());
        }
        // one-time: consume it whatever the outcome of the action that follows
        std::fs::remove_file(&path).map_err(|e| format!("ssh authz: {e}"))?;
        Ok(())
    }

    /// False when it was all in place.
    fn ssh_trust(&self, ca: &str) -> Result<bool, String> {
        use std::os::unix::fs::DirBuilderExt as _;
        if !self.sshd.exists() {
            return Err("the OpenSSH server is not installed".into());
        }
        for d in [SSH_PRINCIPALS, "run/sshd"] {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(self.path(d))
                .map_err(|e| format!("/{d}: {e}"))?;
        }
        let before: Vec<_> = [SSH_CA, SSH_DROPIN].iter().map(|f| (*f, std::fs::read(self.path(f)).ok())).collect();
        let ca = self.write(SSH_CA, &format!("{ca}\n"), 0o644)?;
        if !self.write(SSH_DROPIN, SSH_DROPIN_TEXT, 0o644)? && !ca {
            return Ok(false);
        }
        let refused = match sysutil::run(&self.sshd, &["-t"], CMD_TIMEOUT) {
            Ok(o) if o.success => None,
            Ok(o) => Some(tail(&o)),
            Err(e) => Some(e),
        };
        if let Some(why) = refused {
            for (f, old) in before {
                match old {
                    Some(old) => {
                        sysutil::write_file(&self.path(f), &old, 0o644).map_err(|e| format!("/{f}: {e}"))?;
                    }
                    None => sysutil::remove(&self.path(f)),
                }
            }
            return Err(format!("sshd refused the configuration: {why}"));
        }
        self.ssh_reload();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "0123456789ab";

    fn must<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e}"))
    }

    /// A machine in a directory: every command writes its arguments to
    /// `calls` and does what `<name>.sh` says.
    fn machine(d: &Path) -> Host {
        let bin = |name: &str| {
            let p = d.join("bin").join(name);
            let text = format!(
                "#!/bin/sh\necho \"{name} $*\" >> {d}/calls\n[ ! -e {d}/{name}.sh ] || . {d}/{name}.sh\n",
                d = d.display()
            );
            must(sysutil::write_file(&p, text.as_bytes(), 0o755));
            p
        };
        must(sysutil::write_file(&d.join("opt/madmin/updater/madmin-update"), b"", 0o755));
        Host {
            root: d.into(),
            python: bin("python3"),
            systemd_run: bin("systemd-run"),
            systemctl: bin("systemctl"),
            sshd: bin("sshd"),
            needrestart: bin("needrestart"),
            apt_get: bin("apt-get"),
        }
    }

    fn put(d: &Path, f: &str, text: &str) {
        must(sysutil::write_file(&d.join(f), text.as_bytes(), 0o644));
    }

    fn calls(d: &Path) -> String {
        let text = std::fs::read_to_string(d.join("calls")).unwrap_or_default();
        sysutil::remove(&d.join("calls"));
        text.replace(&format!("{}/", d.display()), "/")
    }

    #[test]
    fn update() {
        let t = must(tempfile::tempdir());
        let d = t.path();
        let h = machine(d);
        let file = "opt/madmin/data/downloads/2.36.0+abc.release";
        let task = |sha: &str| HostTask::Update {
            release_id: "2.36.0+abc".into(),
            sha256: sha.into(),
            command_id: CMD.into(),
            deadline: Some(600),
            index: false,
            manual: false,
        };
        // sha256 of "release"
        let sha = "a4d451ec8f3c4ad04b3a3d1cb2d8b7ebb4e7ef0d8e3b7a5f0d1a8b6fcbd1f3c9";
        assert!(h.perform(&task(sha)).is_err_and(|e| e.contains("No such file")));
        put(d, "elsewhere", "release");
        must(std::fs::create_dir_all(d.join("opt/madmin/data/downloads")));
        must(std::os::unix::fs::symlink(d.join("elsewhere"), d.join(file)));
        assert!(h.perform(&task(sha)).is_err_and(|e| e.ends_with("not a file")));
        must(std::fs::remove_file(d.join(file)));
        put(d, file, "release");
        assert!(h.perform(&task(sha)).is_err_and(|e| e.contains("sha256")));
        let sha = {
            use sha2::Digest as _;
            sha2::Sha256::digest(b"release").iter().fold(String::new(), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
        };
        assert_eq!(calls(d), "");
        put(d, "python3.sh", "echo 'ERROR: signature' >&2; exit 1");
        assert_eq!(h.perform(&task(&sha)), Err("release refused: ERROR: signature".into()));
        let copy = d.join("opt/madmin/state/downloads/2.36.0+abc.release");
        assert!(!copy.exists());
        sysutil::remove(&d.join("python3.sh"));
        calls(d);
        let r = must(h.perform(&task(&sha)));
        assert_eq!((r.changed, r.unit.as_deref()), (true, Some("madmin-update-01234567")));
        assert_eq!(must(std::fs::read(&copy)), b"release");
        let c = calls(d);
        assert!(c.starts_with("python3 /opt/madmin/updater/madmin-update verify /opt/madmin/state/downloads/"), "{c}");
        assert!(c.contains("--unit=madmin-update-01234567") && c.contains("--command-id=0123456789ab --deadline=600"));
        assert!(c.contains("verify /opt/madmin/state/downloads/2.36.0+abc.release --from-repo\n"), "{c}");
        assert!(c.contains("--deadline=600 --from-repo\n"), "{c}");

        // with the repository's index: copied next to the release, both commands get it
        let indexed = HostTask::Update {
            release_id: "2.36.0+abc".into(),
            sha256: sha.clone(),
            command_id: CMD.into(),
            deadline: None,
            index: true,
            manual: false,
        };
        put(d, file, "release");
        assert!(h.perform(&indexed).is_err_and(|e| e.contains("index.json") && e.contains("No such file")));
        assert!(!copy.exists());
        put(d, file, "release");
        put(d, "opt/madmin/data/downloads/index.json", "{}");
        put(d, "opt/madmin/data/downloads/index.json.sig", &"s".repeat(16385));
        assert!(h.perform(&indexed).is_err_and(|e| e.ends_with("index.json.sig: too large")));
        put(d, file, "release");
        put(d, "opt/madmin/data/downloads/index.json.sig", "sig");
        calls(d);
        must(h.perform(&indexed));
        assert_eq!(must(std::fs::read(d.join("opt/madmin/state/downloads/index.json.sig"))), b"sig");
        let c = calls(d);
        let idx = "--from-repo --index /opt/madmin/state/downloads/index.json\n";
        assert!(c.contains(&format!("verify /opt/madmin/state/downloads/2.36.0+abc.release {idx}")), "{c}");
        assert!(c.contains(&format!("--command-id=0123456789ab {idx}")), "{c}");

        // uploaded by the local administrator: as by hand, no repository flags
        let manual = HostTask::Update {
            release_id: "2.36.0+abc".into(),
            sha256: sha.clone(),
            command_id: CMD.into(),
            deadline: None,
            index: true,
            manual: true,
        };
        put(d, file, "release");
        calls(d);
        must(h.perform(&manual));
        let c = calls(d);
        assert!(c.contains("verify /opt/madmin/state/downloads/2.36.0+abc.release\n"), "{c}");
        assert!(c.contains("--command-id=0123456789ab --no-manager\n") && !c.contains("--from-repo"), "{c}");

        let confirm = HostTask::UpdateConfirm { release_id: "2.36.0+abc".into() };
        assert!(!must(h.perform(&confirm)).changed);
        put(d, "opt/madmin/state/update.json", r#"{"result": "verifying", "release_id": "2.36.0+abc"}"#);
        assert!(must(h.perform(&confirm)).changed);
        assert_eq!(must(std::fs::read(d.join("opt/madmin/state/update-confirm"))), b"2.36.0+abc");
    }

    #[test]
    fn os_actions() {
        let t = must(tempfile::tempdir());
        let d = t.path();
        let h = machine(d);
        let upgrade = HostTask::Upgrade { command_id: CMD.into(), scope: UpgradeScope::Security };
        assert_eq!(must(h.perform(&upgrade)).unit.as_deref(), Some("madmin-os-01234567"));
        assert!(calls(d).contains("os-upgrade --scope=security --job=/opt/madmin/state/os-0123456789ab.json"));
        put(d, "opt/madmin/state/os-0123456789ab.json", r#"{"state": "running"}"#);
        // asked again after a restart of MADMIN: the job goes on
        assert!(!must(h.perform(&upgrade)).changed);
        assert_eq!(h.state(&HostStateQuery { job: Some(CMD.into()) }).job["state"], "running");
        assert_eq!(h.state(&HostStateQuery { job: None }), HostStateReply::default());

        let reboot = HostTask::Reboot { delay_minutes: 5, reason: "new kernel".into() };
        put(d, "python3.sh", r#"echo log; echo '{"at": 1800000000, "kernel_trial": "7.0.0-12-generic"}'"#);
        let r = must(h.perform(&reboot));
        assert_eq!((r.reboot_at, r.kernel_trial.as_deref()), (Some(1_800_000_000), Some("7.0.0-12-generic")));
        assert!(calls(d).contains("reboot --delay=5 --reason=new kernel"));
        put(d, "python3.sh", "echo 'ERROR: another update is running' >&2; exit 1");
        assert!(h.perform(&reboot).is_err_and(|e| matches!(HostError::from(e), HostError::Busy(_))));
        calls(d);

        put(
            d,
            "needrestart.sh",
            "printf 'NEEDRESTART-SVC: madmin.service\\nNEEDRESTART-SVC: ssh.service\\nNEEDRESTART-SVC: dbus.service\\n\
             NEEDRESTART-SVC: x;y.service\\n'",
        );
        let restart = |s: Option<Vec<String>>| {
            must(h.perform(&HostTask::RestartServices { command_id: CMD.into(), services: s }))
        };
        assert_eq!(restart(None).services, ["dbus.service", "ssh.service", "madmin.service"]);
        assert!(calls(d).contains("--on-active=2 /bin/systemctl restart dbus.service ssh.service madmin.service"));
        assert_eq!(restart(Some(vec!["ssh.service".into(), "nginx.service".into()])).services, ["ssh.service"]);
        assert!(!restart(Some(vec!["nginx.service".into()])).changed);
        calls(d);

        let auto = |tz: &str| HostTask::Autoupdate { time: "03:30".into(), tz: tz.into(), randomize_minutes: 15 };
        assert!(h.perform(&auto("Europe/Rome")).is_err());
        put(d, "usr/share/zoneinfo/Europe/Rome", "");
        assert!(must(h.perform(&auto("Europe/Rome"))).changed);
        let text = must(std::fs::read_to_string(d.join(TIMER_DROPIN)));
        assert!(text.contains("\nOnCalendar=\nOnCalendar=*-*-* 03:30 Europe/Rome\nRandomizedDelaySec=15m\n"), "{text}");
        assert_eq!(calls(d), "systemctl daemon-reload\nsystemctl restart apt-daily-upgrade.timer\n");
        assert!(!must(h.perform(&auto("Europe/Rome"))).changed);
        put(d, "apt-get.sh", "echo 'E: no network' >&2; exit 100");
        assert_eq!(h.perform(&HostTask::Refresh {}), Err("apt-get update: E: no network".into()));
    }

    #[test]
    fn support_ssh() {
        let t = must(tempfile::tempdir());
        let d = t.path();
        let h = machine(d);
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.as_secs() as i64).unwrap_or(0);
        // the root-only authorization madmind requires for ssh_trust
        // (audit lead 1); in the test it is owned by the current user, which is
        // madmind's euid here (root in production).
        let arm = || {
            use std::os::unix::fs::PermissionsExt as _;
            let p = d.join(SSH_AUTHZ);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("{e}"));
            }
            std::fs::write(&p, b"ok").unwrap_or_else(|e| panic!("{e}"));
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap_or_else(|e| panic!("{e}"));
        };
        let trust = |k: &str| HostTask::SshTrust { ca: format!("ssh-ed25519 {k} manager") };
        let grant = HostTask::SshGrant { instance_id: "0f8f".into(), expires_at: now + 3600 };
        assert!(h.perform(&grant).is_err());
        // without the authorization, ssh_trust is refused (audit lead 1)
        assert!(h.perform(&trust("AAAA")).is_err_and(|e| e.contains("not authorized")));
        arm();
        assert!(must(h.perform(&trust("AAAA"))).changed);
        assert_eq!(calls(d), "sshd -t\nsystemctl try-reload-or-restart ssh.service\n");
        arm();
        assert!(!must(h.perform(&trust("AAAA"))).changed);
        // refused: the CA stays the one before
        put(d, "sshd.sh", "echo 'bad key' >&2; exit 255");
        arm();
        assert!(h.perform(&trust("BBBB")).is_err_and(|e| e.contains("bad key")));
        assert_eq!(must(std::fs::read_to_string(d.join(SSH_CA))), "ssh-ed25519 AAAA manager\n");
        // a grant more than 24h out is refused (audit lead 1)
        let too_long = HostTask::SshGrant { instance_id: "0f8f".into(), expires_at: now + 48 * 3600 };
        assert!(h.perform(&too_long).is_err_and(|e| e.contains("within")));
        assert!(must(h.perform(&grant)).changed);
        let principal = must(std::fs::read_to_string(d.join(SSH_PRINCIPALS).join("root")));
        assert!(principal.contains("from=\"127.0.0.1\" madmin-support-0f8f"), "{principal}");
        assert!(must(h.perform(&HostTask::SshRevoke {})).changed && !must(h.perform(&HostTask::SshRevoke {})).changed);
        // taking the trust away needs no authorization, giving it back does
        assert!(must(h.perform(&HostTask::SshForget {})).changed && !must(h.perform(&HostTask::SshForget {})).changed);
        assert!(h.perform(&trust("AAAA")).is_err_and(|e| e.contains("not authorized")));
        for f in [SSH_DROPIN, SSH_CA, SSH_PRINCIPALS] {
            assert!(!d.join(f).exists(), "{f}");
        }
    }
}
