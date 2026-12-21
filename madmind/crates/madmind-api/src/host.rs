//! The machine MADMIN runs on (`host_task`, `host_query`, `host_state`):
//! MADMIN's own update, the OS packages, the reboot, the automatic updates'
//! time, OpenSSH for the manager's support access.
//!
//! The caller names an action and its typed values: a release by its id
//! (never a path or a URL), an upgrade by its scope (never a package), a
//! service only among those needrestart lists.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const REBOOT_DELAY_MAX: u32 = 24 * 60;
pub const RANDOMIZE_MAX: u32 = 180;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeScope {
    Security,
    All,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostTask {
    /// Take `<release_id>.release` from the backend's downloads, check its
    /// hash and signature and start its installation in a unit of its own.
    Update {
        release_id: String,
        sha256: String,
        command_id: String,
        /// The updater's health gate, seconds.
        deadline: Option<u32>,
        /// The repository's signed release index (`index.json` and
        /// `index.json.sig`) is next to the release in the downloads: the
        /// updater checks the release against it.
        #[serde(default)]
        index: bool,
        /// A file the local administrator uploaded, not one from a
        /// repository: installed like root would by hand (no `--from-repo`,
        /// so no index needed; signature, downgrade and the rest still apply),
        /// with a health gate that does not wait for the manager.
        #[serde(default)]
        manual: bool,
    },
    /// The release being verified is fine (the manager saw it).
    UpdateConfirm {
        release_id: String,
    },
    /// `apt-get update`.
    Refresh {},
    /// Start an OS upgrade in a unit of its own; nothing to do when the job of
    /// this command exists already (`host_state` follows it).
    Upgrade {
        command_id: String,
        scope: UpgradeScope,
    },
    /// Reboot, the newest kernel on trial.
    Reboot {
        delay_minutes: u32,
        reason: String,
    },
    RebootCancel {},
    /// The kernel on trial is fine: the default from now on.
    KernelConfirm {
        kernel: String,
    },
    /// Restart services that run outdated libraries: those needrestart lists
    /// (all of them, or the named ones among them).
    RestartServices {
        command_id: String,
        services: Option<Vec<String>>,
    },
    /// When the automatic security updates run.
    Autoupdate {
        time: String,
        tz: String,
        randomize_minutes: u32,
    },
    /// OpenSSH accepts user certificates of this CA (the manager's), for the
    /// principals an open grant lists.
    SshTrust {
        ca: String,
    },
    /// Root accepts the instance's support principal until `expires_at` (unix
    /// time), only from 127.0.0.1.
    SshGrant {
        instance_id: String,
        expires_at: i64,
    },
    SshRevoke {},
    /// No grant, no CA: OpenSSH as it was.
    SshForget {},
}

fn word(s: &str, max: usize, extra: &str) -> bool {
    !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// A release or command id, safe as a file name.
fn id(s: &str, max: usize) -> bool {
    word(s, max, "._+-") && !s.starts_with(['.', '-'])
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_service(s: &str) -> bool {
    s.strip_suffix(".service").is_some_and(|n| word(n, 200, "@._:-") && !n.starts_with('-'))
}

fn valid_time(s: &str) -> bool {
    let Some((h, m)) = s.split_once(':') else { return false };
    let two = |t: &str, below: u8| t.len() == 2 && word(t, 2, "") && t.parse::<u8>().is_ok_and(|n| n < below);
    two(h, 24) && two(m, 60)
}

/// `Area/City`, never a path out of the zones' directory.
fn valid_tz(s: &str) -> bool {
    s.len() <= 60 && s.split('/').count() <= 3 && s.split('/').all(|p| word(p, 60, "_+-") && !p.starts_with('-'))
}

/// One OpenSSH public key on one line.
fn valid_ssh_key(s: &str) -> bool {
    let fields: Vec<&str> = s.split(' ').collect();
    s.len() <= 4096
        && !s.contains(|c: char| c.is_control())
        && fields.len() >= 2
        && word(fields[0], 64, "-@.")
        && word(fields[1], 4000, "+/=")
}

impl HostTask {
    pub fn check(&self) -> Result<(), String> {
        let ok = |good: bool, what: &str| if good { Ok(()) } else { Err(format!("{what}: not valid")) };
        match self {
            Self::Update { release_id, sha256, command_id, deadline, .. } => {
                ok(id(release_id, 80), "release_id")?;
                ok(hex(sha256, 64), "sha256")?;
                ok(id(command_id, 64) && command_id.len() >= 8, "command_id")?;
                ok(deadline.is_none_or(|d| (60..=3600).contains(&d)), "deadline")
            }
            Self::UpdateConfirm { release_id } => ok(id(release_id, 80), "release_id"),
            Self::Upgrade { command_id, .. } => ok(id(command_id, 64) && command_id.len() >= 8, "command_id"),
            Self::Reboot { delay_minutes, reason } => {
                ok(*delay_minutes <= REBOOT_DELAY_MAX, "delay_minutes")?;
                ok(!reason.is_empty() && reason.chars().count() <= 400 && !reason.contains(char::is_control), "reason")
            }
            Self::KernelConfirm { kernel } => ok(id(kernel, 120) || word(kernel, 120, "._+~-"), "kernel"),
            Self::RestartServices { command_id, services } => {
                ok(id(command_id, 64) && command_id.len() >= 8, "command_id")?;
                let names = services.as_deref().unwrap_or_default();
                ok(names.len() <= 100 && names.iter().all(|s| valid_service(s)), "services")
            }
            Self::Autoupdate { time, tz, randomize_minutes } => {
                ok(valid_time(time), "time")?;
                ok(valid_tz(tz), "tz")?;
                ok(*randomize_minutes <= RANDOMIZE_MAX, "randomize_minutes")
            }
            Self::SshTrust { ca } => ok(valid_ssh_key(ca), "ca"),
            Self::SshGrant { instance_id, expires_at } => {
                ok(word(instance_id, 64, "-"), "instance_id")?;
                ok((0..253_402_300_800).contains(expires_at), "expires_at")
            }
            Self::Refresh {} | Self::RebootCancel {} | Self::SshRevoke {} | Self::SshForget {} => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HostReply {
    /// Something was done.
    pub changed: bool,
    /// The unit that goes on with the work.
    pub unit: Option<String>,
    /// Services being restarted.
    pub services: Vec<String>,
    /// Unix time of the reboot, when it has a delay.
    pub reboot_at: Option<i64>,
    /// The kernel the reboot tries.
    pub kernel_trial: Option<String>,
}

/// A command only root can run, or that has to run out of MADMIN's own
/// sandbox to tell the truth; its output as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "what", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostQuery {
    /// `sshd -T`.
    Sshd {},
    /// `needrestart -b -r l`.
    Needrestart {},
    /// `apt-get -s --with-new-pkgs upgrade`.
    Upgrades {},
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HostQueryReply {
    /// False when the program is not there.
    pub installed: bool,
    pub success: bool,
    pub output: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostStateQuery {
    /// The upgrade job of this command, too.
    pub job: Option<String>,
}

impl HostStateQuery {
    pub fn check(&self) -> Result<(), String> {
        if self.job.as_deref().is_none_or(|j| id(j, 64)) { Ok(()) } else { Err("job: not valid".into()) }
    }
}

/// The updater's own files (JSON), null when there is none.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HostStateReply {
    /// The last MADMIN update.
    pub update: Value,
    /// The last kernel trial.
    pub kernel: Value,
    pub job: Value,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn values() {
        let check = |v: Value| serde_json::from_value::<HostTask>(v).map_err(|e| e.to_string()).and_then(|t| t.check());
        let sha = "a".repeat(64);
        for good in [
            json!({"action": "update", "release_id": "2.36.0+0123abc", "sha256": sha, "command_id": "0123456789ab"}),
            json!({"action": "update", "release_id": "a", "sha256": sha, "command_id": "01234567", "index": true}),
            json!({"action": "update", "release_id": "a", "sha256": sha, "command_id": "01234567", "manual": true}),
            json!({"action": "upgrade", "command_id": "0123456789ab", "scope": "security"}),
            json!({"action": "reboot", "delay_minutes": 5, "reason": "kernel (è ora)"}),
            json!({"action": "kernel_confirm", "kernel": "7.0.0-12-generic"}),
            json!({"action": "restart_services", "command_id": "0123456789ab", "services": ["user@0.service"]}),
            json!({"action": "restart_services", "command_id": "0123456789ab"}),
            json!({"action": "autoupdate", "time": "03:30", "tz": "America/Argentina/Buenos_Aires", "randomize_minutes": 30}),
            json!({"action": "autoupdate", "time": "23:59", "tz": "UTC", "randomize_minutes": 0}),
            json!({"action": "ssh_trust", "ca": "ssh-ed25519 AAAAC3Nza+/= manager ca"}),
            json!({"action": "ssh_grant", "instance_id": "0f8fad5b-d9cb", "expires_at": 1_800_000_000}),
            json!({"action": "ssh_revoke"}),
        ] {
            assert_eq!(check(good.clone()), Ok(()), "{good}");
        }
        for bad in [
            json!({"action": "update", "release_id": "../x", "sha256": sha, "command_id": "0123456789ab"}),
            json!({"action": "update", "release_id": "a/b", "sha256": sha, "command_id": "0123456789ab"}),
            json!({"action": "update", "release_id": "a", "sha256": "A", "command_id": "0123456789ab"}),
            json!({"action": "update", "release_id": "a", "sha256": sha, "command_id": "--x45678"}),
            json!({"action": "update", "release_id": "a", "sha256": sha, "command_id": "01234567", "index": "x"}),
            json!({"action": "upgrade", "command_id": "0123456789ab", "scope": "nginx"}),
            json!({"action": "reboot", "delay_minutes": 5, "reason": "a\nb"}),
            json!({"action": "reboot", "delay_minutes": 5000, "reason": "a"}),
            json!({"action": "restart_services", "command_id": "0123456789ab", "services": ["ssh.socket"]}),
            json!({"action": "restart_services", "command_id": "0123456789ab", "services": ["--now.service"]}),
            json!({"action": "autoupdate", "time": "24:00", "tz": "UTC", "randomize_minutes": 0}),
            json!({"action": "autoupdate", "time": "+1:00", "tz": "UTC", "randomize_minutes": 0}),
            json!({"action": "autoupdate", "time": "03:00", "tz": "../../etc/passwd", "randomize_minutes": 0}),
            json!({"action": "ssh_trust", "ca": "ssh-ed25519 AAAA\nssh-ed25519 BBBB"}),
            json!({"action": "ssh_trust", "ca": "ssh-ed25519"}),
            json!({"action": "ssh_grant", "instance_id": "a b", "expires_at": 1}),
            json!({"action": "run", "command": "id"}),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
        assert!(HostStateQuery { job: Some("../update".into()) }.check().is_err());
        assert!(HostStateQuery { job: None }.check().is_ok());
    }
}
