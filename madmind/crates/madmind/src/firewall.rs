//! The firewall in the kernel (MADMIN 2 phase 2): table `inet madmin`,
//! loaded with `nft -f` in one transaction.
//!
//! - apply: compile, load, then keep the script as the boot copy
//!   (`/var/lib/madmind/firewall.nft`) and the table's stateless listing as
//!   the baseline. The same ruleset on an intact table changes nothing.
//! - repair: every [`REPAIR_INTERVAL`] the table is listed again; changed or
//!   missing, the applied script is loaded again and the repair counted.
//! - boot ([`boot`], `madmind fw-boot`): the boot copy, or the fail-closed
//!   table when there is none or it does not load.
//! - commit-confirm: a pending apply loads the ruleset but leaves the boot
//!   copy as it was (the last confirmed ruleset). Confirmed, it becomes the
//!   boot copy; not confirmed by its deadline ([`Firewall::expire`], every
//!   second), or found pending when madmind starts (marker file next to the
//!   boot copy), the boot copy is loaded again. The timer is madmind's own,
//!   so a change that cuts the panel off is undone even when nobody, not
//!   even the backend, can reach the machine any more.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use madmind_api::firewall::Ruleset;
use madmind_api::{
    CONFIRM_TIMEOUT_MAX, CONFIRM_TIMEOUT_MIN, CommitEvent, CommitOutcome, CommitReason, FirewallApplyReply,
    FirewallStatusReply, RuleCounter,
};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

pub const NFT: &str = "/usr/sbin/nft";
pub const STATE_PATH: &str = "/var/lib/madmind/firewall.nft";
pub const REPAIR_INTERVAL: Duration = Duration::from_secs(30);
pub const EXPIRE_INTERVAL: Duration = Duration::from_secs(1);
const NFT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug)]
pub enum FwError {
    /// The ruleset does not hold together.
    Invalid(String),
    /// nft refused it, or could not be run: nothing changed.
    Failed(String),
}

#[derive(Default)]
struct Inner {
    /// The script loaded by the last apply (or found in the boot copy).
    script: Option<String>,
    /// The same ruleset without the fast path: what the boot copy gets
    /// (at boot a device of the flowtable may not exist yet, and one missing
    /// device fails the whole load).
    boot_script: Option<String>,
    /// `nft -s list table inet madmin` right after loading it.
    baseline: Option<String>,
    applied_at: Option<u64>,
    repairs: u64,
    last_error: Option<String>,
    /// Unix time the loaded (unconfirmed) ruleset is rolled back at.
    pending_until: Option<u64>,
    last_commit: Option<CommitEvent>,
    /// The IR of the loaded script, and of the boot copy (the confirmed one):
    /// what the sessions are judged against.
    ruleset: Option<Ruleset>,
    confirmed: Option<Ruleset>,
}

pub struct Firewall {
    nft: PathBuf,
    state: PathBuf,
    inner: Mutex<Inner>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Firewall {
    pub fn new(nft: PathBuf, state: PathBuf) -> Self {
        Self { nft, state, inner: Mutex::new(Inner::default()) }
    }

    /// Present while a ruleset waits for its confirmation.
    fn pending_marker(&self) -> PathBuf {
        self.state.with_extension("pending")
    }

    /// The IR of the boot copy (`firewall.json`).
    fn ir_path(&self) -> PathBuf {
        self.state.with_extension("json")
    }

    async fn read_ir(&self) -> Option<Ruleset> {
        let text = tokio::fs::read_to_string(self.ir_path()).await.ok()?;
        match serde_json::from_str::<Ruleset>(&text) {
            Ok(r) => Some(r),
            Err(e) => {
                warn!("firewall: {} unreadable: {e}", self.ir_path().display());
                None
            }
        }
    }

    /// The IR of the ruleset in the kernel, when madmind knows it.
    pub async fn loaded(&self) -> Option<Ruleset> {
        self.inner.lock().await.ruleset.clone()
    }

    /// At start: the boot copy is loaded again, so that what madmind
    /// watches is what it knows (the boot may have fallen back to the
    /// fail-closed table). No boot copy: nothing is managed yet.
    pub async fn start(&self) {
        // A ruleset left pending (madmind or the machine restarted before it
        // was confirmed): the boot copy below is the confirmed one
        let interrupted = tokio::fs::remove_file(self.pending_marker()).await.is_ok();
        if interrupted {
            warn!("firewall: an unconfirmed ruleset was pending, loading the confirmed one");
            self.inner.lock().await.last_commit =
                Some(CommitEvent { outcome: CommitOutcome::RolledBack, reason: CommitReason::Restart, at: now() });
            crate::events::system(
                crate::events::Level::Warning,
                "firewall.rolled_back",
                None,
                "unconfirmed ruleset rolled back (restart)".into(),
                crate::events::data([("reason", "restart")]),
            );
        }
        let script = match tokio::fs::read_to_string(&self.state).await {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                error!("firewall: reading {}: {e}", self.state.display());
                return;
            }
        };
        let mut inner = self.inner.lock().await;
        match self.load(&script).await {
            Ok(()) => {
                inner.baseline = self.listing().await.ok();
                inner.script = Some(script);
                inner.confirmed = self.read_ir().await;
                inner.ruleset = inner.confirmed.clone();
                crate::ctlog::follow(inner.ruleset.as_ref());
                info!("firewall: boot copy loaded");
            }
            Err(e) => {
                error!("firewall: boot copy does not load: {e}");
                inner.last_error = Some(e);
            }
        }
    }

    /// Load and confirm at once (or, while a ruleset is pending, load and
    /// leave it pending).
    pub async fn apply(&self, ruleset: &Ruleset) -> Result<FirewallApplyReply, FwError> {
        self.apply_with(ruleset, None).await
    }

    /// Load, to be confirmed within `timeout` seconds.
    pub async fn apply_pending(&self, ruleset: &Ruleset, timeout: u32) -> Result<FirewallApplyReply, FwError> {
        if !(CONFIRM_TIMEOUT_MIN..=CONFIRM_TIMEOUT_MAX).contains(&timeout) {
            return Err(FwError::Invalid(format!(
                "confirm_timeout must be {CONFIRM_TIMEOUT_MIN}..={CONFIRM_TIMEOUT_MAX} seconds"
            )));
        }
        self.apply_with(ruleset, Some(timeout)).await
    }

    async fn apply_with(&self, ruleset: &Ruleset, timeout: Option<u32>) -> Result<FirewallApplyReply, FwError> {
        let script = compile_present(ruleset)?;
        let boot_script = compile_boot(ruleset)?;
        let mut reply = FirewallApplyReply {
            changed: true,
            chains: ruleset.chains.len(),
            rules: ruleset.chains.iter().map(|c| c.rules.len()).sum(),
            sets: ruleset.sets.len(),
            elements: ruleset.sets.iter().map(|s| s.elements.len()).sum(),
            pending_until: None,
        };
        let mut inner = self.inner.lock().await;
        if inner.script.as_deref() == Some(script.as_str())
            && let (Some(baseline), Ok(listing)) = (&inner.baseline, self.listing().await)
            && *baseline == listing
        {
            // Nothing to load; a pending ruleset gets its full window again
            if let (Some(t), Some(_)) = (timeout, inner.pending_until) {
                self.set_pending(&mut inner, now() + u64::from(t)).await;
            }
            reply.changed = false;
            reply.pending_until = inner.pending_until;
            inner.ruleset = Some(ruleset.clone());
            crate::ctlog::follow(inner.ruleset.as_ref());
            // Loaded and confirmed (the boot copy) but its IR never saved
            // (from before 2.15): save it now, the sessions are judged by it
            if inner.pending_until.is_none() && inner.confirmed.is_none() {
                self.save_ir(&mut inner).await;
            }
            return Ok(reply);
        }
        // Something to go back to: the boot copy (the confirmed ruleset)
        let can_pend = inner.pending_until.is_some() || tokio::fs::metadata(&self.state).await.is_ok();
        if let Err(e) = self.load(&script).await {
            inner.last_error = Some(e.clone());
            return Err(FwError::Failed(e));
        }
        inner.baseline = self.listing().await.ok();
        inner.applied_at = Some(now());
        inner.last_error = None;
        inner.ruleset = Some(ruleset.clone());
        crate::ctlog::follow(inner.ruleset.as_ref());
        match (timeout, inner.pending_until) {
            (Some(t), _) if can_pend => self.set_pending(&mut inner, now() + u64::from(t)).await,
            // Loaded while pending: still to be confirmed, boot copy kept
            (None, Some(_)) => {}
            _ => self.save_boot_copy(&mut inner, &boot_script).await,
        }
        inner.script = Some(script);
        inner.boot_script = Some(boot_script);
        reply.pending_until = inner.pending_until;
        info!(
            chains = reply.chains,
            rules = reply.rules,
            sets = reply.sets,
            pending_until = reply.pending_until,
            "firewall applied"
        );
        Ok(reply)
    }

    async fn save_boot_copy(&self, inner: &mut Inner, script: &str) {
        if let Err(e) = write_state(&self.state, script).await {
            // Loaded all the same: the next boot loads the previous copy
            warn!("firewall: boot copy not saved: {e}");
            inner.last_error = Some(format!("boot copy not saved: {e}"));
            return;
        }
        self.save_ir(inner).await;
    }

    /// The loaded IR becomes the confirmed one, on disk too (the boot copy
    /// was just written).
    async fn save_ir(&self, inner: &mut Inner) {
        inner.confirmed = inner.ruleset.clone();
        let Some(ruleset) = &inner.ruleset else { return };
        match serde_json::to_string(ruleset) {
            Ok(text) => {
                if let Err(e) = write_state(&self.ir_path(), &text).await {
                    warn!("firewall: {} not saved: {e}", self.ir_path().display());
                }
            }
            Err(e) => warn!("firewall: IR not serializable: {e}"),
        }
    }

    async fn set_pending(&self, inner: &mut Inner, until: u64) {
        inner.pending_until = Some(until);
        if let Err(e) = write_state(&self.pending_marker(), &format!("{until}\n")).await {
            // The timer runs all the same; only a restart would not know
            warn!("firewall: pending marker not saved: {e}");
        }
    }

    async fn clear_pending(&self, inner: &mut Inner, outcome: CommitOutcome, reason: CommitReason) {
        inner.pending_until = None;
        inner.last_commit = Some(CommitEvent { outcome, reason, at: now() });
        if let Err(e) = tokio::fs::remove_file(self.pending_marker()).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            warn!("firewall: pending marker not removed: {e}");
        }
    }

    /// The pending ruleset becomes the confirmed one. False: none pending.
    pub async fn confirm(&self) -> Result<bool, FwError> {
        let mut inner = self.inner.lock().await;
        if inner.pending_until.is_none() {
            return Ok(false);
        }
        let Some(script) = inner.boot_script.clone().or_else(|| inner.script.clone()) else { return Ok(false) };
        write_state(&self.state, &script).await.map_err(|e| FwError::Failed(format!("boot copy not saved: {e}")))?;
        self.save_ir(&mut inner).await;
        self.clear_pending(&mut inner, CommitOutcome::Confirmed, CommitReason::Request).await;
        info!("firewall: pending ruleset confirmed");
        Ok(true)
    }

    /// Back to the confirmed ruleset (the boot copy). False: none pending.
    pub async fn rollback(&self, reason: CommitReason) -> Result<bool, FwError> {
        let mut inner = self.inner.lock().await;
        if inner.pending_until.is_none() {
            return Ok(false);
        }
        let confirmed = tokio::fs::read_to_string(&self.state)
            .await
            .map_err(|e| FwError::Failed(format!("reading {}: {e}", self.state.display())))?;
        if let Err(e) = self.load(&confirmed).await {
            error!("firewall: rollback failed: {e}");
            inner.last_error = Some(format!("rollback failed: {e}"));
            return Err(FwError::Failed(e));
        }
        inner.baseline = self.listing().await.ok();
        inner.applied_at = Some(now());
        inner.last_error = None;
        inner.script = Some(confirmed.clone());
        inner.boot_script = Some(confirmed);
        inner.ruleset = inner.confirmed.clone();
        crate::ctlog::follow(inner.ruleset.as_ref());
        self.clear_pending(&mut inner, CommitOutcome::RolledBack, reason).await;
        warn!(?reason, "firewall: rolled back to the confirmed ruleset");
        if reason != CommitReason::Request {
            // asked for: the backend records it; on its own: an event
            let why = if reason == CommitReason::Timeout { "timeout" } else { "restart" };
            crate::events::system(
                crate::events::Level::Warning,
                "firewall.rolled_back",
                None,
                format!("unconfirmed ruleset rolled back ({why})"),
                crate::events::data([("reason", why)]),
            );
        }
        Ok(true)
    }

    /// Roll back a pending ruleset whose deadline passed (at `at`).
    pub async fn expire_at(&self, at: u64) {
        let due = self.inner.lock().await.pending_until.is_some_and(|until| at >= until);
        if due && let Err(FwError::Failed(e) | FwError::Invalid(e)) = self.rollback(CommitReason::Timeout).await {
            error!("firewall: unconfirmed ruleset not rolled back: {e}");
        }
    }

    pub async fn expire(&self) {
        self.expire_at(now()).await;
    }

    /// Remove the table and the boot copy. True when there was a table.
    pub async fn clear(&self) -> Result<bool, FwError> {
        let mut inner = self.inner.lock().await;
        let present = self.listing().await.is_ok();
        if present {
            self.run(&["delete", "table", "inet", madmind_nft::TABLE], None).await.map_err(FwError::Failed)?;
        }
        match tokio::fs::remove_file(&self.state).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(FwError::Failed(format!("removing {}: {e}", self.state.display()))),
        }
        let _ = tokio::fs::remove_file(self.pending_marker()).await;
        let _ = tokio::fs::remove_file(self.ir_path()).await;
        *inner = Inner::default();
        if present {
            info!("firewall: table removed");
        }
        Ok(present)
    }

    pub async fn counters(&self) -> Result<Vec<RuleCounter>, FwError> {
        let _inner = self.inner.lock().await;
        if self.listing().await.is_err() {
            return Ok(Vec::new());
        }
        let text =
            self.run(&["-j", "list", "table", "inet", madmind_nft::TABLE], None).await.map_err(FwError::Failed)?;
        parse_counters(&text).map_err(FwError::Failed)
    }

    pub async fn status(&self) -> FirewallStatusReply {
        let inner = self.inner.lock().await;
        FirewallStatusReply {
            loaded: self.listing().await.is_ok(),
            managed: inner.script.is_some(),
            applied_at: inner.applied_at,
            repairs: inner.repairs,
            last_error: inner.last_error.clone(),
            pending_until: inner.pending_until,
            last_commit: inner.last_commit.clone(),
        }
    }

    /// One repair pass: the table as applied, or loaded again.
    pub async fn repair(&self) {
        let mut inner = self.inner.lock().await;
        let Some(script) = inner.script.clone() else { return };
        let listing = self.listing().await.ok();
        if listing.is_some() && listing == inner.baseline {
            return;
        }
        warn!(missing = listing.is_none(), "firewall: table inet madmin changed outside madmind, loading it again");
        // A device of the flowtable may be gone (the kernel drops it from
        // the table): compiled again for the devices there now
        let script = match inner.ruleset.as_ref().map(compile_present) {
            Some(Ok(s)) => s,
            _ => script,
        };
        match self.load(&script).await {
            Ok(()) => {
                inner.script = Some(script);
                inner.baseline = self.listing().await.ok();
                inner.repairs += 1;
                inner.last_error = None;
                let what = if listing.is_none() { "missing" } else { "changed" };
                crate::events::system(
                    crate::events::Level::Warning,
                    "firewall.repaired",
                    None,
                    format!("table inet madmin {what} outside madmind, loaded again"),
                    crate::events::data([("cause", what)]),
                );
            }
            Err(e) => {
                error!("firewall: repair failed: {e}");
                inner.last_error = Some(format!("repair failed: {e}"));
                crate::events::system(
                    crate::events::Level::Error,
                    "firewall.repair_failed",
                    None,
                    format!("table inet madmin not loaded again: {e}"),
                    crate::events::data([("error", &e)]),
                );
            }
        }
    }

    async fn load(&self, script: &str) -> Result<(), String> {
        self.run(&["-f", "-"], Some(script)).await.map(|_| ())
    }

    async fn listing(&self) -> Result<String, String> {
        self.run(&["-s", "list", "table", "inet", madmind_nft::TABLE], None).await
    }

    async fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        run_nft(&self.nft, args, stdin).await
    }
}

/// The script of `ruleset` with only the flowtable devices that exist now.
fn compile_present(ruleset: &Ruleset) -> Result<String, FwError> {
    let mut present;
    let ruleset = match &ruleset.flowtable {
        Some(ft) if ft.devices.iter().any(|d| !device_exists(d.as_str())) => {
            present = ruleset.clone();
            if let Some(ft) = present.flowtable.as_mut() {
                ft.devices.retain(|d| device_exists(d.as_str()));
            }
            &present
        }
        _ => ruleset,
    };
    madmind_nft::compile(ruleset).map_err(|e| FwError::Invalid(e.to_string()))
}

/// The script of `ruleset` without the fast path (boot copy).
fn compile_boot(ruleset: &Ruleset) -> Result<String, FwError> {
    if ruleset.flowtable.is_none() {
        return madmind_nft::compile(ruleset).map_err(|e| FwError::Invalid(e.to_string()));
    }
    let mut plain = ruleset.clone();
    plain.flowtable = None;
    madmind_nft::compile(&plain).map_err(|e| FwError::Invalid(e.to_string()))
}

fn device_exists(name: &str) -> bool {
    Path::new("/sys/class/net").join(name).exists()
}

async fn run_nft(nft: &Path, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
    let mut child = Command::new(nft)
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("{}: {e}", nft.display()))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let text = text.to_owned();
        // Written apart from the read, so that a long error cannot block both
        tokio::spawn(async move {
            let _ = pipe.write_all(text.as_bytes()).await;
            let _ = pipe.shutdown().await;
        });
    }
    let output = tokio::time::timeout(NFT_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("nft did not finish within {}s", NFT_TIMEOUT.as_secs()))?
        .map_err(|e| format!("nft: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(nft_error(&String::from_utf8_lossy(&output.stderr)))
    }
}

/// nft's error, short enough for a log line and an API answer.
fn nft_error(stderr: &str) -> String {
    let text: String = stderr.lines().filter(|l| !l.trim().is_empty()).take(6).collect::<Vec<_>>().join(" | ");
    if text.is_empty() { "nft failed".into() } else { text.chars().take(1000).collect() }
}

/// Atomic, 0600, in a 0700 directory.
async fn write_state(path: &Path, script: &str) -> Result<(), String> {
    let path = path.to_path_buf();
    let script = script.to_owned();
    tokio::task::spawn_blocking(move || write_state_sync(&path, &script))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn write_state_sync(path: &Path, script: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    file.write_all(script.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(dir)?.sync_all()
}

/// Rules with a comment and a counter in `nft -j list table` output.
pub fn parse_counters(json: &str) -> Result<Vec<RuleCounter>, String> {
    let doc: serde_json::Value = serde_json::from_str(json).map_err(|e| format!("nft -j: {e}"))?;
    let mut out = Vec::new();
    for item in doc.get("nftables").and_then(|v| v.as_array()).into_iter().flatten() {
        let Some(rule) = item.get("rule") else { continue };
        let Some(comment) = rule.get("comment").and_then(|v| v.as_str()) else { continue };
        let counter = rule.get("expr").and_then(|v| v.as_array()).into_iter().flatten().find_map(|e| e.get("counter"));
        let Some(counter) = counter else { continue };
        out.push(RuleCounter {
            chain: rule.get("chain").and_then(|v| v.as_str()).unwrap_or_default().to_owned(),
            comment: comment.to_owned(),
            packets: counter.get("packets").and_then(serde_json::Value::as_u64).unwrap_or(0),
            bytes: counter.get("bytes").and_then(serde_json::Value::as_u64).unwrap_or(0),
        });
    }
    Ok(out)
}

/// `madmind fw-boot`: the boot copy, or the fail-closed table. Ok(true) when
/// the boot copy was loaded, Ok(false) for the fail-closed table.
pub fn boot(nft: &Path, state: &Path) -> anyhow::Result<bool> {
    use anyhow::{Context as _, bail};
    let load = |args: &[&str], stdin: Option<&str>| -> Result<(), String> {
        use std::io::Write as _;
        let mut child = std::process::Command::new(nft)
            .args(args)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{}: {e}", nft.display()))?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            pipe.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
        }
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        if output.status.success() { Ok(()) } else { Err(nft_error(&String::from_utf8_lossy(&output.stderr))) }
    };
    if state.exists() {
        let path = state.to_str().context("state path is not UTF-8")?;
        match load(&["-f", path], None) {
            Ok(()) => return Ok(true),
            Err(e) => eprintln!("madmind: {} does not load ({e}), loading the fail-closed table", state.display()),
        }
    }
    if let Err(e) = load(&["-f", "-"], Some(&madmind_nft::fail_closed())) {
        bail!("fail-closed table does not load: {e}");
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_from_nft_json() {
        let json = r#"{"nftables":[{"metainfo":{"version":"1.1.3"}},
            {"table":{"family":"inet","name":"madmin","handle":1}},
            {"rule":{"family":"inet","table":"madmin","chain":"input","handle":4,"comment":"ID_a",
              "expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"eth0"}},
                      {"counter":{"packets":7,"bytes":420}},{"accept":null}]}},
            {"rule":{"family":"inet","table":"madmin","chain":"input","handle":5,"comment":"MADMIN_IPV6_UNMANAGED",
              "expr":[{"accept":null}]}},
            {"rule":{"family":"inet","table":"madmin","chain":"input","handle":6,
              "expr":[{"counter":{"packets":1,"bytes":1}},{"drop":null}]}}]}"#;
        let got = parse_counters(json).unwrap_or_default();
        assert_eq!(got, vec![RuleCounter { chain: "input".into(), comment: "ID_a".into(), packets: 7, bytes: 420 }]);
        assert!(parse_counters("not json").is_err());
    }

    #[test]
    fn state_written_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let path = dir.path().join("sub/firewall.nft");
        write_state_sync(&path, "table inet madmin\n").unwrap_or_else(|e| panic!("write: {e}"));
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), "table inet madmin\n");
        let mode = std::fs::metadata(&path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o600);
        let dmode = std::fs::metadata(dir.path().join("sub")).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(dmode, 0o700);
    }

    /// An nft stand-in: `-f -` keeps the script as the table, `-s list`
    /// prints it, `delete` removes it.
    fn fake_nft(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("nft");
        let script = "#!/bin/sh\nT=\"$(dirname \"$0\")/table\"\ncase \"$1\" in\n  -f) cat > \"$T\" ;;\n  -s) [ -f \"$T\" ] && cat \"$T\" || exit 1 ;;\n  -j) echo '{\"nftables\":[]}' ;;\n  delete) rm -f \"$T\" ;;\nesac\n";
        std::fs::write(&path, script).unwrap_or_else(|e| panic!("fake nft: {e}"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
        path
    }

    fn ruleset(port: u16) -> Ruleset {
        serde_json::from_str(&format!(
            r#"{{"chains":[{{"name":"input","hook":"input","rules":[{{"proto":"tcp","dport":["{port}"],"action":{{"type":"accept"}}}}]}}]}}"#
        ))
        .unwrap_or_else(|e| panic!("ruleset: {e}"))
    }

    fn table(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("table")).unwrap_or_default()
    }

    #[tokio::test]
    async fn pending_confirm_and_rollback() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let state = dir.path().join("state/firewall.nft");
        let fw = Firewall::new(fake_nft(dir.path()), state.clone());
        let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();

        // Without a boot copy there is nothing to go back to: confirmed at once
        let r = fw.apply_pending(&ruleset(22), 60).await.unwrap_or_else(|e| panic!("{e:?}"));
        assert!(r.changed && r.pending_until.is_none());
        let confirmed = read(&state);
        assert!(confirmed.contains("dport 22"));

        // Pending: loaded, boot copy and marker as they were / present
        let r = fw.apply_pending(&ruleset(7443), 60).await.unwrap_or_else(|e| panic!("{e:?}"));
        assert!(r.pending_until.is_some());
        assert!(table(dir.path()).contains("dport 7443"));
        assert_eq!(read(&state), confirmed);
        assert!(state.with_extension("pending").exists());
        // A plain apply while pending stays pending, boot copy untouched
        let r = fw.apply(&ruleset(8443)).await.unwrap_or_else(|e| panic!("{e:?}"));
        assert!(r.pending_until.is_some() && table(dir.path()).contains("dport 8443"));
        assert_eq!(read(&state), confirmed);

        // Not yet due: nothing; due: the confirmed ruleset again
        let until = fw.status().await.pending_until.unwrap_or_default();
        fw.expire_at(until - 1).await;
        assert!(table(dir.path()).contains("dport 8443"));
        fw.expire_at(until).await;
        assert_eq!(table(dir.path()), confirmed);
        let status = fw.status().await;
        assert!(status.pending_until.is_none());
        assert_eq!(
            status.last_commit.map(|c| (c.outcome, c.reason)),
            Some((CommitOutcome::RolledBack, CommitReason::Timeout))
        );
        assert!(!state.with_extension("pending").exists());
        assert!(matches!(fw.rollback(CommitReason::Request).await, Ok(false)));
        assert!(matches!(fw.confirm().await, Ok(false)));

        // Confirmed: becomes the boot copy
        fw.apply_pending(&ruleset(9000), 60).await.unwrap_or_else(|e| panic!("{e:?}"));
        assert!(matches!(fw.confirm().await, Ok(true)));
        assert!(read(&state).contains("dport 9000"));
        assert!(!state.with_extension("pending").exists());
        assert_eq!(fw.status().await.last_commit.map(|c| c.outcome), Some(CommitOutcome::Confirmed));

        // Out of range
        assert!(matches!(fw.apply_pending(&ruleset(1), 5).await, Err(FwError::Invalid(_))));
    }

    #[tokio::test]
    async fn restart_while_pending_loads_the_confirmed_ruleset() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let state = dir.path().join("firewall.nft");
        let nft = fake_nft(dir.path());
        let fw = Firewall::new(nft.clone(), state.clone());
        fw.apply(&ruleset(22)).await.unwrap_or_else(|e| panic!("{e:?}"));
        fw.apply_pending(&ruleset(7443), 600).await.unwrap_or_else(|e| panic!("{e:?}"));
        drop(fw);
        let fw = Firewall::new(nft, state.clone());
        fw.start().await;
        assert!(table(dir.path()).contains("dport 22") && !table(dir.path()).contains("7443"));
        let status = fw.status().await;
        assert!(status.pending_until.is_none());
        assert_eq!(
            status.last_commit.map(|c| (c.outcome, c.reason)),
            Some((CommitOutcome::RolledBack, CommitReason::Restart))
        );
        assert!(!state.with_extension("pending").exists());
    }

    #[tokio::test]
    async fn without_nft_nothing_changes() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let state = dir.path().join("firewall.nft");
        let fw = Firewall::new(dir.path().join("no-nft"), state.clone());
        let ruleset: Ruleset = serde_json::from_str(
            r#"{"chains":[{"name":"input","hook":"input","rules":[{"iif":"lo","action":{"type":"accept"}}]}]}"#,
        )
        .unwrap_or_default();
        assert!(matches!(fw.apply(&ruleset).await, Err(FwError::Failed(_))));
        assert!(!state.exists());
        let status = fw.status().await;
        assert!(!status.loaded && !status.managed && status.last_error.is_some());
        let bad: Ruleset = serde_json::from_str(
            r#"{"chains":[{"name":"input","hook":"input","rules":[{"action":{"type":"jump","chain":"x"}}]}]}"#,
        )
        .unwrap_or_default();
        assert!(matches!(fw.apply(&bad).await, Err(FwError::Invalid(_))));
    }
}
