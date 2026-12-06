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

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use madmind_api::firewall::Ruleset;
use madmind_api::{FirewallApplyReply, FirewallStatusReply, RuleCounter};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

pub const NFT: &str = "/usr/sbin/nft";
pub const STATE_PATH: &str = "/var/lib/madmind/firewall.nft";
pub const REPAIR_INTERVAL: Duration = Duration::from_secs(30);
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
    /// `nft -s list table inet madmin` right after loading it.
    baseline: Option<String>,
    applied_at: Option<u64>,
    repairs: u64,
    last_error: Option<String>,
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

    /// At start: the boot copy is loaded again, so that what madmind
    /// watches is what it knows (the boot may have fallen back to the
    /// fail-closed table). No boot copy: nothing is managed yet.
    pub async fn start(&self) {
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
                info!("firewall: boot copy loaded");
            }
            Err(e) => {
                error!("firewall: boot copy does not load: {e}");
                inner.last_error = Some(e);
            }
        }
    }

    pub async fn apply(&self, ruleset: &Ruleset) -> Result<FirewallApplyReply, FwError> {
        let script = madmind_nft::compile(ruleset).map_err(|e| FwError::Invalid(e.to_string()))?;
        let mut reply = FirewallApplyReply {
            changed: true,
            chains: ruleset.chains.len(),
            rules: ruleset.chains.iter().map(|c| c.rules.len()).sum(),
            sets: ruleset.sets.len(),
            elements: ruleset.sets.iter().map(|s| s.elements.len()).sum(),
        };
        let mut inner = self.inner.lock().await;
        if inner.script.as_deref() == Some(script.as_str())
            && let (Some(baseline), Ok(listing)) = (&inner.baseline, self.listing().await)
            && *baseline == listing
        {
            reply.changed = false;
            return Ok(reply);
        }
        if let Err(e) = self.load(&script).await {
            inner.last_error = Some(e.clone());
            return Err(FwError::Failed(e));
        }
        inner.baseline = self.listing().await.ok();
        inner.applied_at = Some(now());
        inner.last_error = None;
        if let Err(e) = write_state(&self.state, &script).await {
            // Loaded all the same: the next boot loads the previous copy
            warn!("firewall: boot copy not saved: {e}");
            inner.last_error = Some(format!("boot copy not saved: {e}"));
        }
        inner.script = Some(script);
        info!(chains = reply.chains, rules = reply.rules, sets = reply.sets, "firewall applied");
        Ok(reply)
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
        match self.load(&script).await {
            Ok(()) => {
                inner.baseline = self.listing().await.ok();
                inner.repairs += 1;
                inner.last_error = None;
            }
            Err(e) => {
                error!("firewall: repair failed: {e}");
                inner.last_error = Some(format!("repair failed: {e}"));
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
    let tmp = dir.join(".firewall.nft.tmp");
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
