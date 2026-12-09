//! Work madmind's sandbox does not allow, in a transient unit (systemd-run):
//! a fixed command, or this same binary started as `madmind <task>` with the
//! task as JSON on its standard input (never on a command line: it may hold
//! a private key).

use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::sysutil::{self, Output};

const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";

/// `systemd-run --wait --pipe` with the given properties; the unit is killed
/// a little before `timeout`.
pub fn run(props: &[&str], command: &[&str], input: Option<Vec<u8>>, timeout: Duration) -> Result<Output, String> {
    let max = format!("RuntimeMaxSec={}", timeout.as_secs().saturating_sub(5).max(1));
    let mut args = vec!["--wait", "--pipe", "--quiet", "--collect"];
    for p in props.iter().copied().chain([max.as_str()]) {
        args.extend(["-p", p]);
    }
    args.push("--");
    args.extend(command);
    sysutil::run_with_input(Path::new(SYSTEMD_RUN), &args, input, timeout)
}

/// `madmind <command>` in a transient unit: `task` in, its reply out.
pub fn run_self<T: Serialize, R: DeserializeOwned>(
    command: &str,
    task: &T,
    props: &[&str],
    timeout: Duration,
) -> Result<R, String> {
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let exe = exe.to_str().ok_or("own path: not UTF-8")?;
    let json = serde_json::to_vec(task).map_err(|e| e.to_string())?;
    let out = run(props, &[exe, command], Some(json), timeout)?;
    if !out.success {
        let why = out.stderr.strip_prefix("madmind: ").unwrap_or(&out.stderr);
        return Err(if why.is_empty() { format!("{command}: failed") } else { why.to_string() });
    }
    serde_json::from_str(&out.stdout).map_err(|e| format!("{command}: unreadable answer: {e}"))
}

/// The other side of [`run_self`]: the task from standard input.
pub fn read_task<T: DeserializeOwned>() -> Result<T, String> {
    use std::io::Read as _;
    let mut text = String::new();
    std::io::stdin().take(16 << 20).read_to_string(&mut text).map_err(|e| format!("stdin: {e}"))?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}
