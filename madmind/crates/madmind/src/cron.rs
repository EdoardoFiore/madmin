//! Root's crontab (`cron`). A job can only run a script that an operator put
//! in the scripts directory: root's own, writable by no one else.
//!
//! Runs in a transient unit (`madmind cron-task`): crontab writes its spool.

use std::path::PathBuf;
use std::time::Duration;

use madmind_api::panel::{CronReply, CronTask};
use tracing::info;

use crate::{sysutil, transient};

const TIMEOUT: Duration = Duration::from_secs(40);
const CMD_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn run(task: CronTask) -> Result<CronReply, String> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = LOCK.lock().await;
    let change = !matches!(task, CronTask::Read {});
    let what = format!("{task:?}");
    let reply = tokio::task::spawn_blocking(move || {
        let props = [
            "ProtectSystem=yes",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETGID CAP_SETUID",
        ];
        transient::run_self("cron-task", &task, &props, TIMEOUT)
    })
    .await
    .map_err(|e| format!("crontab: {e}"))??;
    if change {
        info!("root's crontab changed: {what}");
    }
    Ok(reply)
}

/// The `cron-task` command, inside the transient unit.
pub fn command() -> Result<String, String> {
    let task: CronTask = transient::read_task()?;
    task.check()?;
    let cron = Cron { crontab: "/usr/bin/crontab".into(), scripts: "/opt/madmin/cron-scripts".into(), owner: 0 };
    serde_json::to_string(&cron.perform(&task)?).map_err(|e| e.to_string())
}

struct Cron {
    crontab: PathBuf,
    scripts: PathBuf,
    /// Who must own the scripts (root; the user of the tests).
    owner: u32,
}

/// As Python's shlex.quote: what the panel shows is what it always showed.
fn quote(s: &str) -> String {
    let safe = !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"@%+=:,./-_".contains(&b));
    if safe { s.to_string() } else { format!("'{}'", s.replace('\'', "'\"'\"'")) }
}

/// A job: five fields and a command.
fn is_job(line: &str) -> bool {
    !line.starts_with('#') && line.split_whitespace().count() >= 6
}

impl Cron {
    fn read(&self) -> Result<Vec<String>, String> {
        let out = sysutil::run(&self.crontab, &["-u", "root", "-l"], CMD_TIMEOUT)?;
        if !out.success {
            if out.stderr.to_lowercase().contains("no crontab") {
                return Ok(Vec::new());
            }
            return Err(format!("crontab: {}", out.stderr));
        }
        Ok(out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect())
    }

    fn write(&self, lines: &[String]) -> Result<(), String> {
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let out = sysutil::run_with_input(&self.crontab, &["-u", "root", "-"], Some(text.into_bytes()), CMD_TIMEOUT)?;
        if out.success { Ok(()) } else { Err(format!("crontab: {}", out.stderr)) }
    }

    fn job(&self, schedule: &str, script: &str, args: &[String]) -> Result<String, String> {
        use std::os::unix::fs::MetadataExt as _;
        let path = self.scripts.join(script);
        for p in [self.scripts.as_path(), path.as_path()] {
            let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
            if m.uid() != self.owner || m.mode() & 0o022 != 0 {
                return Err(format!("{}: must belong to root and be writable by root only", p.display()));
            }
            if p == path && !(m.is_file() && m.mode() & 0o100 != 0) {
                return Err(format!("{}: not an executable file", p.display()));
            }
        }
        let path = path.to_str().ok_or("script: not UTF-8")?;
        let mut line = format!("{schedule} {}", quote(path));
        for a in args {
            line.push(' ');
            line.push_str(&quote(a));
        }
        Ok(line)
    }

    fn perform(&self, task: &CronTask) -> Result<CronReply, String> {
        let mut lines = self.read()?;
        // the line the caller saw, still where it was
        let at = |lines: &[String], index: usize, line: &str| match lines.get(index) {
            Some(l) if l == line => Ok(()),
            _ => Err("the crontab has changed meanwhile: reload it".to_string()),
        };
        match task {
            CronTask::Read {} => return Ok(CronReply { lines }),
            CronTask::Add { schedule, script, args } => lines.push(self.job(schedule, script, args)?),
            CronTask::Update { index, line, schedule, script, args } => {
                at(&lines, *index, line)?;
                let job = self.job(schedule, script, args)?;
                // a job switched off stays off
                lines[*index] = if line.starts_with('#') { format!("# {job}") } else { job };
            }
            CronTask::Delete { index, line } => {
                at(&lines, *index, line)?;
                lines.remove(*index);
            }
            CronTask::Toggle { index, line } => {
                at(&lines, *index, line)?;
                let new = match line.strip_prefix('#') {
                    Some(job) => job.trim().to_string(),
                    None => format!("# {line}"),
                };
                if !is_job(if line.starts_with('#') { &new } else { line }) {
                    return Err("this line is not a job".into());
                }
                lines[*index] = new;
            }
        }
        // crontab checks the whole file: one it refuses changes nothing
        self.write(&lines)?;
        Ok(CronReply { lines: self.read()? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    fn script(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn jobs() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let d = dir.path();
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        let scripts = d.join("scripts");
        std::fs::create_dir(&scripts).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&scripts, std::fs::Permissions::from_mode(0o755)).unwrap_or_else(|e| panic!("{e}"));
        script(&scripts.join("a.sh"), "", 0o755);
        script(&scripts.join("open.sh"), "", 0o777);
        script(&scripts.join("plain.sh"), "", 0o644);
        std::os::unix::fs::symlink("/bin/sh", scripts.join("link.sh")).unwrap_or_else(|e| panic!("{e}"));
        let tab = d.join("tab");
        // a spool file; "bad" in it is refused as crontab refuses a bad line
        script(
            &d.join("crontab"),
            &format!(
                "if [ \"$3\" = -l ]; then [ -f {t} ] && cat {t} || {{ echo 'no crontab for root' >&2; exit 1; }}; \
                 else cat > {t}.new; grep -q bad {t}.new && {{ echo 'errors in crontab file' >&2; exit 1; }}; mv {t}.new {t}; fi",
                t = tab.display()
            ),
            0o755,
        );
        let owner = std::fs::metadata(d).map(|m| m.uid()).unwrap_or(0);
        let c = Cron { crontab: d.join("crontab"), scripts: scripts.clone(), owner };
        let job = format!("*/5 * * * * {}/a.sh", scripts.display());
        let add = |script: &str, args: &[&str]| {
            c.perform(&CronTask::Add {
                schedule: "*/5 * * * *".into(),
                script: script.into(),
                args: args.iter().map(|a| (*a).to_string()).collect(),
            })
            .map(|r| r.lines)
        };
        assert_eq!(c.perform(&CronTask::Read {}), Ok(CronReply::default()));
        assert_eq!(add("a.sh", &[]), Ok(vec![job.clone()]));
        for refused in ["open.sh", "plain.sh", "link.sh", "missing.sh"] {
            assert!(add(refused, &[]).is_err(), "{refused}");
        }
        std::fs::write(&tab, format!("MAILTO=x\n\n# a note\n{job}\n")).unwrap_or_else(|e| panic!("{e}"));
        let lines = add("a.sh", &["it's", "$(id)"]).unwrap_or_default();
        assert_eq!(lines[..3], ["MAILTO=x".to_string(), "# a note".into(), job.clone()]);
        assert_eq!(lines[3], format!("{job} 'it'\"'\"'s' '$(id)'"));

        let toggle = |index, line: &str| c.perform(&CronTask::Toggle { index, line: line.into() }).map(|r| r.lines);
        let off = format!("# {job}");
        assert_eq!(toggle(2, &job).unwrap_or_default()[2], off);
        assert!(toggle(2, &job).is_err(), "no longer that line");
        assert!(toggle(0, "MAILTO=x").is_err() && toggle(1, "# a note").is_err());
        let update =
            CronTask::Update { index: 2, line: off, schedule: "0 1 * * *".into(), script: "a.sh".into(), args: vec![] };
        let updated = c.perform(&update).map(|r| r.lines).unwrap_or_default();
        assert_eq!(updated[2], format!("# 0 1 * * * {}/a.sh", scripts.display()));
        assert_eq!(toggle(2, &updated[2]).unwrap_or_default()[2], format!("0 1 * * * {}/a.sh", scripts.display()));
        // refused by crontab: nothing changes
        let was = c.read();
        assert!(add("a.sh", &["bad"]).is_err());
        assert_eq!(c.read(), was);
        let del = CronTask::Delete { index: 0, line: "MAILTO=x".into() };
        assert_eq!(c.perform(&del).map(|r| r.lines.len()), Ok(3));
        assert!(c.perform(&del).is_err());
    }
}
