//! The panel's own nginx (`panel`) and root's crontab (`cron`).
//!
//! Both run in a transient unit. The caller names a change and its typed
//! values: never a file, a directive or a command line.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Longest certificate chain and private key, in bytes.
pub const PEM_MAX: usize = 256 * 1024;
/// Most arguments of a scheduled script, and their length.
pub const CRON_ARGS_MAX: usize = 64;
pub const CRON_ARG_LEN_MAX: usize = 1024;

/// One change of the nginx that serves the panel: checked with `nginx -t`,
/// reloaded, and put back as it was when nginx refuses it.
#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum PanelTask {
    /// The certificate in madmind's own directory (older installs kept it
    /// under the data directory). Done at every start, changes nothing after.
    Setup {},
    /// The port of the panel.
    Port { port: u16 },
    /// The port of the modules' public downloads; none removes them.
    Public { port: Option<u16> },
    /// The certificate (with its chain) and its key, PEM.
    Certificate { certificate: String, key: String },
}

impl fmt::Debug for PanelTask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup {} => f.write_str("Setup"),
            Self::Port { port } => write!(f, "Port({port})"),
            Self::Public { port } => write!(f, "Public({port:?})"),
            Self::Certificate { .. } => f.write_str("Certificate(..)"),
        }
    }
}

impl PanelTask {
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Setup {} | Self::Public { port: None } => Ok(()),
            Self::Port { port } | Self::Public { port: Some(port) } if *port == 0 => Err("port 0".into()),
            Self::Port { .. } | Self::Public { .. } => Ok(()),
            Self::Certificate { certificate, key } => {
                if certificate.len() > PEM_MAX || key.len() > PEM_MAX {
                    return Err("certificate or key too long".into());
                }
                if !certificate.contains("-----BEGIN CERTIFICATE-----") {
                    return Err("certificate: not PEM".into());
                }
                if !key.contains("PRIVATE KEY-----") {
                    return Err("key: not PEM".into());
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PanelReply {
    pub changed: bool,
}

/// Root's crontab, one change at a time. A job runs a script of the scripts
/// directory, nothing else: the command line is built by madmind. `index`
/// and `line` name an existing line, as the last reply gave it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum CronTask {
    Read {},
    Add {
        schedule: String,
        script: String,
        args: Vec<String>,
    },
    Update {
        index: usize,
        line: String,
        schedule: String,
        script: String,
        args: Vec<String>,
    },
    Delete {
        index: usize,
        line: String,
    },
    /// Comment the line out, or back in.
    Toggle {
        index: usize,
        line: String,
    },
}

impl CronTask {
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Add { schedule, script, args } | Self::Update { schedule, script, args, .. } => {
                check_schedule(schedule)?;
                check_script(script)?;
                if args.len() > CRON_ARGS_MAX {
                    return Err(format!("at most {CRON_ARGS_MAX} arguments"));
                }
                // cron reads % as a line break, whatever the quoting
                match args
                    .iter()
                    .find(|a| a.len() > CRON_ARG_LEN_MAX || a.contains(|c: char| c == '%' || c.is_control()))
                {
                    Some(a) => Err(format!("argument {a:?}: not allowed")),
                    None => Ok(()),
                }
            }
            Self::Read {} | Self::Delete { .. } | Self::Toggle { .. } => Ok(()),
        }
    }
}

/// A file name, not a path, that no shell reads as anything else.
fn check_script(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains(|c: char| c == '/' || c == '%' || c.is_control());
    if ok { Ok(()) } else { Err(format!("script {name:?}: not a file name")) }
}

/// Five fields of `*`, numbers, ranges, steps and lists.
pub fn check_schedule(s: &str) -> Result<(), String> {
    let number = |s: &str| !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit());
    let item = |s: &str| {
        let (range, step) = s.split_once('/').map_or((s, None), |(r, st)| (r, Some(st)));
        let (from, to) = range.split_once('-').map_or((range, None), |(a, b)| (a, Some(b)));
        (from == "*" || number(from)) && to.is_none_or(number) && step.is_none_or(number)
    };
    let fields: Vec<&str> = s.split(' ').collect();
    if fields.len() == 5 && fields.iter().all(|f| f.len() <= 256 && f.split(',').all(item)) {
        Ok(())
    } else {
        Err(format!("schedule {s:?}: not valid"))
    }
}

/// The crontab after the change: its lines without the empty ones.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CronReply {
    pub lines: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn panel_values() {
        let check = |v: serde_json::Value| {
            serde_json::from_value::<PanelTask>(v).map_err(|e| e.to_string()).and_then(|t| t.check())
        };
        let (cert, key) = ("-----BEGIN CERTIFICATE-----\n", "-----BEGIN PRIVATE KEY-----\n");
        for ok in [
            json!({"change": "setup"}),
            json!({"change": "port", "port": 8443}),
            json!({"change": "public", "port": null}),
            json!({"change": "certificate", "certificate": cert, "key": key}),
        ] {
            assert_eq!(check(ok.clone()), Ok(()), "{ok}");
        }
        for bad in [
            json!({"change": "port", "port": 0}),
            json!({"change": "port", "port": 70000}),
            json!({"change": "port", "port": 8443, "file": "/etc/x"}),
            json!({"change": "certificate", "certificate": "x", "key": key}),
            json!({"change": "certificate", "certificate": cert, "key": "x"}),
            json!({"change": "reload"}),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
        let t = PanelTask::Certificate { certificate: cert.into(), key: key.into() };
        assert!(!format!("{t:?}").contains("PRIVATE"));
    }

    #[test]
    fn cron_values() {
        for ok in ["* * * * *", "*/5 0-6 1,15 * 1-5", "0 12 * * 0"] {
            assert_eq!(check_schedule(ok), Ok(()), "{ok}");
        }
        for bad in ["* * * *", "* * * * * root", "@reboot", "*\n* * * *", "a * * * *", "1; * * * *", "", "*  * * *"] {
            assert!(check_schedule(bad).is_err(), "{bad}");
        }
        let add = |script: &str, arg: &str| {
            CronTask::Add { schedule: "* * * * *".into(), script: script.into(), args: vec![arg.into()] }.check()
        };
        assert_eq!(add("backup.sh", "it's; $(x)"), Ok(()));
        for (script, arg) in [("../sh", ""), ("", ""), (".x", ""), ("a%b", ""), ("a.sh", "50%"), ("a.sh", "x\ny")] {
            assert!(add(script, arg).is_err(), "{script} {arg}");
        }
    }
}
