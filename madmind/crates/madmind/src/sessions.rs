//! Open connections (conntrack) judged against the loaded ruleset.
//!
//! The table is read and changed through ctnetlink ([`crate::ct`]); each
//! entry is judged by [`crate::eval`] as a new connection would be now. The
//! routing table and local addresses come from `ip -j` at every call.

use std::collections::HashSet;
use std::net::Ipv4Addr;

use madmind_api::firewall::Ruleset;
use madmind_api::sessions::{
    CLOSE_MAX, Decision, LIST_DEFAULT, LIST_MAX, SAMPLES_MAX, Session, SessionKey, SessionsClose, SessionsCloseReply,
    SessionsList, SessionsListReply, SessionsSelect, SessionsSelectReply,
};
use tokio::process::Command;

use crate::ct;
use crate::eval::{Topology, evaluate};

pub const IP: &str = "/usr/sbin/ip";
const SAMPLES_DEFAULT: u32 = 10;

#[derive(Debug)]
pub enum SessError {
    /// madmind has not loaded a ruleset it knows the IR of.
    NoRuleset,
    Failed(String),
}

async fn ip_json(args: &[&str]) -> Result<String, SessError> {
    let out = Command::new(IP).args(args).output().await.map_err(|e| SessError::Failed(format!("{IP}: {e}")))?;
    if !out.status.success() {
        return Err(SessError::Failed(format!(
            "{IP} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    String::from_utf8(out.stdout).map_err(|e| SessError::Failed(format!("{IP}: {e}")))
}

pub async fn topology() -> Result<Topology, SessError> {
    let routes = ip_json(&["-j", "-4", "route", "show", "table", "main"]).await?;
    let addrs = ip_json(&["-j", "-4", "addr", "show"]).await?;
    Topology::from_ip_json(&routes, &addrs).map_err(SessError::Failed)
}

async fn dump() -> Result<Vec<Session>, SessError> {
    tokio::task::spawn_blocking(ct::dump)
        .await
        .map_err(|e| SessError::Failed(format!("conntrack dump: {e}")))?
        .map_err(|e| SessError::Failed(format!("conntrack dump: {e}")))
}

async fn delete(keys: Vec<SessionKey>) -> Result<(u64, u64), SessError> {
    tokio::task::spawn_blocking(move || ct::delete(&keys))
        .await
        .map_err(|e| SessError::Failed(format!("conntrack delete: {e}")))?
        .map_err(|e| SessError::Failed(format!("conntrack delete: {e}")))
}

/// The sessions `src` opened; all of them without it.
fn opened_by(src: Option<Ipv4Addr>, mut sessions: Vec<Session>) -> Vec<Session> {
    if let Some(src) = src {
        sessions.retain(|s| s.orig.src == src);
    }
    sessions
}

pub async fn list(req: SessionsList, ruleset: Option<Ruleset>) -> Result<SessionsListReply, SessError> {
    let limit = req.limit.unwrap_or(LIST_DEFAULT).min(LIST_MAX) as usize;
    let mut sessions = opened_by(req.src, dump().await?);
    let total = sessions.len() as u64;
    let truncated = sessions.len() > limit;
    sessions.truncate(limit);
    if req.verdicts {
        let ruleset = ruleset.ok_or(SessError::NoRuleset)?;
        let topo = topology().await?;
        for s in &mut sessions {
            s.verdict = Some(evaluate(&ruleset, &topo, s.proto, &s.orig));
        }
    }
    Ok(SessionsListReply { total, truncated, sessions })
}

/// The selection of [`select`], without the table and the kernel (tests).
pub fn choose(
    req: &SessionsSelect,
    ruleset: &Ruleset,
    topo: &Topology,
    sessions: Vec<Session>,
) -> (SessionsSelectReply, Vec<SessionKey>) {
    let want = req.decision.unwrap_or(Decision::Denied);
    let protect: HashSet<Ipv4Addr> = req.protect.iter().copied().collect();
    let samples = req.samples.unwrap_or(SAMPLES_DEFAULT).min(SAMPLES_MAX) as usize;
    let mut reply = SessionsSelectReply { selected: 0, uncertain: 0, protected: 0, closed: 0, samples: Vec::new() };
    let mut keys = Vec::new();
    for mut s in sessions {
        let v = evaluate(ruleset, topo, s.proto, &s.orig);
        if let Some(rule) = &req.rule
            && v.rule.as_deref() != Some(rule.as_str())
        {
            continue;
        }
        if v.decision == Decision::Uncertain && want != Decision::Uncertain {
            reply.uncertain += 1;
            continue;
        }
        if v.decision != want {
            continue;
        }
        if protect.contains(&s.orig.src) || protect.contains(&s.orig.dst) {
            reply.protected += 1;
            continue;
        }
        reply.selected += 1;
        if keys.len() < CLOSE_MAX {
            keys.push(s.key());
        }
        if reply.samples.len() < samples {
            s.verdict = Some(v);
            reply.samples.push(s);
        }
    }
    (reply, keys)
}

pub async fn select(req: SessionsSelect, ruleset: Option<Ruleset>) -> Result<SessionsSelectReply, SessError> {
    let ruleset = ruleset.ok_or(SessError::NoRuleset)?;
    let topo = topology().await?;
    let sessions = dump().await?;
    let (mut reply, keys) = choose(&req, &ruleset, &topo, sessions);
    if req.close && !keys.is_empty() {
        let (closed, _gone) = delete(keys).await?;
        reply.closed = closed;
    }
    Ok(reply)
}

pub async fn close(req: SessionsClose) -> Result<SessionsCloseReply, SessError> {
    if req.sessions.len() > CLOSE_MAX {
        return Err(SessError::Failed(format!("at most {CLOSE_MAX} sessions at once")));
    }
    let (closed, gone) = delete(req.sessions).await?;
    Ok(SessionsCloseReply { closed, gone })
}

#[cfg(test)]
mod tests {
    use super::*;
    use madmind_api::sessions::Tuple;

    fn ruleset() -> Ruleset {
        serde_json::from_value(serde_json::json!({
            "sets": [],
            "chains": [
                {"name": "input", "hook": "input", "rules": [
                    {"ct_state": ["established", "related"], "action": {"type": "accept"}},
                    {"proto": "tcp", "dport": ["22"], "action": {"type": "accept"}, "comment": "ID_ssh"},
                    {"action": {"type": "drop"}, "comment": "MADMIN_INPUT_IMPLICIT_DENY"}
                ]}
            ]
        }))
        .unwrap_or_else(|e| panic!("{e}"))
    }

    fn topo() -> Topology {
        let local: HashSet<Ipv4Addr> = [Ipv4Addr::new(10, 0, 0, 1)].into_iter().collect();
        Topology::new(vec![(Ipv4Addr::new(10, 0, 0, 0), 24, "lan0".into())], None, local)
    }

    fn tcp(id: u32, src: [u8; 4], dport: u16) -> Session {
        let t = Tuple {
            src: Ipv4Addr::from(src),
            dst: Ipv4Addr::new(10, 0, 0, 1),
            sport: Some(40000),
            dport: Some(dport),
            icmp_type: None,
            icmp_code: None,
            icmp_id: None,
        };
        let r = Tuple { src: t.dst, dst: t.src, sport: t.dport, dport: t.sport, ..t };
        Session {
            id,
            proto: 6,
            orig: t,
            reply: r,
            tcp_state: None,
            assured: true,
            offloaded: false,
            seen_reply: true,
            mark: 0,
            zone: 0,
            timeout: 100,
            packets: None,
            bytes: None,
            verdict: None,
        }
    }

    fn select(decision: Option<Decision>, rule: Option<&str>, protect: Vec<Ipv4Addr>) -> SessionsSelect {
        SessionsSelect {
            decision,
            rule: rule.map(|r| r.parse().unwrap_or_else(|e| panic!("{e:?}"))),
            protect,
            close: false,
            samples: None,
        }
    }

    #[test]
    fn denied_by_default_protected_counted() {
        let sessions = vec![tcp(1, [10, 0, 0, 5], 22), tcp(2, [10, 0, 0, 6], 80), tcp(3, [10, 0, 0, 7], 80)];
        let req = select(None, None, vec![Ipv4Addr::new(10, 0, 0, 7)]);
        let (reply, keys) = choose(&req, &ruleset(), &topo(), sessions);
        assert_eq!((reply.selected, reply.protected, reply.uncertain), (1, 1, 0));
        assert_eq!(keys.iter().map(|k| k.id).collect::<Vec<_>>(), vec![2]);
        assert_eq!(reply.samples.len(), 1);
        assert!(reply.samples[0].verdict.as_ref().is_some_and(|v| v.decision == Decision::Denied));
    }

    #[test]
    fn opened_by_one_address() {
        let table = || vec![tcp(1, [10, 0, 0, 5], 22), tcp(2, [10, 0, 0, 6], 7443), tcp(3, [10, 0, 0, 5], 7443)];
        let ids = |v: Vec<Session>| v.iter().map(|s| s.id).collect::<Vec<_>>();
        assert_eq!(ids(opened_by(Some(Ipv4Addr::new(10, 0, 0, 5)), table())), vec![1, 3]);
        assert_eq!(ids(opened_by(None, table())), vec![1, 2, 3]);
    }

    #[test]
    fn by_rule() {
        let sessions = vec![tcp(1, [10, 0, 0, 5], 22), tcp(2, [10, 0, 0, 6], 80)];
        let req = select(Some(Decision::Allowed), Some("ID_ssh"), vec![]);
        let (reply, keys) = choose(&req, &ruleset(), &topo(), sessions);
        assert_eq!(reply.selected, 1);
        assert_eq!(keys[0].id, 1);
    }
}
