//! IPsec in charon over VICI (`ipsec_apply`, `ipsec_initiate`,
//! `ipsec_terminate`, `ipsec_status`), with no swanctl file.
//!
//! The desired set is kept (0600, it holds the pre-shared keys). charon
//! forgets what it was given when it restarts: every [`WATCH_INTERVAL`]
//! madmind asks it since when it runs, and loads the whole set again when
//! that changed (or when charon answers for the first time). A connection
//! loaded again unchanged is left as it is by charon (its SAs stay up).

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use madmind_api::ipsec::{
    CONN_PREFIX, ChildSaStatus, IkeSaStatus, IpsecApply, IpsecApplyReply, IpsecConn, IpsecConnError, IpsecControl,
    IpsecControlReply, IpsecStatusReply, SECRET_PREFIX,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::vici::{self, Section, Value, Vici, get_list, get_section, get_str, list, s};

pub const STATE_PATH: &str = "/var/lib/madmind/ipsec.json";
pub const VICI_PATH: &str = "/run/charon.vici";
pub const WATCH_INTERVAL: Duration = Duration::from_secs(10);
/// A VICI call waits this long at most beyond its own timeout.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(45);

fn secret_id(conn: &str) -> String {
    format!("ike-{conn}")
}

fn yes(b: bool) -> Value {
    s(if b { "yes" } else { "no" })
}

/// The load-conn message of a connection.
pub fn conn_message(c: &IpsecConn) -> Section {
    let auth = |a: &madmind_api::ipsec::IpsecAuth| {
        let mut sec = vec![("auth".to_string(), s(a.auth.as_str()))];
        if let Some(id) = &a.id {
            sec.push(("id".into(), s(id)));
        }
        Value::Section(sec)
    };
    let children = c
        .children
        .iter()
        .map(|ch| {
            (
                ch.name.clone(),
                Value::Section(vec![
                    ("local_ts".into(), list(&ch.local_ts)),
                    ("remote_ts".into(), list(&ch.remote_ts)),
                    ("esp_proposals".into(), list(&ch.esp_proposals)),
                    ("rekey_time".into(), s(&format!("{}s", ch.rekey_time))),
                    ("start_action".into(), s(ch.start_action.as_str())),
                    ("close_action".into(), s(ch.close_action.as_str())),
                    ("dpd_action".into(), s(ch.dpd_action.as_str())),
                ]),
            )
        })
        .collect();
    let mut body = vec![
        ("version".to_string(), s(&c.version.to_string())),
        ("local_addrs".into(), list(&c.local_addrs)),
        ("remote_addrs".into(), list(&c.remote_addrs)),
        ("proposals".into(), list(&c.proposals)),
        ("rekey_time".into(), s(&format!("{}s", c.rekey_time))),
        ("dpd_delay".into(), s(&format!("{}s", c.dpd_delay))),
        ("encap".into(), yes(c.encap)),
    ];
    if c.aggressive {
        body.push(("aggressive".into(), yes(true)));
    }
    body.push(("local".into(), auth(&c.local)));
    body.push(("remote".into(), auth(&c.remote)));
    body.push(("children".into(), Value::Section(children)));
    vec![(c.name.clone(), Value::Section(body))]
}

fn digest(c: &IpsecConn) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(c).unwrap_or_default().hash(&mut h);
    h.finish()
}

fn uptime_since(v: &mut Vici) -> io::Result<String> {
    let r = v.request("stats", &vec![])?;
    Ok(get_section(&r, "uptime").and_then(|u| get_str(u, "since")).unwrap_or_default())
}

fn ours(name: &str) -> bool {
    name.starts_with(CONN_PREFIX)
}

/// Terminate a connection's IKE SAs (best effort) and unload it.
fn drop_conn(v: &mut Vici, name: &str) -> Result<(), String> {
    let _ = v.request(
        "terminate",
        &vec![("ike".into(), s(name)), ("timeout".into(), s("2000")), ("force".into(), yes(true))],
    );
    let r = v.request("unload-conn", &vec![("name".into(), s(name))]).map_err(|e| e.to_string())?;
    vici::success(&r)
}

/// What one load did: the reply, the digests now loaded, charon's start.
struct Loaded {
    reply: IpsecApplyReply,
    digests: HashMap<String, u64>,
    since: Option<String>,
}

fn err(reply: &mut IpsecApplyReply, conn: &str, e: String) {
    reply.errors.push(IpsecConnError { connection: conn.to_string(), error: e });
}

fn load_set(path: &Path, spec: &IpsecApply, prev: &HashMap<String, u64>, force: bool) -> Loaded {
    let mut reply = IpsecApplyReply::default();
    let mut v = match Vici::connect(path, SOCKET_TIMEOUT) {
        Ok(v) => v,
        Err(_) => {
            reply.deferred = true;
            return Loaded { reply, digests: HashMap::new(), since: None };
        }
    };
    let since = match uptime_since(&mut v) {
        Ok(s) => s,
        Err(e) => {
            err(&mut reply, "*", format!("charon: {e}"));
            return Loaded { reply, digests: HashMap::new(), since: None };
        }
    };
    let loaded: HashSet<String> = v
        .request("get-conns", &vec![])
        .map(|r| get_list(&r, "conns").into_iter().filter(|n| ours(n)).collect())
        .unwrap_or_default();
    let shared: HashSet<String> = v
        .request("get-shared", &vec![])
        .map(|r| get_list(&r, "keys").into_iter().filter(|k| k.starts_with(SECRET_PREFIX)).collect())
        .unwrap_or_default();

    let mut digests = HashMap::new();
    let wanted: HashSet<&str> = spec.connections.iter().map(|c| c.name.as_str()).collect();
    for c in &spec.connections {
        let d = digest(c);
        let sid = secret_id(&c.name);
        let fresh = force || !loaded.contains(&c.name) || prev.get(&c.name) != Some(&d);
        if fresh {
            // the key first: an initiating start_action finds it
            if let Some(psk) = &c.psk {
                let msg = vec![
                    ("id".into(), s(&sid)),
                    ("type".into(), s("IKE")),
                    ("data".into(), Value::Str(psk.secret.as_bytes().to_vec())),
                    ("owners".into(), list(&psk.owners)),
                ];
                if let Err(e) =
                    v.request("load-shared", &msg).map_err(|e| e.to_string()).and_then(|r| vici::success(&r))
                {
                    err(&mut reply, &c.name, format!("pre-shared key: {e}"));
                    continue;
                }
            }
            match v.request("load-conn", &conn_message(c)).map_err(|e| e.to_string()).and_then(|r| vici::success(&r)) {
                Ok(()) => {
                    if prev.get(&c.name) != Some(&d) {
                        reply.loaded.push(c.name.clone());
                    }
                }
                Err(e) => {
                    err(&mut reply, &c.name, e);
                    continue;
                }
            }
        }
        if c.psk.is_none() && shared.contains(&sid) {
            let _ = v.request("unload-shared", &vec![("id".into(), s(&sid))]);
        }
        digests.insert(c.name.clone(), d);
    }
    for name in loaded.iter().filter(|n| !wanted.contains(n.as_str())) {
        match drop_conn(&mut v, name) {
            Ok(()) => reply.unloaded.push(name.clone()),
            Err(e) => err(&mut reply, name, format!("unloading: {e}")),
        }
    }
    let wanted_secrets: HashSet<String> =
        spec.connections.iter().filter(|c| c.psk.is_some()).map(|c| secret_id(&c.name)).collect();
    for id in shared.iter().filter(|k| !wanted_secrets.contains(*k)) {
        let _ = v.request("unload-shared", &vec![("id".into(), s(id))]);
    }
    reply.loaded.sort();
    reply.unloaded.sort();
    Loaded { reply, digests, since: Some(since) }
}

fn control(path: &Path, cmd: &str, ctl: &IpsecControl) -> io::Result<IpsecControlReply> {
    let mut v = Vici::connect(path, SOCKET_TIMEOUT)?;
    let mut msg = vec![("ike".to_string(), s(&ctl.ike))];
    if let Some(c) = &ctl.child {
        msg.push(("child".into(), s(c)));
    }
    msg.push(("timeout".into(), s(&ctl.timeout_ms.to_string())));
    let (events, r) = if cmd == "initiate" {
        msg.push(("loglevel".into(), s("1")));
        v.streamed(cmd, "control-log", &msg)?
    } else {
        msg.push(("force".into(), yes(true)));
        (Vec::new(), v.request(cmd, &msg)?)
    };
    let log = events.iter().filter_map(|e| get_str(e, "msg")).take(500).collect();
    Ok(match vici::success(&r) {
        Ok(()) => IpsecControlReply { success: true, error: None, log },
        Err(e) => IpsecControlReply { success: false, error: Some(e), log },
    })
}

fn num(sec: &Section, key: &str) -> u64 {
    get_str(sec, key).and_then(|v| v.parse().ok()).unwrap_or(0)
}

/// The IKE SAs of one list-sa event (madmind's connections only).
pub fn parse_sas(event: &Section) -> Vec<IkeSaStatus> {
    let mut out = Vec::new();
    for (name, v) in event {
        let Value::Section(sa) = v else { continue };
        if !ours(name) {
            continue;
        }
        let children = get_section(sa, "child-sas")
            .map(|cs| {
                cs.iter()
                    .filter_map(|(key, v)| match v {
                        Value::Section(c) => Some(ChildSaStatus {
                            name: get_str(c, "name").unwrap_or_else(|| key.clone()),
                            uniqueid: get_str(c, "uniqueid").unwrap_or_default(),
                            state: get_str(c, "state").unwrap_or_default(),
                            bytes_in: num(c, "bytes-in"),
                            bytes_out: num(c, "bytes-out"),
                            packets_in: num(c, "packets-in"),
                            packets_out: num(c, "packets-out"),
                        }),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(IkeSaStatus {
            name: name.clone(),
            uniqueid: get_str(sa, "uniqueid").unwrap_or_default(),
            state: get_str(sa, "state").unwrap_or_default(),
            local_host: get_str(sa, "local-host").unwrap_or_default(),
            remote_host: get_str(sa, "remote-host").unwrap_or_default(),
            initiator: get_str(sa, "initiator").as_deref() == Some("yes"),
            established: get_str(sa, "established").and_then(|v| v.parse().ok()),
            rekey_time: get_str(sa, "rekey-time").and_then(|v| v.parse().ok()),
            children,
        });
    }
    out
}

fn status(path: &Path) -> IpsecStatusReply {
    let Ok(mut v) = Vici::connect(path, SOCKET_TIMEOUT) else { return IpsecStatusReply::default() };
    let mut out = IpsecStatusReply { charon: true, ..Default::default() };
    if let Ok(r) = v.request("get-conns", &vec![]) {
        out.loaded = get_list(&r, "conns").into_iter().filter(|n| ours(n)).collect();
    }
    if let Ok((events, _)) = v.streamed("list-sas", "list-sa", &vec![("noblock".into(), yes(true))]) {
        out.sas = events.iter().flat_map(parse_sas).collect();
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    spec: Option<IpsecApply>,
}

#[derive(Default)]
struct Inner {
    state: State,
    /// charon's start time when the set was last loaded (None: not yet).
    since: Option<String>,
    digests: HashMap<String, u64>,
}

pub struct Ipsec {
    path: PathBuf,
    vici: PathBuf,
    inner: Mutex<Inner>,
}

fn load_state(path: &Path) -> State {
    match std::fs::read(path) {
        Ok(b) => crate::vault::open_state(&b)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
            .unwrap_or_else(|e| {
                warn!("{}: unreadable ({e}), no IPsec connection kept", path.display());
                State::default()
            }),
        Err(_) => State::default(),
    }
}

fn save_state(path: &Path, state: &State) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("json.tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(&crate::vault::seal_state(&serde_json::to_vec(state).map_err(io::Error::other)?)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

impl Ipsec {
    pub fn new(path: PathBuf, vici: PathBuf) -> Self {
        let state = load_state(&path);
        Self { path, vici, inner: Mutex::new(Inner { state, ..Default::default() }) }
    }

    pub async fn apply(&self, spec: IpsecApply) -> Result<IpsecApplyReply, String> {
        let mut inner = self.inner.lock().await;
        let state = State { spec: Some(spec.clone()) };
        // kept first: charon down now, the watcher loads it later
        save_state(&self.path, &state).map_err(|e| format!("{}: {e}", self.path.display()))?;
        inner.state = state;
        let (path, prev) = (self.vici.clone(), inner.digests.clone());
        let force = inner.since.is_none();
        let loaded = tokio::task::spawn_blocking(move || load_set(&path, &spec, &prev, force))
            .await
            .map_err(|e| format!("ipsec apply: {e}"))?;
        inner.since = loaded.since;
        inner.digests = loaded.digests;
        let r = &loaded.reply;
        if !(r.loaded.is_empty() && r.unloaded.is_empty()) {
            info!(loaded = ?r.loaded, unloaded = ?r.unloaded, "ipsec applied");
        }
        Ok(loaded.reply)
    }

    /// Load the set again when charon restarted (or answers for the first time).
    pub async fn watch(&self) {
        let mut inner = self.inner.lock().await;
        let Some(spec) = inner.state.spec.clone().filter(|s| !s.connections.is_empty()) else { return };
        let path = self.vici.clone();
        let known = inner.since.clone();
        let since = tokio::task::spawn_blocking(move || {
            Vici::connect(&path, SOCKET_TIMEOUT).and_then(|mut v| uptime_since(&mut v)).ok()
        })
        .await
        .ok()
        .flatten();
        let Some(since) = since else { return };
        if known.as_deref() == Some(since.as_str()) {
            return;
        }
        let path = self.vici.clone();
        let loaded = tokio::task::spawn_blocking(move || load_set(&path, &spec, &HashMap::new(), true)).await;
        if let Ok(loaded) = loaded {
            for e in &loaded.reply.errors {
                warn!(connection = %e.connection, "ipsec: {}", e.error);
            }
            info!(connections = loaded.digests.len(), "ipsec: connections loaded into charon (started {since})");
            // the first answer after madmind started is not news
            if known.is_some() {
                let n = loaded.digests.len().to_string();
                crate::events::module(
                    "strongswan",
                    crate::events::Level::Warning,
                    "ipsec.charon_restarted",
                    None,
                    format!("charon restarted: {n} connection(s) loaded again"),
                    crate::events::data([("connections", &n)]),
                );
            }
            inner.since = loaded.since;
            inner.digests = loaded.digests;
        }
    }

    pub async fn control(&self, cmd: &'static str, ctl: IpsecControl) -> Result<IpsecControlReply, String> {
        let path = self.vici.clone();
        tokio::task::spawn_blocking(move || control(&path, cmd, &ctl))
            .await
            .map_err(|e| format!("ipsec {cmd}: {e}"))?
            .map_err(|e| format!("charon: {e}"))
    }

    pub async fn status(&self) -> IpsecStatusReply {
        let path = self.vici.clone();
        tokio::task::spawn_blocking(move || status(&path)).await.unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use madmind_api::ipsec::{AuthMethod, IpsecAuth, IpsecChild, IpsecSecret, SaAction};

    fn conn() -> IpsecConn {
        IpsecConn {
            name: "madmin_0123abcd".into(),
            version: 1,
            local_addrs: vec!["%any".into()],
            remote_addrs: vec!["203.0.113.9".into()],
            proposals: vec!["aes256-sha256-modp2048".into()],
            rekey_time: 28800,
            dpd_delay: 30,
            encap: true,
            aggressive: true,
            local: IpsecAuth { auth: AuthMethod::Psk, id: None },
            remote: IpsecAuth { auth: AuthMethod::Psk, id: Some("203.0.113.9".into()) },
            children: vec![IpsecChild {
                name: "lan".into(),
                local_ts: vec!["192.168.1.0/24".into()],
                remote_ts: vec!["10.0.0.0/24".into()],
                esp_proposals: vec!["aes256-sha256".into()],
                rekey_time: 3600,
                start_action: SaAction::Trap,
                close_action: SaAction::Restart,
                dpd_action: SaAction::Restart,
            }],
            psk: Some(IpsecSecret { secret: "k".into(), owners: vec!["203.0.113.9".into()] }),
        }
    }

    #[test]
    fn load_conn_message() {
        let m = conn_message(&conn());
        let body = get_section(&m, "madmin_0123abcd").cloned().unwrap_or_default();
        assert_eq!(get_str(&body, "version").as_deref(), Some("1"));
        assert_eq!(get_str(&body, "aggressive").as_deref(), Some("yes"));
        assert_eq!(get_str(&body, "rekey_time").as_deref(), Some("28800s"));
        let remote = get_section(&body, "remote").cloned().unwrap_or_default();
        assert_eq!(get_str(&remote, "id").as_deref(), Some("203.0.113.9"));
        let child = get_section(&body, "children").and_then(|c| get_section(c, "lan")).cloned().unwrap_or_default();
        assert_eq!(get_list(&child, "local_ts"), vec!["192.168.1.0/24"]);
        assert_eq!(get_str(&child, "start_action").as_deref(), Some("trap"));
        // the key goes with load-shared, never into the connection
        assert!(get_str(&body, "psk").is_none() && get_section(&body, "psk").is_none());
    }

    #[test]
    fn sas_of_ours_only() {
        let child = vec![
            ("name".to_string(), s("lan")),
            ("state".into(), s("INSTALLED")),
            ("bytes-in".into(), s("100")),
            ("packets-out".into(), s("3")),
        ];
        let sa = vec![
            ("uniqueid".to_string(), s("7")),
            ("state".into(), s("ESTABLISHED")),
            ("initiator".into(), s("yes")),
            ("established".into(), s("42")),
            ("child-sas".into(), Value::Section(vec![("lan-9".into(), Value::Section(child))])),
        ];
        let event =
            vec![("madmin_0123abcd".to_string(), Value::Section(sa.clone())), ("other".into(), Value::Section(sa))];
        let sas = parse_sas(&event);
        assert_eq!(sas.len(), 1);
        assert!(sas[0].initiator && sas[0].established == Some(42));
        assert_eq!(sas[0].children[0].name, "lan");
        assert_eq!((sas[0].children[0].bytes_in, sas[0].children[0].packets_out), (100, 3));
    }

    #[test]
    fn state_file_is_private() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("ipsec.json");
        let st = State { spec: Some(IpsecApply { connections: vec![conn()] }) };
        save_state(&path, &st).unwrap_or_else(|e| panic!("{e}"));
        let mode = std::fs::metadata(&path).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
        assert_eq!(mode.ok(), Some(0o600));
        assert_eq!(load_state(&path).spec, st.spec);
    }

    #[tokio::test]
    async fn without_charon_the_set_is_deferred() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let ipsec = Ipsec::new(dir.path().join("ipsec.json"), dir.path().join("no-charon.vici"));
        let r = ipsec.apply(IpsecApply { connections: vec![conn()] }).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(r.deferred && r.errors.is_empty());
        assert!(dir.path().join("ipsec.json").exists());
        assert!(!ipsec.status().await.charon);
    }
}
