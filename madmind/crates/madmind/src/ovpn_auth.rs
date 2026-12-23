//! User authentication of the OpenVPN servers (`management-client-auth`).
//!
//! OpenVPN hands every login (and every renegotiation) to the client of its
//! management socket, and takes one such client at a time: for each running
//! server with `user_auth` a task here holds that connection. It turns the
//! `>CLIENT:` notifications into requests the backend collects
//! (`ovpn_auth_wait`) and answers (`ovpn_auth_decide`), and carries the
//! commands (`status`, `kill`) that cannot open a connection of their own.
//!
//! madmind decides nothing: a request nobody answers in time is refused.
//! Passwords stay in memory until the backend takes them, never logged.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use madmind_api::openvpn::{OvpnAuthRequest, OvpnAuthState};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, info, warn};

/// A login the backend does not answer within this is refused (OpenVPN's own
/// `hand-window` is 60 seconds).
const DECIDE_TIMEOUT: Duration = Duration::from_secs(45);
/// Logins waiting at once, all servers together; more are refused.
const MAX_PENDING: usize = 256;
/// How long OpenVPN has to answer a command.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
const RECONNECT: Duration = Duration::from_secs(1);
/// Said to the client: TEMP makes it try again instead of asking for a new password.
const UNAVAILABLE: &str = "TEMP:authentication service not available";

/// Several lines closed by END, or a single SUCCESS/ERROR line.
pub fn multi_line(cmd: &str) -> bool {
    cmd.starts_with("status") || cmd == "state"
}

struct Command {
    text: String,
    reply: oneshot::Sender<Vec<String>>,
}

/// The command OpenVPN is answering.
struct Asked {
    multi: bool,
    lines: Vec<String>,
    /// None for madmind's own answers.
    reply: Option<oneshot::Sender<Vec<String>>>,
    deadline: Instant,
}

impl Asked {
    fn new(text: &str, reply: Option<oneshot::Sender<Vec<String>>>) -> Self {
        Self { multi: multi_line(text), lines: Vec::new(), reply, deadline: Instant::now() + COMMAND_TIMEOUT }
    }
}

/// A login waiting for its answer.
struct Pending {
    instance: String,
    cid: u64,
    kid: u64,
    deadline: Instant,
    /// Not collected yet by the backend.
    request: Option<OvpnAuthRequest>,
}

#[derive(Default)]
struct Queue {
    next: u64,
    pending: BTreeMap<u64, Pending>,
}

struct Link {
    commands: mpsc::Sender<Command>,
    task: JoinHandle<()>,
}

/// The logins and the management connections of the servers with `user_auth`.
#[derive(Default)]
pub struct Auth {
    queue: Mutex<Queue>,
    arrived: Notify,
    links: Mutex<HashMap<String, Link>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A reason as an argument of a management command: no quote, backslash or
/// line break gets through.
fn plain(reason: &str) -> String {
    let s: String = reason
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || " .,:-_()".contains(c) { c } else { ' ' })
        .take(128)
        .collect();
    if s.trim().is_empty() { "refused".into() } else { s }
}

fn answer(cid: u64, kid: u64, verdict: Result<(), &str>) -> String {
    match verdict {
        Ok(()) => format!("client-auth-nt {cid} {kid}"),
        Err(why) => format!("client-deny {cid} {kid} \"{0}\" \"{0}\"", plain(why)),
    }
}

/// A `>CLIENT:` notification.
#[derive(Debug, PartialEq, Eq)]
enum Note {
    /// A login (CONNECT) or a renegotiation (REAUTH): its environment follows.
    Login {
        cid: u64,
        kid: u64,
        reauth: bool,
    },
    Gone(u64),
    Env(String, String),
    End,
    Other,
}

fn note(line: &str) -> Option<Note> {
    let l = line.strip_prefix(">CLIENT:")?;
    if let Some(env) = l.strip_prefix("ENV,") {
        return Some(match env.split_once('=') {
            Some((k, v)) => Note::Env(k.into(), v.into()),
            None if env == "END" => Note::End,
            None => Note::Other,
        });
    }
    let mut f = l.split(',');
    let kind = f.next().unwrap_or_default();
    let mut n = || f.next().and_then(|v| v.trim().parse::<u64>().ok());
    Some(match kind {
        "CONNECT" | "REAUTH" => match (n(), n()) {
            (Some(cid), Some(kid)) => Note::Login { cid, kid, reauth: kind == "REAUTH" },
            _ => Note::Other,
        },
        "DISCONNECT" => n().map_or(Note::Other, Note::Gone),
        _ => Note::Other,
    })
}

/// The login being read, until its `ENV,END`.
struct Reading {
    cid: u64,
    kid: u64,
    request: OvpnAuthRequest,
}

impl Reading {
    fn new(instance: &str, cid: u64, kid: u64, reauth: bool) -> Self {
        let request = OvpnAuthRequest { instance: instance.into(), reauth, ..Default::default() };
        Self { cid, kid, request }
    }

    fn env(&mut self, key: &str, value: String) {
        let r = &mut self.request;
        match key {
            "username" => r.username = value,
            "password" => r.password = value,
            "common_name" => r.common_name = value,
            "untrusted_ip" | "untrusted_ip6" => r.address = value,
            "session_id" => r.session_id = value,
            // OpenVPN checked the token's signature itself
            "session_state" => {
                r.state = match value.as_str() {
                    "Initial" => OvpnAuthState::Password,
                    "Authenticated" => OvpnAuthState::Token,
                    _ => OvpnAuthState::Expired,
                }
            }
            _ => {}
        }
    }
}

impl Auth {
    /// One connection per server in `servers` (id, management socket); the
    /// others are closed.
    pub fn follow(self: &Arc<Self>, servers: Vec<(String, PathBuf)>) {
        let mut links = lock(&self.links);
        links.retain(|id, link| {
            let keep = servers.iter().any(|(s, _)| s == id) && !link.task.is_finished();
            if !keep {
                link.task.abort();
                self.forget(id, None);
            }
            keep
        });
        for (id, sock) in servers {
            links.entry(id.clone()).or_insert_with(|| {
                let (commands, rx) = mpsc::channel(64);
                let task = tokio::spawn(self.clone().run(id, sock, rx));
                Link { commands, task }
            });
        }
    }

    /// This server's management connection is held here.
    pub fn holds(&self, id: &str) -> bool {
        lock(&self.links).contains_key(id)
    }

    /// A management command through the connection held for `id`.
    pub async fn command(&self, id: &str, text: &str) -> Result<Vec<String>, String> {
        let commands = lock(&self.links).get(id).map(|l| l.commands.clone());
        let Some(commands) = commands else { return Err(format!("{id}: no management connection")) };
        let (reply, answer) = oneshot::channel();
        let sent = async {
            commands.send(Command { text: text.into(), reply }).await.map_err(|_| ())?;
            answer.await.map_err(|_| ())
        };
        match tokio::time::timeout(COMMAND_TIMEOUT * 2, sent).await {
            Ok(Ok(lines)) => Ok(lines),
            _ => Err(format!("{id}: no answer from the management socket")),
        }
    }

    /// The logins not collected yet; waits up to `timeout` for the first.
    pub async fn wait(&self, timeout: Duration) -> Vec<OvpnAuthRequest> {
        let until = Instant::now() + timeout;
        loop {
            // registered before looking, or a login arriving in between is missed
            let arrived = self.arrived.notified();
            let ready: Vec<_> = lock(&self.queue).pending.values_mut().filter_map(|p| p.request.take()).collect();
            if !ready.is_empty() || tokio::time::timeout_at(until, arrived).await.is_err() {
                return ready;
            }
        }
    }

    /// The backend's answer. False when the login is no longer waiting.
    pub async fn decide(&self, id: u64, verdict: Result<(), &str>) -> bool {
        let Some(p) = lock(&self.queue).pending.remove(&id) else { return false };
        match self.command(&p.instance, &answer(p.cid, p.kid, verdict)).await {
            Ok(lines) => lines.iter().any(|l| l.starts_with("SUCCESS:")),
            Err(e) => {
                warn!("openvpn login not answered: {e}");
                false
            }
        }
    }

    /// Queue a login; false when too many are waiting.
    fn submit(&self, login: Reading) -> bool {
        let mut q = lock(&self.queue);
        // OpenVPN asks again under the same id: the older question is void
        q.pending.retain(|_, p| !(p.instance == login.request.instance && p.cid == login.cid && p.kid == login.kid));
        if q.pending.len() >= MAX_PENDING {
            return false;
        }
        q.next += 1;
        let id = q.next;
        let mut request = login.request;
        request.id = id;
        let p = Pending {
            instance: request.instance.clone(),
            cid: login.cid,
            kid: login.kid,
            deadline: Instant::now() + DECIDE_TIMEOUT,
            request: Some(request),
        };
        q.pending.insert(id, p);
        drop(q);
        self.arrived.notify_waiters();
        true
    }

    /// Drop the logins of a server, or of one of its clients.
    fn forget(&self, instance: &str, cid: Option<u64>) {
        lock(&self.queue).pending.retain(|_, p| p.instance != instance || cid.is_some_and(|c| c != p.cid));
    }

    /// The logins of a server nobody answered in time.
    fn overdue(&self, instance: &str) -> Vec<(u64, u64)> {
        let now = Instant::now();
        let mut out = Vec::new();
        lock(&self.queue).pending.retain(|_, p| {
            let late = p.instance == instance && p.deadline <= now;
            if late {
                out.push((p.cid, p.kid));
            }
            !late
        });
        out
    }

    async fn run(self: Arc<Self>, id: String, sock: PathBuf, mut commands: mpsc::Receiver<Command>) {
        loop {
            match UnixStream::connect(&sock).await {
                Ok(stream) => {
                    info!(instance = %id, "openvpn: management connection open");
                    if let Err(e) = self.serve(&id, stream, &mut commands).await {
                        info!(instance = %id, "openvpn: management connection closed: {e}");
                    }
                    self.forget(&id, None);
                }
                Err(e) => debug!(instance = %id, "openvpn: management socket: {e}"),
            }
            // a command asked meanwhile gets no answer rather than a late one
            while commands.try_recv().is_ok() {}
            tokio::time::sleep(RECONNECT).await;
        }
    }

    /// One connection, until it closes. One command at a time: the next is
    /// sent when the answer to the last is complete.
    async fn serve(&self, id: &str, stream: UnixStream, commands: &mut mpsc::Receiver<Command>) -> Result<(), String> {
        let (read, mut write) = stream.into_split();
        // `next_line` loses nothing when another branch of the select wins
        let mut lines = BufReader::new(read).lines();
        // answers of madmind's own (too many logins, nobody answered)
        let mut own: VecDeque<String> = VecDeque::new();
        let mut asked: Option<Asked> = None;
        let mut login: Option<Reading> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            if asked.is_none()
                && let Some(text) = own.pop_front()
            {
                write.write_all(format!("{text}\n").as_bytes()).await.map_err(|e| e.to_string())?;
                asked = Some(Asked::new(&text, None));
            }
            tokio::select! {
                line = lines.next_line() => {
                    let Some(line) = line.map_err(|e| e.to_string())? else { return Err("closed by OpenVPN".into()) };
                    let line = line.trim_end_matches('\r');
                    if line.starts_with('>') {
                        match note(line) {
                            Some(Note::Login { cid, kid, reauth }) => login = Some(Reading::new(id, cid, kid, reauth)),
                            Some(Note::Env(k, v)) => {
                                if let Some(l) = login.as_mut() {
                                    l.env(&k, v);
                                }
                            }
                            Some(Note::End) => {
                                if let Some(l) = login.take() {
                                    let (cid, kid) = (l.cid, l.kid);
                                    if !self.submit(l) {
                                        warn!(instance = %id, "openvpn: too many logins waiting, one refused");
                                        own.push_back(answer(cid, kid, Err(UNAVAILABLE)));
                                    }
                                }
                            }
                            Some(Note::Gone(cid)) => self.forget(id, Some(cid)),
                            Some(Note::Other) | None => {}
                        }
                        continue;
                    }
                    let Some(a) = asked.as_mut() else { continue };
                    let end = a.multi && line == "END";
                    let done = end || line.starts_with("ERROR:") || (!a.multi && line.starts_with("SUCCESS:"));
                    if !end {
                        a.lines.push(line.to_string());
                    }
                    if done && let Some(Asked { lines, reply: Some(reply), .. }) = asked.take() {
                        let _ = reply.send(lines);
                    }
                }
                cmd = commands.recv(), if asked.is_none() => {
                    let Some(cmd) = cmd else { return Err("no longer wanted".into()) };
                    write.write_all(format!("{}\n", cmd.text).as_bytes()).await.map_err(|e| e.to_string())?;
                    asked = Some(Asked::new(&cmd.text, Some(cmd.reply)));
                }
                _ = tick.tick() => {
                    // a late answer would be taken for the next command's
                    if asked.as_ref().is_some_and(|a| a.deadline <= Instant::now()) {
                        return Err("a command was not answered".into());
                    }
                    for (cid, kid) in self.overdue(id) {
                        warn!(instance = %id, "openvpn: a login not answered in time, refused");
                        own.push_back(answer(cid, kid, Err(UNAVAILABLE)));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    type Reader = tokio::io::Lines<BufReader<tokio::net::unix::OwnedReadHalf>>;

    const LOGIN: &str = ">CLIENT:CONNECT,7,1\r\n>CLIENT:ENV,n_clients=0\r\n>CLIENT:ENV,username=mrossi\r\n\
        >CLIENT:ENV,password=p=w,\"d\r\n>CLIENT:ENV,common_name=laptop\r\n>CLIENT:ENV,untrusted_ip=198.51.100.7\r\n\
        >CLIENT:ENV,session_state=Initial\r\n>CLIENT:ENV,session_id=c2Vzc2lvbi0x\r\n>CLIENT:ENV,END\r\n";

    async fn next(r: &mut Reader) -> String {
        let line = tokio::time::timeout(Duration::from_secs(5), r.next_line()).await;
        line.ok().and_then(Result::ok).flatten().unwrap_or_default()
    }

    #[test]
    fn notifications() {
        assert_eq!(note(">CLIENT:CONNECT,3,1"), Some(Note::Login { cid: 3, kid: 1, reauth: false }));
        assert_eq!(note(">CLIENT:REAUTH,3,2"), Some(Note::Login { cid: 3, kid: 2, reauth: true }));
        assert_eq!(note(">CLIENT:DISCONNECT,3"), Some(Note::Gone(3)));
        assert_eq!(note(">CLIENT:ENV,password=a=b"), Some(Note::Env("password".into(), "a=b".into())));
        // a value that reads END is not the end of the block
        assert_eq!(note(">CLIENT:ENV,username=END"), Some(Note::Env("username".into(), "END".into())));
        assert_eq!(note(">CLIENT:ENV,END"), Some(Note::End));
        assert_eq!(note(">CLIENT:ADDRESS,3,10.8.0.2,1"), Some(Note::Other));
        assert_eq!(note(">CLIENT:CONNECT,x"), Some(Note::Other));
        assert_eq!(note(">INFO:hello"), None);
    }

    #[test]
    fn answers() {
        assert_eq!(answer(3, 1, Ok(())), "client-auth-nt 3 1");
        let deny = answer(3, 1, Err("no\" \"x\nkill bob\\"));
        assert_eq!(deny.matches('"').count(), 4, "{deny}");
        assert!(!deny.contains('\n') && !deny.contains('\\'), "{deny}");
        assert_eq!(answer(3, 1, Err("")), "client-deny 3 1 \"refused\" \"refused\"");
    }

    #[test]
    fn token_states() {
        let mut r = Reading::new("office", 1, 1, true);
        for (v, want) in [
            ("Initial", OvpnAuthState::Password),
            ("Authenticated", OvpnAuthState::Token),
            ("Expired", OvpnAuthState::Expired),
            ("Invalid", OvpnAuthState::Expired),
            ("AuthenticatedEmptyUser", OvpnAuthState::Expired),
        ] {
            r.env("session_state", v.into());
            assert_eq!(r.request.state, want, "{v}");
        }
    }

    #[tokio::test]
    async fn a_login_and_a_command_share_the_connection() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sock = dir.path().join("mgmt.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("{e}"));
        let auth = Arc::new(Auth::default());
        auth.follow(vec![("office".into(), sock)]);
        assert!(auth.holds("office") && !auth.holds("home"));
        let (stream, _) = listener.accept().await.unwrap_or_else(|e| panic!("{e}"));
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read).lines();
        let _ = write.write_all(b">INFO:OpenVPN Management Interface Version 5\r\n").await;
        let _ = write.write_all(LOGIN.as_bytes()).await;

        let got = auth.wait(Duration::from_secs(5)).await;
        assert_eq!(got.len(), 1);
        let r = &got[0];
        assert_eq!((r.instance.as_str(), r.common_name.as_str(), r.username.as_str()), ("office", "laptop", "mrossi"));
        assert_eq!((r.password.as_str(), r.address.as_str()), ("p=w,\"d", "198.51.100.7"));
        assert_eq!(r.session_id, "c2Vzc2lvbi0x");
        assert!(!format!("{r:?}").contains("p=w"));
        // handed out once
        assert!(auth.wait(Duration::from_millis(20)).await.is_empty());

        // a status asked while the login waits, a notification in its middle
        let a = auth.clone();
        let status = tokio::spawn(async move { a.command("office", "status 3").await });
        assert_eq!(next(&mut read).await, "status 3");
        let _ = write.write_all(b"TITLE\tx\r\n>BYTECOUNT:1,2\r\nCLIENT_LIST\ty\r\nEND\r\n").await;
        let lines = status.await.ok().and_then(Result::ok).unwrap_or_default();
        assert_eq!(lines, vec!["TITLE\tx", "CLIENT_LIST\ty"]);

        let (a, id) = (auth.clone(), r.id);
        let decided = tokio::spawn(async move { a.decide(id, Ok(())).await });
        assert_eq!(next(&mut read).await, "client-auth-nt 7 1");
        let _ = write.write_all(b"SUCCESS: client-auth command succeeded\r\n").await;
        assert!(decided.await.unwrap_or(false));
        // answered: a second answer finds nothing
        assert!(!auth.decide(id, Err("late")).await);

        // the client left before the answer
        let _ = write.write_all(LOGIN.as_bytes()).await;
        let id = auth.wait(Duration::from_secs(5)).await.first().map_or(0, |r| r.id);
        let _ = write.write_all(b">CLIENT:DISCONNECT,7\r\n>CLIENT:ENV,END\r\n").await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!auth.decide(id, Ok(())).await);

        auth.follow(vec![]);
        assert!(!auth.holds("office") && auth.command("office", "state").await.is_err());
    }

    #[tokio::test]
    async fn nobody_answers() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let sock = dir.path().join("mgmt.sock");
        let listener = UnixListener::bind(&sock).unwrap_or_else(|e| panic!("{e}"));
        let auth = Arc::new(Auth::default());
        auth.follow(vec![("office".into(), sock)]);
        let (stream, _) = listener.accept().await.unwrap_or_else(|e| panic!("{e}"));
        let (read, mut write) = stream.into_split();
        let mut read = BufReader::new(read).lines();
        let _ = write.write_all(LOGIN.as_bytes()).await;
        assert_eq!(auth.wait(Duration::from_secs(5)).await.len(), 1);
        for p in lock(&auth.queue).pending.values_mut() {
            p.deadline = Instant::now();
        }
        let line = next(&mut read).await;
        assert!(line.starts_with("client-deny 7 1 ") && line.contains("\"TEMP:"), "{line}");
    }
}
