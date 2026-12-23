//! The unix socket: who may connect, one task per connection, one JSON line
//! per request.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use madmind_api::openvpn::{OvpnAuthDecideReply, OvpnAuthWaitReply};
use madmind_api::pki::OvpnProfileReply;
use madmind_api::secrets::{SecretInfoReply, SecretKeyReply, WgClientConfigReply};
use madmind_api::{
    Call, CommitReason, ErrorCode, FirewallClearReply, FirewallCompileReply, FirewallConfirmReply,
    FirewallCountersReply, FirewallRollbackReply, HealthReply, HealthStatus, HelloReply, MAX_LINE, PROTOCOL_VERSION,
    Response, parse_request,
};

use crate::dhcp::Dhcp;
use crate::dns::Dns;
use crate::firewall::{Firewall, FwError};
use crate::ipsec::Ipsec;
use crate::ovpn::Ovpn;
use crate::revproxy::Revproxy;
use crate::sessions::{self, SessError};
use crate::wg::Wg;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tracing::{debug, info, warn};

/// Connections served at once; the next ones wait.
const MAX_CONNECTIONS: usize = 64;
/// A connection idle this long is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Who may talk to madmind: root, plus the uids and gids given on the
/// command line (the backend's user once it runs unprivileged, MADMIN 2 phase 4).
#[derive(Debug, Clone, Default)]
pub struct Access {
    pub uids: Vec<u32>,
    pub gids: Vec<u32>,
}

impl Access {
    pub fn allows(&self, uid: u32, gid: u32) -> bool {
        uid == 0 || self.uids.contains(&uid) || self.gids.contains(&gid)
    }
}

/// The subsystems that run a service from a desired set (VPNs, DNS).
#[derive(Clone)]
pub struct Services {
    pub wg: Arc<Wg>,
    pub ipsec: Arc<Ipsec>,
    pub ovpn: Arc<Ovpn>,
    pub dns: Arc<Dns>,
    pub dhcp: Arc<Dhcp>,
    pub proxy: Arc<Revproxy>,
}

pub struct Server {
    listener: UnixListener,
    path: PathBuf,
    access: Arc<Access>,
    firewall: Arc<Firewall>,
    svc: Arc<Services>,
    started: Instant,
}

impl Server {
    /// Bind the socket, replacing a stale one. Mode 0660: the group is the
    /// directory's (systemd's RuntimeDirectory), the peer check decides.
    pub fn bind(path: &Path, access: Access, firewall: Arc<Firewall>, svc: Services) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        match std::fs::remove_file(path) {
            Ok(()) => debug!("stale socket removed"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
        }
        let listener = UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
            .with_context(|| format!("chmod {}", path.display()))?;
        Ok(Self {
            listener,
            path: path.to_path_buf(),
            access: Arc::new(access),
            firewall,
            svc: Arc::new(svc),
            started: Instant::now(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serve until `shutdown` turns true.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() { break; }
                }
                accepted = self.listener.accept() => {
                    let (stream, _) = match accepted {
                        Ok(a) => a,
                        Err(e) => { warn!("accept: {e}"); continue; }
                    };
                    let Ok(permit) = slots.clone().acquire_owned().await else { break };
                    let access = self.access.clone();
                    let firewall = self.firewall.clone();
                    let svc = self.svc.clone();
                    let started = self.started;
                    tokio::spawn(async move {
                        if let Err(e) = serve(stream, &access, &firewall, &svc, started).await {
                            debug!("connection closed: {e:#}");
                        }
                        drop(permit);
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&self.path);
        Ok(())
    }
}

async fn serve(
    stream: UnixStream,
    access: &Access,
    firewall: &Firewall,
    svc: &Services,
    started: Instant,
) -> Result<()> {
    let cred = stream.peer_cred().context("peer credentials")?;
    let (uid, gid) = (cred.uid(), cred.gid());
    if !access.allows(uid, gid) {
        warn!(uid, gid, pid = ?cred.pid(), "connection refused: not allowed");
        return Ok(());
    }
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut greeted = false;
    let mut line = Vec::with_capacity(512);
    loop {
        line.clear();
        let n = match tokio::time::timeout(IDLE_TIMEOUT, read_line(&mut reader, &mut line)).await {
            Ok(r) => r?,
            Err(_) => return Ok(()), // idle
        };
        let response = match n {
            None => return Ok(()), // EOF
            Some(LineRead::TooLong) => {
                // the rest of the line cannot be trusted: answer and close
                let resp = Response::err(0, ErrorCode::BadRequest, format!("line longer than {MAX_LINE} bytes"));
                send(&mut write, &resp).await?;
                return Ok(());
            }
            Some(LineRead::Line) => match std::str::from_utf8(&line) {
                Ok(text) => {
                    let text = text.trim_end_matches(['\r', '\n']);
                    handle(text, &mut greeted, uid, firewall, svc, started, &mut reader).await
                }
                Err(_) => Response::err(0, ErrorCode::BadRequest, "not UTF-8"),
            },
        };
        send(&mut write, &response).await?;
    }
}

enum LineRead {
    Line,
    TooLong,
}

/// One line into `buf`, at most MAX_LINE bytes. None at EOF.
async fn read_line<R: AsyncBufReadExt + Unpin>(reader: &mut R, buf: &mut Vec<u8>) -> Result<Option<LineRead>> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(if buf.is_empty() { None } else { Some(LineRead::Line) });
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > MAX_LINE {
                return Ok(Some(LineRead::TooLong));
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(Some(LineRead::Line));
        }
        let len = available.len();
        if buf.len() + len > MAX_LINE {
            return Ok(Some(LineRead::TooLong));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
}

async fn send<W: AsyncWriteExt + Unpin>(write: &mut W, response: &Response) -> Result<()> {
    let mut out = serde_json::to_vec(response)?;
    out.push(b'\n');
    write.write_all(&out).await?;
    write.flush().await?;
    Ok(())
}

/// The client closed its side. A line sent meanwhile is left to be read.
async fn closed<R: AsyncBufReadExt + Unpin>(reader: &mut R) {
    if reader.fill_buf().await.is_ok_and(|b| !b.is_empty()) {
        std::future::pending::<()>().await;
    }
}

async fn handle<R: AsyncBufReadExt + Unpin>(
    text: &str,
    greeted: &mut bool,
    uid: u32,
    firewall: &Firewall,
    svc: &Services,
    started: Instant,
    reader: &mut R,
) -> Response {
    // Sealed secrets opened here: the subsystems see plain values only
    let opened = match crate::vault::open_request(text) {
        Ok(opened) => opened,
        Err(e) => return Response::err(request_id(text), ErrorCode::Invalid, e),
    };
    let request = match parse_request(opened.as_deref().unwrap_or(text)) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match request.call {
        Call::Hello(hello) => {
            if hello.protocol != PROTOCOL_VERSION {
                return Response::err(
                    request.id,
                    ErrorCode::UnsupportedProtocol,
                    format!("protocol {} not supported (madmind speaks {PROTOCOL_VERSION})", hello.protocol),
                );
            }
            if !*greeted {
                info!(uid, client = %hello.client, "client connected");
            }
            *greeted = true;
            Response::ok(
                request.id,
                &HelloReply { daemon: env!("CARGO_PKG_VERSION").to_string(), protocol: PROTOCOL_VERSION },
            )
        }
        Call::Health => Response::ok(
            request.id,
            &HealthReply { status: HealthStatus::Ok, uptime_s: started.elapsed().as_secs(), pid: std::process::id() },
        ),
        _ if !*greeted => Response::err(request.id, ErrorCode::HelloRequired, "hello first"),
        Call::FirewallCompile(ruleset) => match madmind_nft::compile(&ruleset) {
            Ok(script) => Response::ok(request.id, &compile_reply(&ruleset, script)),
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e.to_string()),
        },
        Call::FirewallApply(ruleset) => match firewall.apply(&ruleset).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => fw_err(request.id, e),
        },
        Call::FirewallApplyPending(p) => match firewall.apply_pending(&p.ruleset, p.confirm_timeout).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => fw_err(request.id, e),
        },
        Call::FirewallConfirm => match firewall.confirm().await {
            Ok(confirmed) => Response::ok(request.id, &FirewallConfirmReply { confirmed }),
            Err(e) => fw_err(request.id, e),
        },
        Call::FirewallRollback => match firewall.rollback(CommitReason::Request).await {
            Ok(rolled_back) => Response::ok(request.id, &FirewallRollbackReply { rolled_back }),
            Err(e) => fw_err(request.id, e),
        },
        Call::FirewallClear => match firewall.clear().await {
            Ok(removed) => Response::ok(request.id, &FirewallClearReply { removed }),
            Err(e) => fw_err(request.id, e),
        },
        Call::FirewallCounters => match firewall.counters().await {
            Ok(rules) => Response::ok(request.id, &FirewallCountersReply { rules }),
            Err(e) => fw_err(request.id, e),
        },
        Call::FirewallStatus => Response::ok(request.id, &firewall.status().await),
        Call::EventsRead(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &crate::events::read(&req)),
        },
        Call::BlockedRead(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &crate::nflog::read(&req)),
        },
        Call::TrafficRead(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &crate::ctlog::read(&req)),
        },
        Call::SessionsList(req) => match sessions::list(req, firewall.loaded().await).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => sess_err(request.id, e),
        },
        Call::SessionsSelect(req) => match sessions::select(req, firewall.loaded().await).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => sess_err(request.id, e),
        },
        Call::FirewallTrace(req) => match req.ruleset.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e.to_string()),
            Ok(()) => {
                // Without the routing table the given interfaces still count
                let topo = sessions::topology().await.unwrap_or_default();
                Response::ok(request.id, &crate::eval::trace(&req.ruleset, &topo, &req.packet))
            }
        },
        Call::FirewallShadow(req) => match req.ruleset.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e.to_string()),
            Ok(()) => Response::ok(request.id, &crate::shadow::analyze(&req.ruleset)),
        },
        Call::ModuleTask(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::lifecycle::run(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::ModuleFilesRead(req) => {
            let read = tokio::task::spawn_blocking(move || Ok(crate::files::read(crate::vault::global()?, req.module)));
            match read.await.unwrap_or_else(|e| Err(format!("module files: {e}"))) {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            }
        }
        Call::ModuleFilesWrite(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::files::write(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::OvpnLegacy(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.ovpn.legacy(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::NetplanSet(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::network::set(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::NetplanDelete(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::network::delete(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::NetplanRead => match crate::network::read().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::NetplanApply => match crate::network::apply().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::PoolAddresses(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::network::pool_addresses(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::MadminRestart => match crate::network::restart_madmin().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::Panel(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::panel::run(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::Cron(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::cron::run(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::HostTask(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::host::run(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(crate::host::HostError::Busy(e)) => Response::err(request.id, ErrorCode::Busy, e),
                Err(crate::host::HostError::Failed(e)) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::HostQuery(req) => match crate::host::query(req).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::HostState(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &crate::host::state(&req)),
        },
        Call::CaptureCheck(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::capture::check(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::CaptureStart(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::capture::captures().start(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::CaptureRead(req) => match crate::capture::captures().read(&req) {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::CaptureStop(req) => match crate::capture::captures().stop(req).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::CaptureFetch(req) => match crate::capture::captures().fetch(&req) {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::CaptureDelete(req) => match crate::capture::captures().delete(req).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::WgApply(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.wg.apply(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::WgStatus => match svc.wg.status().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::IpsecApply(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.ipsec.apply(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::IpsecInitiate(ctl) => ipsec_control(&svc.ipsec, request.id, "initiate", ctl).await,
        Call::IpsecTerminate(ctl) => ipsec_control(&svc.ipsec, request.id, "terminate", ctl).await,
        Call::IpsecStatus => Response::ok(request.id, &svc.ipsec.status().await),
        Call::OvpnApply(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.ovpn.apply(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::OvpnStatus => Response::ok(request.id, &svc.ovpn.status().await),
        Call::OvpnAuthWait(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => {
                // Each login is handed out once: a backend that restarted must
                // not leave behind a wait that takes the next one for nobody
                tokio::select! {
                    biased;
                    () = closed(reader) => Response::err(request.id, ErrorCode::Failed, "the client is gone"),
                    requests = svc.ovpn.auth.wait(Duration::from_secs(req.timeout_s.into())) => {
                        Response::ok(request.id, &OvpnAuthWaitReply { requests })
                    }
                }
            }
        },
        Call::OvpnAuthDecide(req) => {
            let verdict = if req.allow { Ok(()) } else { Err(req.reason.as_str()) };
            let delivered = svc.ovpn.auth.decide(req.id, verdict).await;
            Response::ok(request.id, &OvpnAuthDecideReply { delivered })
        }
        Call::DnsApply(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.dns.apply(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::DnsCheck(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &svc.dns.check(req).await),
        },
        Call::DnsStatus => Response::ok(request.id, &svc.dns.status().await),
        Call::DhcpApply(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.dhcp.apply(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::DhcpRender(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &svc.dhcp.render(req).await),
        },
        Call::DhcpStatus => Response::ok(request.id, &svc.dhcp.status().await),
        Call::DhcpLeases => match svc.dhcp.leases().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::ProxyApply(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.proxy.apply(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::ProxyCheck(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &svc.proxy.check(req).await),
        },
        Call::ProxyStatus => Response::ok(request.id, &svc.proxy.status().await),
        Call::ProxyCertificate(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match crate::acme::certificate(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::ProxyCertificates => match crate::acme::certificates().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::ProxyPreflight => match crate::acme::preflight().await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => Response::err(request.id, ErrorCode::Failed, e),
        },
        Call::OvpnKill(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => match svc.ovpn.kill(req).await {
                Ok(reply) => Response::ok(request.id, &reply),
                Err(e) => Response::err(request.id, ErrorCode::Failed, e),
            },
        },
        Call::SessionsClose(req) => match sessions::close(req).await {
            Ok(reply) => Response::ok(request.id, &reply),
            Err(e) => sess_err(request.id, e),
        },
        Call::SecretGenerate(req) => secret_reply(request.id, |v| v.generate(req.kind)),
        Call::SecretSeal(req) => match req.kind.check_value(&req.value) {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => secret_reply(request.id, |v| v.seal_reply(req.kind, &req.value)),
        },
        Call::SecretInfo => secret_reply(request.id, |v| Ok(SecretInfoReply { key_id: v.id().to_string() })),
        Call::SecretExportKey => {
            secret_reply(request.id, |v| Ok(SecretKeyReply { key_id: v.id().to_string(), key: v.key_b64() }))
        }
        Call::SecretReseal(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => secret_reply(request.id, |v| v.reseal(&req)),
        },
        Call::PkiCreateCa(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => pki_call(request.id, move |v| crate::pki::create_ca(v, &req)).await,
        },
        Call::PkiIssue(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => pki_call(request.id, move |v| crate::pki::issue(v, &req)).await,
        },
        Call::PkiCrl(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => pki_call(request.id, move |_| crate::pki::crl(&req)).await,
        },
        Call::PkiTlsServer => pki_call(request.id, |v| crate::pki::tls_server(v, &crate::pki::Tools::default())).await,
        Call::OvpnProfile(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => {
                pki_call(request.id, move |_| {
                    crate::pki::profile(&crate::pki::Tools::default(), &req).map(|config| OvpnProfileReply { config })
                })
                .await
            }
        },
        Call::WgClientConfig(req) => match req.check() {
            Err(e) => Response::err(request.id, ErrorCode::Invalid, e),
            Ok(()) => Response::ok(request.id, &WgClientConfigReply { config: req.render() }),
        },
    }
}

/// A PKI call, off the runtime (key generation, openvpn --genkey).
async fn pki_call<T, F>(id: u64, f: F) -> Response
where
    T: serde::Serialize + Send + 'static,
    F: FnOnce(&'static crate::vault::Vault) -> Result<T, String> + Send + 'static,
{
    let done = tokio::task::spawn_blocking(move || crate::vault::global().and_then(f)).await;
    match done {
        Ok(Ok(reply)) => Response::ok(id, &reply),
        Ok(Err(e)) => Response::err(id, ErrorCode::Failed, e),
        Err(e) => Response::err(id, ErrorCode::Internal, format!("PKI task: {e}")),
    }
}

/// A call of the key: refused when madmind has no usable key.
fn secret_reply<T: serde::Serialize>(
    id: u64,
    f: impl FnOnce(&'static crate::vault::Vault) -> Result<T, String>,
) -> Response {
    match crate::vault::global().and_then(f) {
        Ok(reply) => Response::ok(id, &reply),
        Err(e) => Response::err(id, ErrorCode::Failed, e),
    }
}

/// The id of a request refused before parsing (0 when there is none).
fn request_id(text: &str) -> u64 {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.get("id").and_then(serde_json::Value::as_u64))
        .unwrap_or(0)
}

async fn ipsec_control(ipsec: &Ipsec, id: u64, cmd: &'static str, ctl: madmind_api::ipsec::IpsecControl) -> Response {
    if let Err(e) = ctl.check() {
        return Response::err(id, ErrorCode::Invalid, e);
    }
    match ipsec.control(cmd, ctl).await {
        Ok(reply) => Response::ok(id, &reply),
        Err(e) => Response::err(id, ErrorCode::Failed, e),
    }
}

fn sess_err(id: u64, e: SessError) -> Response {
    match e {
        SessError::NoRuleset => Response::err(id, ErrorCode::Invalid, "no ruleset loaded by madmind to judge against"),
        SessError::Failed(m) => Response::err(id, ErrorCode::Failed, m),
    }
}

fn fw_err(id: u64, e: FwError) -> Response {
    match e {
        FwError::Invalid(m) => Response::err(id, ErrorCode::Invalid, m),
        FwError::Failed(m) => Response::err(id, ErrorCode::Failed, m),
    }
}

pub fn compile_reply(ruleset: &madmind_api::firewall::Ruleset, script: String) -> FirewallCompileReply {
    FirewallCompileReply {
        script,
        chains: ruleset.chains.len(),
        rules: ruleset.chains.iter().map(|c| c.rules.len()).sum(),
        sets: ruleset.sets.len(),
        elements: ruleset.sets.iter().map(|s| s.elements.len()).sum(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn me() -> Access {
        Access { uids: vec![current_uid()], gids: vec![] }
    }

    fn current_uid() -> u32 {
        std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m)).unwrap_or(0)
    }

    async fn start(access: Access) -> (tempfile::TempDir, PathBuf, watch::Sender<bool>) {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let path = dir.path().join("m.sock");
        let firewall = Arc::new(Firewall::new(dir.path().join("no-nft"), dir.path().join("firewall.nft")));
        let svc = Services {
            wg: Arc::new(Wg::new(dir.path().join("wireguard.json"))),
            ipsec: Arc::new(Ipsec::new(dir.path().join("ipsec.json"), dir.path().join("charon.vici"))),
            ovpn: Arc::new(Ovpn::new(
                dir.path().join("openvpn.json"),
                crate::ovpn::Paths {
                    etc: dir.path().join("etc"),
                    run: dir.path().join("run"),
                    log: dir.path().join("log"),
                    systemctl: dir.path().join("no-systemctl"),
                },
            )),
            dns: Arc::new(Dns::new(
                dir.path().join("dns.json"),
                crate::dns::Paths {
                    etc: dir.path().join("bind"),
                    systemctl: dir.path().join("no-systemctl"),
                    checkconf: dir.path().join("no-checkconf"),
                    checkzone: dir.path().join("no-checkzone"),
                    tmp: dir.path().to_path_buf(),
                    net: dir.path().join("net"),
                },
            )),
            dhcp: Arc::new(Dhcp::new(
                dir.path().join("dhcp.json"),
                crate::dhcp::Paths {
                    conf: dir.path().join("kea-dhcp4.conf"),
                    socket: dir.path().join("no-kea.sock"),
                    systemctl: dir.path().join("no-systemctl"),
                    journalctl: dir.path().join("no-journalctl"),
                    net: dir.path().join("net"),
                },
            )),
            proxy: Arc::new(Revproxy::new(
                dir.path().join("revproxy.json"),
                crate::revproxy::Paths {
                    etc: dir.path().join("nginx-revproxy"),
                    systemctl: dir.path().join("no-systemctl"),
                    nginx: dir.path().join("no-nginx"),
                    runner: vec![],
                    ..crate::revproxy::Paths::default()
                },
            )),
        };
        let server = Server::bind(&path, access, firewall, svc).unwrap_or_else(|e| panic!("bind: {e}"));
        let (tx, rx) = watch::channel(false);
        tokio::spawn(server.run(rx));
        (dir, path, tx)
    }

    async fn exchange(path: &Path, lines: &[&str]) -> Vec<serde_json::Value> {
        let stream = UnixStream::connect(path).await.unwrap_or_else(|e| panic!("connect: {e}"));
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut out = Vec::new();
        for l in lines {
            let _ = write.write_all(format!("{l}\n").as_bytes()).await;
            let mut resp = String::new();
            let _ = reader.read_line(&mut resp).await;
            out.push(serde_json::from_str(&resp).unwrap_or(serde_json::Value::Null));
        }
        out
    }

    #[tokio::test]
    async fn hello_then_health() {
        let (_d, path, _tx) = start(me()).await;
        let r = exchange(
            &path,
            &[r#"{"id":1,"method":"hello","params":{"client":"test","protocol":1}}"#, r#"{"id":2,"method":"health"}"#],
        )
        .await;
        assert_eq!(r[0]["id"], 1);
        assert_eq!(r[0]["result"]["protocol"], 1);
        assert_eq!(r[1]["id"], 2);
        assert_eq!(r[1]["result"]["status"], "ok");
    }

    /// The wait for logins ends with its client; a line sent meanwhile does not end it.
    #[tokio::test]
    async fn closed_only_at_the_end() {
        let (near, far) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
        let mut reader = BufReader::new(near);
        let short = Duration::from_millis(50);
        assert!(tokio::time::timeout(short, closed(&mut reader)).await.is_err());
        drop(far);
        assert!(tokio::time::timeout(Duration::from_secs(5), closed(&mut reader)).await.is_ok());

        let (near, mut far) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
        let mut reader = BufReader::new(near);
        let _ = far.write_all(b"next\n").await;
        assert!(tokio::time::timeout(short, closed(&mut reader)).await.is_err());
        let mut line = Vec::new();
        assert!(matches!(read_line(&mut reader, &mut line).await, Ok(Some(LineRead::Line))));
        assert_eq!(line, b"next");
    }

    #[tokio::test]
    async fn wrong_protocol_refused() {
        let (_d, path, _tx) = start(me()).await;
        let r = exchange(&path, &[r#"{"id":5,"method":"hello","params":{"client":"t","protocol":99}}"#]).await;
        assert_eq!(r[0]["error"]["code"], "unsupported_protocol");
    }

    #[tokio::test]
    async fn bad_lines_answered_connection_kept() {
        let (_d, path, _tx) = start(me()).await;
        let r = exchange(&path, &["{", r#"{"id":4,"method":"nope"}"#, r#"{"id":6,"method":"health"}"#]).await;
        assert_eq!(r[0]["error"]["code"], "bad_request");
        assert_eq!(r[1]["id"], 4);
        assert_eq!(r[1]["error"]["code"], "bad_request");
        assert_eq!(r[2]["result"]["status"], "ok");
    }

    #[tokio::test]
    async fn too_long_line_closes() {
        let (_d, path, _tx) = start(me()).await;
        let stream = UnixStream::connect(&path).await.unwrap_or_else(|e| panic!("connect: {e}"));
        let (mut read, mut write) = stream.into_split();
        let big = vec![b'a'; MAX_LINE + 10];
        let _ = write.write_all(&big).await;
        let _ = write.write_all(b"\n").await;
        let mut out = String::new();
        let _ = read.read_to_string(&mut out).await;
        assert!(out.contains("bad_request"), "{out}");
    }

    #[tokio::test]
    async fn stranger_refused() {
        // only root and uid 4242 (not us, unless the tests run as root)
        if current_uid() == 0 {
            return;
        }
        let (_d, path, _tx) = start(Access { uids: vec![4242], gids: vec![] }).await;
        let stream = UnixStream::connect(&path).await.unwrap_or_else(|e| panic!("connect: {e}"));
        let (mut read, mut write) = stream.into_split();
        let _ = write.write_all(b"{\"id\":1,\"method\":\"health\"}\n").await;
        let mut out = String::new();
        let _ = read.read_to_string(&mut out).await;
        assert!(out.is_empty(), "{out}");
    }

    #[tokio::test]
    async fn firewall_compile_after_hello() {
        let (_d, path, _tx) = start(me()).await;
        let compile = r#"{"id":2,"method":"firewall_compile","params":{"chains":[{"name":"input","hook":"input","rules":[{"iif":"lo","action":{"type":"accept"}}]}]}}"#;
        let r = exchange(&path, &[compile]).await;
        assert_eq!(r[0]["error"]["code"], "hello_required");
        let r = exchange(&path, &[r#"{"id":1,"method":"hello","params":{"client":"t","protocol":1}}"#, compile]).await;
        let script = r[1]["result"]["script"].as_str().unwrap_or_default();
        assert!(script.contains("iifname \"lo\" accept"), "{script}");
        assert_eq!(r[1]["result"]["rules"], 1);
        let bad = r#"{"id":3,"method":"firewall_compile","params":{"chains":[{"name":"input","hook":"input","rules":[{"action":{"type":"jump","chain":"x"}}]}]}}"#;
        let r = exchange(&path, &[r#"{"id":1,"method":"hello","params":{"client":"t","protocol":1}}"#, bad]).await;
        assert_eq!(r[1]["error"]["code"], "invalid");
        let inject = r#"{"id":4,"method":"firewall_compile","params":{"chains":[{"name":"input","hook":"input","rules":[{"comment":"x\" ; flush ruleset ; \"","action":{"type":"accept"}}]}]}}"#;
        let r = exchange(&path, &[r#"{"id":1,"method":"hello","params":{"client":"t","protocol":1}}"#, inject]).await;
        assert_eq!(r[1]["error"]["code"], "bad_request");
    }

    #[tokio::test]
    async fn firewall_calls() {
        let (_d, path, _tx) = start(me()).await;
        let hello = r#"{"id":1,"method":"hello","params":{"client":"t","protocol":1}}"#;
        let apply = r#"{"id":2,"method":"firewall_apply","params":{"chains":[{"name":"input","hook":"input","rules":[{"iif":"lo","action":{"type":"accept"}}]}]}}"#;
        let r = exchange(&path, &[apply]).await;
        assert_eq!(r[0]["error"]["code"], "hello_required");
        // no nft here: refused as failed, nothing loaded
        let r = exchange(&path, &[hello, apply, r#"{"id":3,"method":"firewall_status"}"#]).await;
        assert_eq!(r[1]["error"]["code"], "failed");
        assert_eq!(r[2]["result"]["loaded"], false);
        assert_eq!(r[2]["result"]["managed"], false);
        let r = exchange(&path, &[hello, r#"{"id":4,"method":"firewall_counters"}"#]).await;
        assert_eq!(r[1]["result"]["rules"], serde_json::json!([]));
    }

    #[test]
    fn access_rules() {
        let a = Access { uids: vec![10], gids: vec![20] };
        assert!(a.allows(0, 999));
        assert!(a.allows(10, 999));
        assert!(a.allows(999, 20));
        assert!(!a.allows(999, 999));
    }
}
