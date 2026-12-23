//! Wire protocol between the MADMIN backend and madmind.
//!
//! One JSON object per line over the unix socket (`/run/madmind/madmind.sock`).
//! The client opens a connection, sends `hello` with the protocol version it
//! speaks, then any number of calls; every request carries an `id` that the
//! response repeats.
//!
//! ```text
//! -> {"id":1,"method":"hello","params":{"client":"madmin 2.5.0","protocol":1}}
//! <- {"id":1,"result":{"daemon":"0.1.0","protocol":1}}
//! -> {"id":2,"method":"health"}
//! <- {"id":2,"result":{"status":"ok","uptime_s":12,"pid":801}}
//! ```
//!
//! Unknown methods, unknown fields and malformed lines are answered with an
//! error, never ignored. `backend/core/madmind/client.py` is the Python side;
//! `madmind schema` prints the JSON Schema of this file.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub mod blocked;
pub mod capture;
pub mod dhcp;
pub mod dns;
pub mod events;
pub mod files;
pub mod firewall;
pub mod host;
pub mod ipsec;
pub mod modules;
pub mod network;
pub mod openvpn;
pub mod panel;
pub mod pki;
pub mod revproxy;
pub mod secrets;
pub mod sessions;
pub mod shadow;
pub mod trace;
pub mod traffic;
pub mod wireguard;

/// Version of this protocol. A client speaking another one is refused at hello.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest request line accepted, newline excluded (a ruleset with country
/// sets runs to a few MiB).
pub const MAX_LINE: usize = 32 << 20;

/// Default socket path.
pub const SOCKET_PATH: &str = "/run/madmind/madmind.sock";

/// A request: an id chosen by the client and the call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Request {
    pub id: u64,
    #[serde(flatten)]
    pub call: Call,
}

/// The calls madmind answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Call {
    /// First call of a connection: protocol negotiation.
    Hello(Hello),
    /// Liveness, allowed before hello (probes, the updater's health gate).
    Health,
    /// Check a firewall ruleset and return its nft script; changes nothing.
    FirewallCompile(firewall::Ruleset),
    /// Load a firewall ruleset (table `inet madmin`, one transaction) and keep
    /// it as the one loaded at boot. Nothing changes when it is the ruleset
    /// already loaded and the table was not touched since.
    FirewallApply(firewall::Ruleset),
    /// Load a ruleset to be confirmed (commit-confirm): the boot copy stays
    /// the last confirmed ruleset, and madmind loads it again by itself when
    /// [`Call::FirewallConfirm`] does not come within `confirm_timeout`
    /// seconds (or at its own restart). Applied while one is pending, the
    /// deadline starts again; a plain [`Call::FirewallApply`] while pending
    /// loads without confirming.
    FirewallApplyPending(FirewallApplyPending),
    /// The pending ruleset becomes the confirmed one (and the boot copy).
    FirewallConfirm,
    /// Back to the confirmed ruleset now.
    FirewallRollback,
    /// Remove table `inet madmin` and the boot copy.
    FirewallClear,
    /// Packet and byte counters of the commented rules of the loaded table.
    FirewallCounters,
    /// Tracked IPv4 connections, optionally with what the loaded ruleset
    /// decides about each ([`sessions`]).
    SessionsList(sessions::SessionsList),
    /// The connections the loaded ruleset decides in a given way (by default:
    /// denies), previewed or closed.
    SessionsSelect(sessions::SessionsSelect),
    /// Close the named connections.
    SessionsClose(sessions::SessionsClose),
    /// Which rules a new connection meets in the given ruleset ([`trace`]).
    FirewallTrace(trace::FirewallTrace),
    /// Rules of the given ruleset an earlier rule makes useless ([`shadow`]).
    FirewallShadow(shadow::FirewallShadow),
    /// Bring madmind's WireGuard interfaces to the given set ([`wireguard`]).
    WgApply(wireguard::WgApply),
    /// The WireGuard interfaces madmind manages, with their peers.
    WgStatus,
    /// Bring madmind's IPsec connections in charon to the given set ([`ipsec`]).
    IpsecApply(ipsec::IpsecApply),
    /// Initiate an IKE SA of madmind's, or one of its Child SAs.
    IpsecInitiate(ipsec::IpsecControl),
    /// Terminate an IKE SA of madmind's, or one of its Child SAs.
    IpsecTerminate(ipsec::IpsecControl),
    /// The SAs of madmind's connections.
    IpsecStatus,
    /// Bring madmind's OpenVPN instances to the given set ([`openvpn`]).
    OvpnApply(openvpn::OvpnApply),
    /// madmind's OpenVPN instances: unit state, connected clients, client state.
    OvpnStatus,
    /// Disconnect a client of an OpenVPN server.
    OvpnKill(openvpn::OvpnKill),
    /// Logins of the OpenVPN servers with user authentication, to be answered.
    OvpnAuthWait(openvpn::OvpnAuthWait),
    /// The answer to one of them.
    OvpnAuthDecide(openvpn::OvpnAuthDecide),
    /// Bring the DNS server (BIND9) to the given configuration ([`dns`]).
    DnsApply(dns::DnsApply),
    /// Check a DNS configuration as `dns_apply` would, changing nothing.
    DnsCheck(dns::DnsApply),
    /// named.service's state.
    DnsStatus,
    /// Bring the DHCP server (Kea DHCPv4) to the given configuration ([`dhcp`]).
    DhcpApply(dhcp::DhcpApply),
    /// kea-dhcp4.conf as `dhcp_apply` would write it, changing nothing.
    DhcpRender(dhcp::DhcpApply),
    /// Kea's state and the last apply's error.
    DhcpStatus,
    /// Kea's leases.
    DhcpLeases,
    /// Bring the reverse proxy (nginx-revproxy) to the given set ([`revproxy`]).
    ProxyApply(revproxy::ProxyApply),
    /// Check a reverse proxy set as `proxy_apply` would (`nginx -t`), changing nothing.
    ProxyCheck(revproxy::ProxyApply),
    /// nginx-revproxy.service's state.
    ProxyStatus,
    /// Issue or revoke a proxy host's certificate (certbot).
    ProxyCertificate(revproxy::ProxyCertificate),
    /// The certificates on disk and their ends.
    ProxyCertificates,
    /// What else holds ports 80 and 443.
    ProxyPreflight,
    /// Generate a WireGuard key or pre-shared key, sealed ([`secrets`]).
    SecretGenerate(secrets::SecretGenerate),
    /// Seal a secret that comes from outside (typed, imported).
    SecretSeal(secrets::SecretSeal),
    /// The id of the key sealed values carry.
    SecretInfo,
    /// The key itself, for a backup encrypted with a passphrase.
    SecretExportKey,
    /// Seal again under the local key values of another instance (restore).
    SecretReseal(secrets::SecretReseal),
    /// A WireGuard client's profile, its sealed keys opened.
    WgClientConfig(secrets::WgClientConfig),
    /// A new CA for an OpenVPN server (key returned sealed).
    PkiCreateCa(pki::PkiCreateCa),
    /// A server or client certificate signed by a CA.
    PkiIssue(pki::PkiIssue),
    /// The revocation list of a CA.
    PkiCrl(pki::PkiCrl),
    /// A tls-crypt-v2 server key (returned sealed).
    PkiTlsServer,
    /// A client's .ovpn of a server instance.
    OvpnProfile(pki::OvpnProfile),
    /// A module's activation, takeover or deactivation on the system ([`modules`]).
    ModuleTask(modules::ModuleTask),
    /// A module's certificates and keys, for a backup ([`files`]).
    ModuleFilesRead(files::ModuleFilesRead),
    /// Those of a backup put back.
    ModuleFilesWrite(files::ModuleFilesWrite),
    /// The easy-rsa PKI of a server instance from before 2.27.0.
    OvpnLegacy(openvpn::OvpnLegacy),
    /// MADMIN's netplan file of an interface ([`network`]).
    NetplanSet(network::NetplanSet),
    /// Remove MADMIN's netplan file of an interface.
    NetplanDelete(network::NetplanDelete),
    /// Every netplan file (those with credentials named only).
    NetplanRead,
    /// `netplan apply`.
    NetplanApply,
    /// Add and remove the /32 addresses of the firewall's IP pools.
    PoolAddresses(network::PoolAddresses),
    /// Restart MADMIN (and madmind with it).
    MadminRestart,
    /// Port, public downloads and certificate of the panel's nginx ([`panel`]).
    Panel(panel::PanelTask),
    /// Root's crontab: jobs of the scripts directory ([`panel`]).
    Cron(panel::CronTask),
    /// Compile a capture filter ([`capture`]).
    CaptureCheck(capture::CaptureCheck),
    CaptureStart(capture::CaptureStart),
    CaptureRead(capture::CaptureRead),
    CaptureStop(capture::CaptureId),
    /// A piece of an ended capture's pcap.
    CaptureFetch(capture::CaptureFetch),
    /// Forget a capture and its pcap.
    CaptureDelete(capture::CaptureId),
    /// MADMIN's update, OS packages, reboot, support SSH ([`host`]).
    HostTask(host::HostTask),
    /// What only root, or a process out of MADMIN's sandbox, can read of the OS.
    HostQuery(host::HostQuery),
    /// The last MADMIN update, kernel trial and OS upgrade, as the updater left them.
    HostState(host::HostStateQuery),
    /// What is loaded, since when, how often it was put back.
    FirewallStatus,
    /// The events recorded after a cursor.
    EventsRead(events::EventsRead),
    /// The blocked packets logged after a cursor.
    BlockedRead(blocked::BlockedRead),
    /// The connections logged (conntrack DESTROY) after a cursor.
    TrafficRead(traffic::TrafficRead),
}

/// Shortest and longest confirmation window, in seconds.
pub const CONFIRM_TIMEOUT_MIN: u32 = 10;
pub const CONFIRM_TIMEOUT_MAX: u32 = 3600;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FirewallApplyPending {
    pub ruleset: firewall::Ruleset,
    /// Seconds ([`CONFIRM_TIMEOUT_MIN`]..=[`CONFIRM_TIMEOUT_MAX`]).
    pub confirm_timeout: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallApplyReply {
    /// False when the same ruleset was already loaded and intact.
    pub changed: bool,
    pub chains: usize,
    pub rules: usize,
    pub sets: usize,
    pub elements: usize,
    /// Unix time the loaded ruleset is rolled back at unless confirmed
    /// (None: it is the confirmed one). Without a boot copy there is
    /// nothing to go back to, and a pending apply is confirmed at once.
    #[serde(default)]
    pub pending_until: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommitOutcome {
    Confirmed,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CommitReason {
    /// Asked for (confirm or rollback call).
    Request,
    /// Not confirmed in time.
    Timeout,
    /// madmind started with a ruleset still pending: the boot copy was loaded.
    Restart,
}

/// How the last pending ruleset ended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CommitEvent {
    pub outcome: CommitOutcome,
    pub reason: CommitReason,
    /// Unix time.
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallConfirmReply {
    /// False when nothing was pending.
    pub confirmed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallRollbackReply {
    /// False when nothing was pending.
    pub rolled_back: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallClearReply {
    /// False when there was no table to remove.
    pub removed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RuleCounter {
    pub chain: String,
    pub comment: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallCountersReply {
    pub rules: Vec<RuleCounter>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallStatusReply {
    /// Table `inet madmin` is in the kernel.
    pub loaded: bool,
    /// A ruleset was applied through madmind (since its start, or found at
    /// start in the boot copy).
    pub managed: bool,
    /// Unix time of the last apply by madmind.
    pub applied_at: Option<u64>,
    /// Times the table was found changed or missing and loaded again.
    pub repairs: u64,
    /// The last failure (apply or repair), if any since the last success.
    pub last_error: Option<String>,
    /// Unix time the loaded ruleset is rolled back at unless confirmed.
    #[serde(default)]
    pub pending_until: Option<u64>,
    /// How the last pending ruleset ended (since madmind started).
    #[serde(default)]
    pub last_commit: Option<CommitEvent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallCompileReply {
    /// The script `nft -f` would load (table `inet madmin`).
    pub script: String,
    pub chains: usize,
    pub rules: usize,
    pub sets: usize,
    pub elements: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Who is calling, for the log (e.g. "madmin 2.5.0").
    pub client: String,
    pub protocol: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HelloReply {
    /// madmind's own version.
    pub daemon: String,
    pub protocol: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HealthReply {
    pub status: HealthStatus,
    pub uptime_s: u64,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ok,
    Degraded,
}

/// A response: `result` or `error`, never both.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Response {
    /// The request's id; 0 when the request could not be read.
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Not JSON, not a known call, wrong fields, line too long.
    BadRequest,
    /// Hello with another protocol version.
    UnsupportedProtocol,
    /// A call other than hello/health before hello.
    HelloRequired,
    /// Well-formed but refused (a ruleset that does not hold together).
    Invalid,
    /// The system refused the change (nft failed); nothing was changed.
    Failed,
    /// Another job has to end first; nothing was changed.
    Busy,
    Internal,
}

impl Response {
    pub fn ok<T: Serialize>(id: u64, result: &T) -> Self {
        match serde_json::to_value(result) {
            Ok(value) => Self { id, result: Some(value), error: None },
            Err(e) => Self::err(id, ErrorCode::Internal, format!("reply not serializable: {e}")),
        }
    }

    pub fn err(id: u64, code: ErrorCode, message: impl Into<String>) -> Self {
        Self { id, result: None, error: Some(ApiError { code, message: message.into() }) }
    }
}

/// Parse one request line. The error is the response to send back.
pub fn parse_request(line: &str) -> Result<Request, Response> {
    // The id first, so that a request with a bad call is answered with its id
    let id = serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v.get("id").and_then(serde_json::Value::as_u64))
        .unwrap_or(0);
    serde_json::from_str::<Request>(line)
        .map_err(|e| Response::err(id, ErrorCode::BadRequest, format!("invalid request: {e}")))
}

/// JSON Schema of the requests and responses (`madmind schema`).
pub fn schema() -> serde_json::Value {
    // Built as a map: one json! literal this long exceeds the macro recursion limit
    let replies: Vec<(&str, schemars::Schema)> = vec![
        ("hello", schemars::schema_for!(HelloReply)),
        ("health", schemars::schema_for!(HealthReply)),
        ("firewall_compile", schemars::schema_for!(FirewallCompileReply)),
        ("firewall_apply", schemars::schema_for!(FirewallApplyReply)),
        ("firewall_apply_pending", schemars::schema_for!(FirewallApplyReply)),
        ("firewall_confirm", schemars::schema_for!(FirewallConfirmReply)),
        ("firewall_rollback", schemars::schema_for!(FirewallRollbackReply)),
        ("firewall_clear", schemars::schema_for!(FirewallClearReply)),
        ("firewall_counters", schemars::schema_for!(FirewallCountersReply)),
        ("firewall_status", schemars::schema_for!(FirewallStatusReply)),
        ("sessions_list", schemars::schema_for!(sessions::SessionsListReply)),
        ("sessions_select", schemars::schema_for!(sessions::SessionsSelectReply)),
        ("sessions_close", schemars::schema_for!(sessions::SessionsCloseReply)),
        ("firewall_trace", schemars::schema_for!(trace::TraceReply)),
        ("firewall_shadow", schemars::schema_for!(shadow::ShadowReply)),
        ("module_task", schemars::schema_for!(modules::ModuleTaskReply)),
        ("module_files_read", schemars::schema_for!(files::ModuleFilesReply)),
        ("module_files_write", schemars::schema_for!(files::ModuleFilesWriteReply)),
        ("ovpn_legacy", schemars::schema_for!(openvpn::OvpnLegacyReply)),
        ("netplan_set", schemars::schema_for!(network::NetplanChangeReply)),
        ("netplan_delete", schemars::schema_for!(network::NetplanChangeReply)),
        ("netplan_read", schemars::schema_for!(network::NetplanReadReply)),
        ("pool_addresses", schemars::schema_for!(network::PoolAddressesReply)),
        ("panel", schemars::schema_for!(panel::PanelReply)),
        ("cron", schemars::schema_for!(panel::CronReply)),
        ("host_task", schemars::schema_for!(host::HostReply)),
        ("host_query", schemars::schema_for!(host::HostQueryReply)),
        ("host_state", schemars::schema_for!(host::HostStateReply)),
        ("capture_start", schemars::schema_for!(capture::CaptureId)),
        ("capture_read", schemars::schema_for!(capture::CaptureReadReply)),
        ("capture_fetch", schemars::schema_for!(capture::CaptureFetchReply)),
        ("wg_apply", schemars::schema_for!(wireguard::WgApplyReply)),
        ("wg_status", schemars::schema_for!(wireguard::WgStatusReply)),
        ("ipsec_apply", schemars::schema_for!(ipsec::IpsecApplyReply)),
        ("ipsec_initiate", schemars::schema_for!(ipsec::IpsecControlReply)),
        ("ipsec_terminate", schemars::schema_for!(ipsec::IpsecControlReply)),
        ("ipsec_status", schemars::schema_for!(ipsec::IpsecStatusReply)),
        ("ovpn_apply", schemars::schema_for!(openvpn::OvpnApplyReply)),
        ("ovpn_status", schemars::schema_for!(openvpn::OvpnStatusReply)),
        ("ovpn_kill", schemars::schema_for!(openvpn::OvpnKillReply)),
        ("dns_apply", schemars::schema_for!(dns::DnsApplyReply)),
        ("dns_check", schemars::schema_for!(dns::DnsCheckReply)),
        ("dns_status", schemars::schema_for!(dns::DnsStatusReply)),
        ("dhcp_apply", schemars::schema_for!(dhcp::DhcpApplyReply)),
        ("dhcp_render", schemars::schema_for!(dhcp::DhcpRenderReply)),
        ("dhcp_status", schemars::schema_for!(dhcp::DhcpStatusReply)),
        ("dhcp_leases", schemars::schema_for!(dhcp::DhcpLeasesReply)),
        ("proxy_apply", schemars::schema_for!(revproxy::ProxyApplyReply)),
        ("proxy_check", schemars::schema_for!(revproxy::ProxyCheckReply)),
        ("proxy_status", schemars::schema_for!(revproxy::ProxyStatusReply)),
        ("proxy_certificate", schemars::schema_for!(revproxy::ProxyCertificateReply)),
        ("proxy_certificates", schemars::schema_for!(revproxy::ProxyCertificatesReply)),
        ("proxy_preflight", schemars::schema_for!(revproxy::ProxyPreflightReply)),
        ("secret_generate", schemars::schema_for!(secrets::SecretReply)),
        ("secret_seal", schemars::schema_for!(secrets::SecretReply)),
        ("secret_info", schemars::schema_for!(secrets::SecretInfoReply)),
        ("secret_export_key", schemars::schema_for!(secrets::SecretKeyReply)),
        ("secret_reseal", schemars::schema_for!(secrets::SecretResealReply)),
        ("wg_client_config", schemars::schema_for!(secrets::WgClientConfigReply)),
        ("pki_create_ca", schemars::schema_for!(pki::PkiCertReply)),
        ("pki_issue", schemars::schema_for!(pki::PkiCertReply)),
        ("pki_crl", schemars::schema_for!(pki::PkiCrlReply)),
        ("pki_tls_server", schemars::schema_for!(secrets::SecretReply)),
        ("ovpn_profile", schemars::schema_for!(pki::OvpnProfileReply)),
        ("events_read", schemars::schema_for!(events::EventsReadReply)),
        ("blocked_read", schemars::schema_for!(blocked::BlockedReadReply)),
        ("traffic_read", schemars::schema_for!(traffic::TrafficReadReply)),
    ];
    let replies: serde_json::Map<String, serde_json::Value> =
        replies.into_iter().map(|(k, v)| (k.to_string(), v.to_value())).collect();
    serde_json::json!({
        "protocol": PROTOCOL_VERSION,
        "request": schemars::schema_for!(Request),
        "response": schemars::schema_for!(Response),
        "replies": replies,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_round_trip() {
        let req = Request { id: 7, call: Call::Hello(Hello { client: "t".into(), protocol: 1 }) };
        let line = serde_json::to_string(&req).unwrap_or_default();
        assert_eq!(line, r#"{"id":7,"method":"hello","params":{"client":"t","protocol":1}}"#);
        assert_eq!(parse_request(&line), Ok(req));
    }

    #[test]
    fn health_without_params() {
        assert_eq!(parse_request(r#"{"id":2,"method":"health"}"#), Ok(Request { id: 2, call: Call::Health }));
    }

    #[test]
    fn unknown_method_keeps_the_id() {
        let err = parse_request(r#"{"id":9,"method":"rm_rf"}"#).err();
        let err = err.and_then(|r| r.error.map(|e| (r.id, e.code)));
        assert_eq!(err, Some((9, ErrorCode::BadRequest)));
    }

    #[test]
    fn unknown_field_refused() {
        let line = r#"{"id":3,"method":"hello","params":{"client":"t","protocol":1,"admin":true}}"#;
        assert!(parse_request(line).is_err());
    }

    #[test]
    fn garbage_gets_id_zero() {
        let resp = parse_request("not json").err();
        assert_eq!(resp.map(|r| r.id), Some(0));
    }

    #[test]
    fn response_has_result_or_error() {
        let ok = serde_json::to_string(&Response::ok(1, &HealthStatus::Ok)).unwrap_or_default();
        assert_eq!(ok, r#"{"id":1,"result":"ok"}"#);
        let err = serde_json::to_string(&Response::err(2, ErrorCode::HelloRequired, "x")).unwrap_or_default();
        assert_eq!(err, r#"{"id":2,"error":{"code":"hello_required","message":"x"}}"#);
    }

    #[test]
    fn apply_pending_params() {
        let line =
            r#"{"id":5,"method":"firewall_apply_pending","params":{"ruleset":{"chains":[]},"confirm_timeout":120}}"#;
        let call = parse_request(line).map(|r| r.call);
        assert!(matches!(call, Ok(Call::FirewallApplyPending(FirewallApplyPending { confirm_timeout: 120, .. }))));
        let extra = r#"{"id":5,"method":"firewall_apply_pending","params":{"ruleset":{"chains":[]},"confirm_timeout":120,"x":1}}"#;
        assert!(parse_request(extra).is_err());
        assert_eq!(parse_request(r#"{"id":6,"method":"firewall_confirm"}"#).map(|r| r.call), Ok(Call::FirewallConfirm));
    }

    #[test]
    fn schema_lists_the_calls() {
        let text = schema().to_string();
        assert!(text.contains("hello") && text.contains("health"));
    }
}
