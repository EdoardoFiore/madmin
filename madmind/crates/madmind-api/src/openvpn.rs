//! OpenVPN instances as madmind keeps them (`ovpn_apply`, `ovpn_status`,
//! `ovpn_kill`).
//!
//! The caller sends the whole desired set. madmind writes each instance's
//! configuration from these typed values (server: `/etc/openvpn/server/<id>.conf`
//! and its client-config-dir; client: `/etc/openvpn/client/<id>.conf` and the
//! files of the imported profile), starts, restarts (configuration changed) or
//! stops its systemd unit, and removes the instances of its own no longer in
//! the set. The PKI of a server (CA, certificate, key, CRL, tls-crypt-v2 key)
//! comes with it (keys sealed) and is written to `/etc/openvpn/server/<id>/`. Status
//! and disconnections go through each instance's management socket. A key or
//! a password never appears in a reply, an error or a log line.

use std::fmt;
use std::net::IpAddr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::wireguard::IpNet;

pub const MAX_INSTANCES: usize = 64;
pub const MAX_CLIENTS: usize = 10_000;
pub const MAX_ROUTES: usize = 1024;
/// Largest PEM block or key file of a client profile.
pub const MAX_PEM: usize = 64 * 1024;

/// An instance id: `[a-z0-9_-]`, at most 24 (a file and unit name).
pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 24
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A tun interface name: what the kernel takes, no `+`, at most 15.
pub fn valid_interface(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s != "."
        && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A client name (certificate common name, CCD file name): `[A-Za-z0-9._-]`, at most 64.
pub fn valid_common_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "."
        && s != ".."
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// An algorithm name or TLS version (`AES-256-GCM`, `SHA256`, `1.2`).
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'))
}

/// A host name or IP address of the remote server.
fn host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
}

/// A PEM block or key file: printable ASCII and line breaks.
fn pem(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= MAX_PEM
        && s.bytes().all(|b| b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b))
}

fn v4(net: &IpNet) -> bool {
    net.addr.is_ipv4()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OvpnProto {
    Udp,
    Tcp,
}

impl OvpnProto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

/// A client of a server: its address in the tunnel and the networks behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnCcd {
    pub common_name: String,
    #[schemars(with = "String")]
    pub address: std::net::Ipv4Addr,
    /// Networks routed to this client inside OpenVPN (`iroute`).
    #[serde(default)]
    pub iroutes: Vec<IpNet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnServer {
    pub port: u16,
    pub proto: OvpnProto,
    /// The tunnel network (IPv4), the server takes its first address.
    pub subnet: IpNet,
    pub cipher: String,
    pub auth: String,
    pub tls_version_min: String,
    /// DNS servers pushed to clients.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub dns: Vec<IpAddr>,
    /// Push the default route (full tunnel).
    #[serde(default)]
    pub redirect_gateway: bool,
    /// Networks pushed to clients as routes.
    #[serde(default)]
    pub push_routes: Vec<IpNet>,
    /// Networks routed into the tunnel on this machine (behind clients).
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// Every client that may connect (one CCD file each).
    #[serde(default)]
    pub clients: Vec<OvpnCcd>,
    /// Clients give a username and a password besides their certificate; the
    /// backend answers each login ([`OvpnAuthWait`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_auth: bool,
    /// The server's PKI, written into `/etc/openvpn/server/<id>/`.
    pub pki: OvpnServerPki,
}

/// The PKI files of a server (2.27.0). `key` and `tls_crypt_v2` arrive
/// sealed and are opened by madmind; Debug never shows them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnServerPki {
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub tls_crypt_v2: String,
    pub crl: String,
}

impl fmt::Debug for OvpnServerPki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OvpnServerPki(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OvpnTlsKind {
    Crypt,
    CryptV2,
    Auth,
}

/// The tls-crypt / tls-crypt-v2 / tls-auth key of a profile. Debug never shows it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnTls {
    pub kind: OvpnTlsKind,
    pub key: String,
    /// tls-auth key direction (0 or 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<u8>,
}

impl fmt::Debug for OvpnTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OvpnTls").field("kind", &self.kind).field("key", &"..").finish()
    }
}

/// Username and password for auth-user-pass. Debug never shows them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for OvpnCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OvpnCredentials(..)")
    }
}

/// An imported client profile (MADMIN as a client of another server).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnClientProfile {
    pub remote: String,
    pub port: u16,
    pub proto: OvpnProto,
    pub ca: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<OvpnTls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<OvpnCredentials>,
}

impl fmt::Debug for OvpnClientProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OvpnClientProfile")
            .field("remote", &self.remote)
            .field("port", &self.port)
            .field("proto", &self.proto)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnInstance {
    pub id: String,
    pub interface: String,
    /// Wanted running (unit started) or only kept (configuration written, unit stopped).
    pub running: bool,
    /// Changed by the caller when something outside the configuration changed
    /// (a renewed server certificate): a running instance is restarted.
    #[serde(default)]
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<OvpnServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<OvpnClientProfile>,
}

impl OvpnInstance {
    pub fn is_server(&self) -> bool {
        self.server.is_some()
    }

    pub fn check(&self) -> Result<(), String> {
        let id = &self.id;
        if !valid_id(id) {
            return Err(format!("invalid instance id {id:?}"));
        }
        if self.revision.len() > 128 {
            return Err(format!("{id}: revision too long"));
        }
        if !valid_interface(&self.interface) {
            return Err(format!("{id}: invalid interface {:?}", self.interface));
        }
        match (&self.server, &self.client) {
            (Some(s), None) => {
                if s.port == 0 {
                    return Err(format!("{id}: port 0"));
                }
                if !v4(&s.subnet) || s.subnet.prefix > 30 || s.subnet.prefix < 8 {
                    return Err(format!("{id}: the subnet must be IPv4, /8 to /30"));
                }
                for t in [&s.cipher, &s.auth, &s.tls_version_min] {
                    if !token(t) {
                        return Err(format!("{id}: invalid algorithm {t:?}"));
                    }
                }
                if s.dns.len() > 16 {
                    return Err(format!("{id}: more than 16 DNS servers"));
                }
                if s.push_routes.len() > MAX_ROUTES || s.routes.len() > MAX_ROUTES {
                    return Err(format!("{id}: more than {MAX_ROUTES} routes"));
                }
                if !s.push_routes.iter().chain(&s.routes).all(v4) {
                    return Err(format!("{id}: routes must be IPv4"));
                }
                if s.clients.len() > MAX_CLIENTS {
                    return Err(format!("{id}: more than {MAX_CLIENTS} clients"));
                }
                let p = &s.pki;
                if ![&p.ca, &p.cert, &p.key, &p.tls_crypt_v2, &p.crl].into_iter().all(|b| pem(b)) {
                    return Err(format!("{id}: invalid PKI block"));
                }
                let mut names = std::collections::HashSet::new();
                for c in &s.clients {
                    if !valid_common_name(&c.common_name) || !names.insert(c.common_name.as_str()) {
                        return Err(format!("{id}: invalid or repeated client {:?}", c.common_name));
                    }
                    if c.iroutes.len() > MAX_ROUTES || !c.iroutes.iter().all(v4) {
                        return Err(format!("{id}/{}: invalid iroutes", c.common_name));
                    }
                }
            }
            (None, Some(c)) => {
                if !host(&c.remote) || c.port == 0 {
                    return Err(format!("{id}: invalid remote"));
                }
                let blocks = [Some(&c.ca), c.cert.as_ref(), c.key.as_ref(), c.tls.as_ref().map(|t| &t.key)];
                if !blocks.into_iter().flatten().all(|b| pem(b)) {
                    return Err(format!("{id}: invalid certificate or key block"));
                }
                if c.cert.is_some() != c.key.is_some() {
                    return Err(format!("{id}: a certificate needs its key"));
                }
                if c.tls.as_ref().is_some_and(|t| t.direction.is_some_and(|d| d > 1)) {
                    return Err(format!("{id}: tls-auth direction 0 or 1"));
                }
                if let Some(cr) = &c.credentials {
                    let ok = |v: &str| !v.is_empty() && v.len() <= 255 && !v.chars().any(char::is_control);
                    if !ok(&cr.username) || !ok(&cr.password) {
                        return Err(format!("{id}: invalid credentials"));
                    }
                }
            }
            _ => return Err(format!("{id}: exactly one of server and client")),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnApply {
    pub instances: Vec<OvpnInstance>,
}

impl OvpnApply {
    pub fn check(&self) -> Result<(), String> {
        if self.instances.len() > MAX_INSTANCES {
            return Err(format!("more than {MAX_INSTANCES} instances"));
        }
        let (mut ids, mut ifaces, mut ports) =
            (std::collections::HashSet::new(), std::collections::HashSet::new(), std::collections::HashSet::new());
        for i in &self.instances {
            i.check()?;
            if !ids.insert(i.id.as_str()) {
                return Err(format!("instance {} appears twice", i.id));
            }
            if !ifaces.insert(i.interface.as_str()) {
                return Err(format!("interface {} used twice", i.interface));
            }
            if let Some(s) = &i.server
                && !ports.insert((s.port, s.proto))
            {
                return Err(format!("{} {} used twice", s.proto.as_str(), s.port));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnInstanceError {
    pub instance: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnApplyReply {
    /// Configuration written (new or changed).
    pub written: Vec<String>,
    pub started: Vec<String>,
    /// Running with a changed configuration: restarted (its clients reconnect).
    pub restarted: Vec<String>,
    pub stopped: Vec<String>,
    /// Instances of madmind's no longer in the set: stopped, files removed.
    pub removed: Vec<String>,
    pub errors: Vec<OvpnInstanceError>,
}

/// A client connected to a server (management `status 3`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnConnected {
    pub common_name: String,
    pub real_address: String,
    pub virtual_address: String,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    /// Unix time of the connection.
    pub connected_since: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnInstanceStatus {
    pub id: String,
    /// The systemd unit is active.
    pub active: bool,
    /// Server: the connected clients.
    pub connected: Vec<OvpnConnected>,
    /// Client: OpenVPN's state (CONNECTED, RECONNECTING, ...), "" when unknown.
    pub state: String,
    /// Client: the address received in the tunnel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_ip: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnStatusReply {
    pub instances: Vec<OvpnInstanceStatus>,
}

/// Disconnect a client of a server (its certificate common name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnKill {
    pub id: String,
    pub common_name: String,
}

impl OvpnKill {
    pub fn check(&self) -> Result<(), String> {
        if !valid_id(&self.id) || !valid_common_name(&self.common_name) {
            return Err("invalid instance id or client name".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnKillReply {
    pub killed: bool,
}

// --- User authentication --------------------------------------------------------------

/// Longest `ovpn_auth_wait`, in seconds.
pub const AUTH_WAIT_MAX: u32 = 60;

/// Take the logins waiting for an answer; with none, wait for the first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnAuthWait {
    pub timeout_s: u32,
}

impl OvpnAuthWait {
    pub fn check(&self) -> Result<(), String> {
        if self.timeout_s > AUTH_WAIT_MAX {
            return Err(format!("timeout_s: at most {AUTH_WAIT_MAX}"));
        }
        Ok(())
    }
}

/// What the client proved itself with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OvpnAuthState {
    /// `password` is what the user typed.
    #[default]
    Password,
    /// A token this server gave after a login, checked by OpenVPN: only the
    /// account is left to check.
    Token,
    /// A token that is no longer good: the user must type the password again.
    Expired,
}

/// A login (or a renegotiation) waiting for an answer. Debug never shows the password.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnAuthRequest {
    pub id: u64,
    /// The server instance.
    pub instance: String,
    /// Of the client's certificate, already verified.
    pub common_name: String,
    pub username: String,
    pub password: String,
    pub state: OvpnAuthState,
    /// OpenVPN's id of the session the token belongs to: the same from the
    /// login to its last renewal.
    #[serde(default)]
    pub session_id: String,
    /// Where the client connects from.
    pub address: String,
    /// The session is up: a renegotiation, not a new login.
    pub reauth: bool,
}

impl fmt::Debug for OvpnAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OvpnAuthRequest")
            .field("id", &self.id)
            .field("instance", &self.instance)
            .field("common_name", &self.common_name)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Each login is handed out once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnAuthWaitReply {
    pub requests: Vec<OvpnAuthRequest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnAuthDecide {
    pub id: u64,
    pub allow: bool,
    /// Told to the client when refused.
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnAuthDecideReply {
    /// False when the login was no longer waiting (gone, already refused).
    pub delivered: bool,
}

// --- Instances from before 2.27.0 ------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OvpnLegacyAction {
    /// Its certificates, and its keys sealed.
    Read,
    /// Its easy-rsa folder goes.
    Remove,
    /// Its whole directory goes: the instance was deleted (refused while it
    /// has a configuration).
    Purge,
}

/// The easy-rsa PKI of a server instance made before 2.27.0.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnLegacy {
    pub id: String,
    pub action: OvpnLegacyAction,
}

impl OvpnLegacy {
    pub fn check(&self) -> Result<(), String> {
        if !valid_id(&self.id) {
            return Err("invalid instance id".into());
        }
        Ok(())
    }
}

/// A client's certificate and key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnLegacyClient {
    pub name: String,
    pub cert: String,
    /// Sealed as `ovpn_client_key`.
    pub key: String,
}

/// Files that are not there are null; the certificates as easy-rsa wrote them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnLegacyReply {
    pub ca: Option<String>,
    pub cert: Option<String>,
    /// easy-rsa's list of what it issued and revoked.
    pub index: Option<String>,
    /// Sealed, each as its own kind.
    pub ca_key: Option<String>,
    pub key: Option<String>,
    pub tls_crypt_v2: Option<String>,
    pub clients: Vec<OvpnLegacyClient>,
    /// Something was removed.
    pub removed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    pub fn server() -> OvpnInstance {
        OvpnInstance {
            id: "office".into(),
            interface: "tun94".into(),
            running: true,
            revision: String::new(),
            server: Some(OvpnServer {
                port: 1194,
                proto: OvpnProto::Udp,
                subnet: net("10.8.0.0/24"),
                cipher: "AES-256-GCM".into(),
                auth: "SHA256".into(),
                tls_version_min: "1.2".into(),
                dns: vec!["1.1.1.1".parse().unwrap_or_else(|e| panic!("{e}"))],
                redirect_gateway: false,
                push_routes: vec![net("192.168.1.0/24")],
                routes: vec![net("192.168.50.0/24")],
                clients: vec![OvpnCcd {
                    common_name: "alice".into(),
                    address: "10.8.0.2".parse().unwrap_or_else(|e| panic!("{e}")),
                    iroutes: vec![net("192.168.50.0/24")],
                }],
                user_auth: false,
                pki: OvpnServerPki {
                    ca: "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----".into(),
                    cert: "-----BEGIN CERTIFICATE-----\nSRV\n-----END CERTIFICATE-----".into(),
                    key: "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----".into(),
                    tls_crypt_v2: "-----BEGIN OpenVPN tls-crypt-v2 server key-----\nTLS\n-----END OpenVPN tls-crypt-v2 server key-----".into(),
                    crl: "-----BEGIN X509 CRL-----\nCRL\n-----END X509 CRL-----".into(),
                },
            }),
            client: None,
        }
    }

    pub fn client() -> OvpnInstance {
        OvpnInstance {
            id: "cli_hq".into(),
            interface: "tclihq".into(),
            running: true,
            revision: String::new(),
            server: None,
            client: Some(OvpnClientProfile {
                remote: "vpn.example.com".into(),
                port: 1194,
                proto: OvpnProto::Tcp,
                ca: "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----".into(),
                cert: Some("-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----".into()),
                key: Some("-----BEGIN PRIVATE KEY-----\nsecretkey\n-----END PRIVATE KEY-----".into()),
                tls: Some(OvpnTls { kind: OvpnTlsKind::Auth, key: "tlssecret".into(), direction: Some(1) }),
                credentials: Some(OvpnCredentials { username: "u".into(), password: "hunter2".into() }),
            }),
        }
    }

    #[test]
    fn checks() {
        assert_eq!(server().check(), Ok(()));
        assert_eq!(client().check(), Ok(()));
        let dbg = format!("{:?}", client());
        assert!(!dbg.contains("hunter2") && !dbg.contains("tlssecret") && !dbg.contains("secretkey"), "{dbg}");

        let mut s = server();
        s.id = "../x".into();
        assert!(s.check().is_err());
        let mut s = server();
        s.interface = "tun+".into();
        assert!(s.check().is_err());
        let mut s = server();
        if let Some(sv) = s.server.as_mut() {
            sv.cipher = "AES\npush x".into();
        }
        assert!(s.check().is_err());
        let mut s = server();
        if let Some(sv) = s.server.as_mut() {
            sv.clients[0].common_name = "../root".into();
        }
        assert!(s.check().is_err());
        let mut c = client();
        if let Some(cl) = c.client.as_mut() {
            cl.remote = "-x".into();
        }
        assert!(c.check().is_err());
        let mut c = client();
        if let Some(cl) = c.client.as_mut() {
            cl.ca = "\u{1b}[31m".into();
        }
        assert!(c.check().is_err());
        let mut both = server();
        both.client = client().client;
        assert!(both.check().is_err());

        let mut other = server();
        other.id = "home".into();
        other.interface = "tun95".into();
        assert!(OvpnApply { instances: vec![server(), other] }.check().is_err(), "same port twice");
    }
}
