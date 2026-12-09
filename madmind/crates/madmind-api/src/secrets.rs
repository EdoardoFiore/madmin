//! Secrets sealed by madmind (`secret_*`, `wg_client_config`).
//!
//! The backend keeps VPN secrets (WireGuard keys, IPsec pre-shared keys, the
//! keys and passwords of imported OpenVPN profiles) only as blobs sealed with
//! a key that madmind alone holds (`/var/lib/madmind/secrets.key`):
//!
//! ```text
//! mms1.<key id, 16 hex>.<kind>.<base64url: nonce (12) | ciphertext + tag>
//! ```
//!
//! ChaCha20-Poly1305, the kind and key id authenticated with the ciphertext:
//! a blob opens only as the kind it was sealed as. madmind opens them where a
//! call needs the value (`wg_apply`, `ipsec_apply`, `ovpn_apply`: the fields
//! listed in [`SECRET_FIELDS`], where a value not sealed is refused) and never
//! returns one, except a WireGuard client's own profile (`wg_client_config`),
//! which its user downloads. Keys are generated here (`secret_generate`);
//! values that come from outside (a typed PSK, an imported profile) are
//! sealed with `secret_seal`. A backup made with a passphrase carries the key
//! (`secret_export_key`); a restore on another instance seals the blobs again
//! under the local key (`secret_reseal`).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::wireguard::WgKey;

/// Prefix of a sealed value.
pub const SEALED_PREFIX: &str = "mms1.";
/// Longest value sealed (an imported key or certificate block).
pub const MAX_SECRET: usize = 65_536;
pub const MAX_RESEAL: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// Private key of a WireGuard interface of this instance.
    WgPrivate,
    /// Private key of a WireGuard client of a server instance (in its profile).
    WgClient,
    /// WireGuard pre-shared key.
    WgPsk,
    /// IPsec pre-shared key.
    IpsecPsk,
    /// Private key of an imported OpenVPN profile.
    OvpnKey,
    /// TLS auth/crypt key of an imported OpenVPN profile.
    OvpnTls,
    /// Password of an imported OpenVPN profile.
    OvpnPassword,
    /// Private key of an OpenVPN server's CA (never returned open).
    OvpnCaKey,
    /// Private key of an OpenVPN server's certificate.
    OvpnServerKey,
    /// Private key of a client certificate of an OpenVPN server (in its profile).
    OvpnClientKey,
    /// tls-crypt-v2 server key of an OpenVPN server.
    OvpnTlsServer,
    /// base64 of a private file of a module, in a backup ([`crate::files`]).
    ModuleFile,
}

impl SecretKind {
    pub const ALL: [SecretKind; 12] = [
        Self::WgPrivate,
        Self::WgClient,
        Self::WgPsk,
        Self::IpsecPsk,
        Self::OvpnKey,
        Self::OvpnTls,
        Self::OvpnPassword,
        Self::OvpnCaKey,
        Self::OvpnServerKey,
        Self::OvpnClientKey,
        Self::OvpnTlsServer,
        Self::ModuleFile,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WgPrivate => "wg_private",
            Self::WgClient => "wg_client",
            Self::WgPsk => "wg_psk",
            Self::IpsecPsk => "ipsec_psk",
            Self::OvpnKey => "ovpn_key",
            Self::OvpnTls => "ovpn_tls",
            Self::OvpnPassword => "ovpn_password",
            Self::OvpnCaKey => "ovpn_ca_key",
            Self::OvpnServerKey => "ovpn_server_key",
            Self::OvpnClientKey => "ovpn_client_key",
            Self::OvpnTlsServer => "ovpn_tls_server",
            Self::ModuleFile => "module_file",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// A WireGuard key (base64 of 32 bytes).
    pub fn is_wg(self) -> bool {
        matches!(self, Self::WgPrivate | Self::WgClient | Self::WgPsk)
    }

    /// What a value of this kind must be before it is sealed.
    pub fn check_value(self, v: &str) -> Result<(), String> {
        if v.is_empty() || v.len() > MAX_SECRET {
            return Err(format!("{}: empty or too long", self.as_str()));
        }
        if self.is_wg() {
            return WgKey::try_from(v.to_string()).map(|_| ()).map_err(|e| format!("{}: {e}", self.as_str()));
        }
        let multiline = !matches!(self, Self::IpsecPsk | Self::OvpnPassword);
        if v.chars().any(|c| c.is_control() && !(multiline && matches!(c, '\n' | '\r' | '\t'))) {
            return Err(format!("{}: control character", self.as_str()));
        }
        Ok(())
    }
}

/// The parts of a sealed value (`mms1.<id>.<kind>.<data>`), unverified.
pub fn split_sealed(s: &str) -> Option<(&str, SecretKind, &str)> {
    let rest = s.strip_prefix(SEALED_PREFIX)?;
    let mut parts = rest.splitn(3, '.');
    let id = parts.next()?;
    let kind = SecretKind::parse(parts.next()?)?;
    let data = parts.next()?;
    let ok_id = id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    let ok_data = !data.is_empty() && data.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (ok_id && ok_data).then_some((id, kind, data))
}

/// A path to a field of a call's params: names, `*` for every array element.
pub type FieldPath = &'static [&'static str];

/// The fields of each call that carry a secret, sealed, and its kind.
pub const SECRET_FIELDS: &[(&str, FieldPath, SecretKind)] = &[
    ("wg_apply", &["interfaces", "*", "private_key"], SecretKind::WgPrivate),
    ("wg_apply", &["interfaces", "*", "peers", "*", "preshared_key"], SecretKind::WgPsk),
    ("ipsec_apply", &["connections", "*", "psk", "secret"], SecretKind::IpsecPsk),
    ("ovpn_apply", &["instances", "*", "client", "key"], SecretKind::OvpnKey),
    ("ovpn_apply", &["instances", "*", "client", "tls", "key"], SecretKind::OvpnTls),
    ("ovpn_apply", &["instances", "*", "client", "credentials", "password"], SecretKind::OvpnPassword),
    ("wg_client_config", &["private_key"], SecretKind::WgClient),
    ("wg_client_config", &["preshared_key"], SecretKind::WgPsk),
    ("ovpn_apply", &["instances", "*", "server", "pki", "key"], SecretKind::OvpnServerKey),
    ("ovpn_apply", &["instances", "*", "server", "pki", "tls_crypt_v2"], SecretKind::OvpnTlsServer),
    ("pki_issue", &["ca_key"], SecretKind::OvpnCaKey),
    ("pki_crl", &["ca_key"], SecretKind::OvpnCaKey),
    ("ovpn_profile", &["key"], SecretKind::OvpnClientKey),
    ("ovpn_profile", &["tls_crypt_v2"], SecretKind::OvpnTlsServer),
    ("module_files_write", &["files", "*", "sealed"], SecretKind::ModuleFile),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretGenerate {
    /// wg_private, wg_client or wg_psk.
    pub kind: SecretKind,
}

/// A value to seal. Never logged or echoed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretSeal {
    pub kind: SecretKind,
    pub value: String,
}

impl std::fmt::Debug for SecretSeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSeal").field("kind", &self.kind).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretReply {
    pub sealed: String,
    /// The public key of a WireGuard private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretInfoReply {
    /// Id of the key sealed values carry.
    pub key_id: String,
}

/// The key, for a backup encrypted with a passphrase. Never logged.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretKeyReply {
    pub key_id: String,
    /// base64 of 32 bytes.
    pub key: String,
}

impl std::fmt::Debug for SecretKeyReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKeyReply").field("key_id", &self.key_id).finish_non_exhaustive()
    }
}

/// Seal again under the local key values sealed with another instance's key
/// (a restore). Values already under the local key are returned as they are.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretReseal {
    pub key_id: String,
    pub key: String,
    pub values: Vec<String>,
}

impl std::fmt::Debug for SecretReseal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretReseal").field("key_id", &self.key_id).field("values", &self.values.len()).finish()
    }
}

impl SecretReseal {
    pub fn check(&self) -> Result<(), String> {
        if self.values.len() > MAX_RESEAL {
            return Err("too many values".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretResealReply {
    /// In order; null: it opens with neither key.
    pub values: Vec<Option<String>>,
}

/// A WireGuard client's profile, as `wg-quick` reads it. The keys are
/// sealed (wg_client, wg_psk); the rest are checked plain values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WgClientConfig {
    pub private_key: WgKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<WgKey>,
    /// `10.8.0.2/32`, comma-separated when more.
    pub address: String,
    /// DNS servers, comma-separated; empty: none.
    #[serde(default)]
    pub dns: String,
    pub peer_public_key: WgKey,
    /// Networks, comma-separated.
    pub allowed_ips: String,
    /// `host:port`.
    pub endpoint: String,
    #[serde(default = "default_keepalive")]
    pub keepalive: u16,
}

fn default_keepalive() -> u16 {
    25
}

impl std::fmt::Debug for WgClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgClientConfig").field("address", &self.address).finish_non_exhaustive()
    }
}

/// A profile value: addresses, networks, a host and port, nothing that could
/// end the line.
fn profile_value(v: &str) -> bool {
    v.len() <= 4096
        && v.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'/' | b',' | b' ' | b'[' | b']' | b'_' | b'-')
        })
}

impl WgClientConfig {
    pub fn check(&self) -> Result<(), String> {
        for (name, v) in [("address", &self.address), ("allowed_ips", &self.allowed_ips), ("endpoint", &self.endpoint)]
        {
            if v.trim().is_empty() || !profile_value(v) {
                return Err(format!("{name}: invalid value"));
            }
        }
        if !profile_value(&self.dns) {
            return Err("dns: invalid value".into());
        }
        Ok(())
    }

    /// The profile text.
    pub fn render(&self) -> String {
        let key = |k: &WgKey| String::from(k.clone());
        let mut c = format!("[Interface]\nPrivateKey = {}\nAddress = {}\n", key(&self.private_key), self.address);
        if !self.dns.trim().is_empty() {
            c.push_str(&format!("DNS = {}\n", self.dns));
        }
        c.push_str(&format!("\n[Peer]\nPublicKey = {}\n", key(&self.peer_public_key)));
        if let Some(p) = &self.preshared_key {
            c.push_str(&format!("PresharedKey = {}\n", key(p)));
        }
        c.push_str(&format!(
            "AllowedIPs = {}\nEndpoint = {}\nPersistentKeepalive = {}\n",
            self.allowed_ips, self.endpoint, self.keepalive
        ));
        c
    }
}

/// The profile: it holds the client's private key, never logged.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WgClientConfigReply {
    pub config: String,
}

impl std::fmt::Debug for WgClientConfigReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WgClientConfigReply(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_blobs() {
        for k in SecretKind::ALL {
            assert_eq!(SecretKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(SecretKind::parse("nope"), None);
        let ok = "mms1.0123456789abcdef.wg_psk.AbC-_9";
        assert_eq!(split_sealed(ok), Some(("0123456789abcdef", SecretKind::WgPsk, "AbC-_9")));
        for bad in [
            "mms1.0123456789ABCDEF.wg_psk.x",
            "mms1.0123.wg_psk.x",
            "mms1.0123456789abcdef.nope.x",
            "mms1.0123456789abcdef.wg_psk.",
            "mms1.0123456789abcdef.wg_psk.a+b",
            "plain",
        ] {
            assert_eq!(split_sealed(bad), None, "{bad}");
        }
        assert!(SecretKind::WgPsk.check_value("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").is_ok());
        assert!(SecretKind::WgPsk.check_value("short").is_err());
        assert!(SecretKind::IpsecPsk.check_value("a \"b\" \\c").is_ok());
        assert!(SecretKind::IpsecPsk.check_value("a\nb").is_err());
        assert!(SecretKind::OvpnKey.check_value("-----BEGIN-----\nx\n-----END-----").is_ok());
        assert!(SecretKind::OvpnPassword.check_value("").is_err());
        let s = SecretSeal { kind: SecretKind::IpsecPsk, value: "topsecret".into() };
        assert!(!format!("{s:?}").contains("topsecret"));
    }

    #[test]
    fn client_profile() {
        let k = |b: u8| WgKey::from_bytes([b; 32]);
        let mut c = WgClientConfig {
            private_key: k(1),
            preshared_key: Some(k(2)),
            address: "10.8.0.2/32".into(),
            dns: "1.1.1.1, 8.8.8.8".into(),
            peer_public_key: k(3),
            allowed_ips: "0.0.0.0/0, ::/0".into(),
            endpoint: "vpn.example.com:51820".into(),
            keepalive: 25,
        };
        assert!(c.check().is_ok());
        let text = c.render();
        assert!(text.starts_with("[Interface]\nPrivateKey = AQEB"), "{text}");
        assert!(text.contains("DNS = 1.1.1.1, 8.8.8.8\n\n[Peer]\nPublicKey = AwMD"), "{text}");
        assert!(text.contains("PresharedKey = AgIC") && text.ends_with("PersistentKeepalive = 25\n"), "{text}");
        assert!(!format!("{c:?}").contains("AQEB"));
        c.endpoint = "x:1\nPostUp = id".into();
        assert!(c.check().is_err());
        c.endpoint = "[fd00::1]:51820".into();
        c.dns.clear();
        c.preshared_key = None;
        assert!(c.check().is_ok());
        let text = c.render();
        assert!(!text.contains("DNS") && !text.contains("PresharedKey"), "{text}");
    }
}
