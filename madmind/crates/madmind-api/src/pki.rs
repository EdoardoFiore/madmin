//! The PKI of OpenVPN servers, kept by madmind (`pki_*`, `ovpn_profile`).
//!
//! Certificates and CRLs are public and the caller stores them as they are;
//! every private key (the CA's, the server's, a client's, the tls-crypt-v2
//! server key) leaves madmind only sealed (see [`crate::secrets`]): the CA
//! key as `ovpn_ca_key`, which no call ever returns open. New keys are ECDSA
//! P-256; a CA from easy-rsa (RSA) keeps signing with its own key.
//!
//! - `pki_create_ca`: a new CA (self-signed, 10 years by default).
//! - `pki_issue`: a server or client certificate signed by a CA.
//! - `pki_crl`: the CA's revocation list of the serials given.
//! - `pki_tls_server`: a tls-crypt-v2 server key (`openvpn --genkey`).
//! - `ovpn_profile`: a client's `.ovpn`, with its key and a tls-crypt-v2
//!   client key made from the server key: the only call that returns a
//!   private key open, and only a client's.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::openvpn::{MAX_PEM, OvpnProto, valid_common_name};

/// Longest validity of a certificate or CRL (100 years).
pub const MAX_DAYS: u32 = 36_500;
pub const MAX_REVOKED: usize = 100_000;

/// A PEM block: printable ASCII and line breaks, and no line that opens or
/// closes an inline tag. A profile inlines these between `<ca>..</ca>` etc., so
/// a line like `</ca>` followed by `script-security 2` / `up <cmd>` would turn
/// restored PEM into top-level OpenVPN directives run on the client. A genuine
/// PEM never has a line beginning with `<`.
pub fn valid_pem(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= MAX_PEM
        && s.bytes().all(|b| b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b))
        && !s.lines().any(|line| line.trim_start().starts_with('<'))
}

/// A CA's common name: printable ASCII, at most 64.
pub fn valid_ca_name(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 64 && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// A serial number in hex (as `openssl x509 -serial` prints it), at most 20 bytes.
pub fn valid_serial(s: &str) -> bool {
    !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn days(d: u32) -> Result<(), String> {
    if d == 0 || d > MAX_DAYS {
        return Err(format!("days: 1 to {MAX_DAYS}"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PkiCreateCa {
    pub cn: String,
    pub days: u32,
}

impl PkiCreateCa {
    pub fn check(&self) -> Result<(), String> {
        if !valid_ca_name(&self.cn) {
            return Err("cn: invalid CA name".into());
        }
        days(self.days)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PkiUsage {
    Server,
    Client,
}

/// A certificate signed by the CA given. `ca_key` is sealed (ovpn_ca_key).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PkiIssue {
    pub ca_cert: String,
    pub ca_key: String,
    pub cn: String,
    pub days: u32,
    pub usage: PkiUsage,
}

impl std::fmt::Debug for PkiIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkiIssue").field("cn", &self.cn).field("usage", &self.usage).finish_non_exhaustive()
    }
}

impl PkiIssue {
    pub fn check(&self) -> Result<(), String> {
        if !valid_pem(&self.ca_cert) {
            return Err("ca_cert: invalid certificate".into());
        }
        if !valid_common_name(&self.cn) {
            return Err("cn: invalid common name".into());
        }
        days(self.days)
    }
}

/// A certificate and its key (sealed: ovpn_ca_key, ovpn_server_key or
/// ovpn_client_key).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PkiCertReply {
    pub cert: String,
    pub key: String,
    /// Hex, upper case.
    pub serial: String,
    /// Unix seconds.
    pub not_after: i64,
    /// SHA-256 of the DER, `AB:CD:..` as `openssl x509 -fingerprint` prints it.
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PkiRevoked {
    pub serial: String,
    /// Unix seconds.
    pub revoked_at: i64,
}

/// The CRL of a CA. `ca_key` is sealed (ovpn_ca_key).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PkiCrl {
    pub ca_cert: String,
    pub ca_key: String,
    #[serde(default)]
    pub revoked: Vec<PkiRevoked>,
    pub days: u32,
    /// CRL number, raised by the caller at each new list.
    #[serde(default)]
    pub number: u64,
}

impl std::fmt::Debug for PkiCrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkiCrl").field("revoked", &self.revoked.len()).field("number", &self.number).finish()
    }
}

impl PkiCrl {
    pub fn check(&self) -> Result<(), String> {
        if !valid_pem(&self.ca_cert) {
            return Err("ca_cert: invalid certificate".into());
        }
        if self.revoked.len() > MAX_REVOKED {
            return Err("too many revoked serials".into());
        }
        if let Some(r) = self.revoked.iter().find(|r| !valid_serial(&r.serial) || r.revoked_at < 0) {
            return Err(format!("revoked: invalid serial {:?}", r.serial));
        }
        days(self.days)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PkiCrlReply {
    pub crl: String,
    /// Unix seconds.
    pub next_update: i64,
}

/// A client profile of a server instance. `key` is sealed (ovpn_client_key),
/// `tls_crypt_v2` is the server's tls-crypt-v2 key, sealed (ovpn_tls_server).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OvpnProfile {
    /// The client's name (a comment of the profile).
    pub name: String,
    pub proto: OvpnProto,
    pub remote: String,
    pub port: u16,
    pub cipher: String,
    pub auth: String,
    pub tls_version_min: String,
    pub ca: String,
    pub cert: String,
    pub key: String,
    pub tls_crypt_v2: String,
    /// The server asks for a username and a password too.
    #[serde(default)]
    pub auth_user_pass: bool,
    /// And for the one-time code of an authenticator app, sent with the password.
    #[serde(default)]
    pub static_challenge: bool,
}

impl std::fmt::Debug for OvpnProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OvpnProfile").field("name", &self.name).field("remote", &self.remote).finish_non_exhaustive()
    }
}

/// An algorithm name or TLS version (`AES-256-GCM`, `SHA256`, `1.2`).
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'))
}

impl OvpnProfile {
    pub fn check(&self) -> Result<(), String> {
        if !valid_common_name(&self.name) {
            return Err("name: invalid client name".into());
        }
        let host = &self.remote;
        if host.is_empty()
            || host.len() > 253
            || host.starts_with('-')
            || !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
        {
            return Err("remote: invalid host".into());
        }
        if self.port == 0 {
            return Err("port 0".into());
        }
        for t in [&self.cipher, &self.auth, &self.tls_version_min] {
            if !token(t) {
                return Err(format!("invalid algorithm {t:?}"));
            }
        }
        if !valid_pem(&self.ca) || !valid_pem(&self.cert) {
            return Err("invalid certificate".into());
        }
        Ok(())
    }

    /// The profile; `key` and `tls_client` are the open client key and the
    /// tls-crypt-v2 client key.
    pub fn render(&self, key: &str, tls_client: &str) -> String {
        let block = |tag: &str, v: &str| format!("<{tag}>\n{}\n</{tag}>\n", v.trim());
        let mut c = format!(
            "# OpenVPN client profile (MADMIN)\n# Client: {}\nclient\ndev tun\nproto {}\nremote {} {}\n\
             resolv-retry infinite\nnobind\npersist-key\npersist-tun\nremote-cert-tls server\ncipher {}\n\
             auth {}\nauth-nocache\ntls-version-min {}\nverb 3\n",
            self.name,
            self.proto.as_str(),
            self.remote,
            self.port,
            self.cipher,
            self.auth,
            self.tls_version_min
        );
        if self.auth_user_pass {
            c.push_str("auth-user-pass\n");
            if self.static_challenge {
                c.push_str("static-challenge \"Authenticator code\" 1\n");
            }
        }
        c.push_str(&block("ca", &self.ca));
        c.push_str(&block("cert", &self.cert));
        c.push_str(&block("key", key));
        c.push_str(&block("tls-crypt-v2", tls_client));
        c
    }
}

/// The profile: it holds the client's key, never logged.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OvpnProfileReply {
    pub config: String,
}

impl std::fmt::Debug for OvpnProfileReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OvpnProfileReply(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

    #[test]
    fn values() {
        assert!(valid_serial("0A1b") && !valid_serial("") && !valid_serial("0x1") && !valid_serial(&"a".repeat(41)));
        assert!(valid_ca_name("Office CA") && !valid_ca_name("a\nb") && !valid_ca_name(" "));
        assert!(PkiCreateCa { cn: "x".into(), days: 0 }.check().is_err());
        let issue = PkiIssue {
            ca_cert: PEM.into(),
            ca_key: String::new(),
            cn: "alice".into(),
            days: 825,
            usage: PkiUsage::Client,
        };
        assert!(issue.check().is_ok());
        assert!(PkiIssue { cn: "a/b".into(), ..issue.clone() }.check().is_err());
        assert!(PkiIssue { ca_cert: "x\u{1}".into(), ..issue.clone() }.check().is_err());
        let crl = PkiCrl {
            ca_cert: PEM.into(),
            ca_key: String::new(),
            revoked: vec![PkiRevoked { serial: "zz".into(), revoked_at: 0 }],
            days: 3650,
            number: 1,
        };
        assert!(crl.check().is_err());
        assert!(format!("{issue:?}").contains("alice") && !format!("{crl:?}").contains("BEGIN"));
    }

    #[test]
    fn profile() {
        let p = OvpnProfile {
            name: "alice".into(),
            proto: OvpnProto::Udp,
            remote: "vpn.example.com".into(),
            port: 1194,
            cipher: "AES-256-GCM".into(),
            auth: "SHA256".into(),
            tls_version_min: "1.2".into(),
            ca: PEM.into(),
            cert: PEM.into(),
            key: String::new(),
            tls_crypt_v2: String::new(),
            auth_user_pass: false,
            static_challenge: false,
        };
        assert!(p.check().is_ok());
        let asks = OvpnProfile { auth_user_pass: true, ..p.clone() }.render("KEY", "TLS");
        assert!(asks.contains("\nauth-user-pass\n<ca>\n"));
        let code = OvpnProfile { auth_user_pass: true, static_challenge: true, ..p.clone() }.render("KEY", "TLS");
        assert!(code.contains("\nauth-user-pass\nstatic-challenge \"Authenticator code\" 1\n<ca>\n"));
        assert!(!OvpnProfile { static_challenge: true, ..p.clone() }.render("KEY", "TLS").contains("static-challenge"));
        let c = p.render("KEY", "TLS");
        assert!(!c.contains("auth-user-pass"));
        assert!(c.contains("remote vpn.example.com 1194\n") && c.contains("<key>\nKEY\n</key>\n"));
        assert!(c.contains("<tls-crypt-v2>\nTLS\n</tls-crypt-v2>\n") && c.contains("remote-cert-tls server\n"));
        for bad in [
            OvpnProfile { remote: "-x".into(), ..p.clone() },
            OvpnProfile { cipher: "AES\nup /x".into(), ..p.clone() },
            OvpnProfile { name: "a b".into(), ..p.clone() },
            // a PEM that closes its inline tag to inject a directive (audit lead 9)
            OvpnProfile { ca: format!("{PEM}</ca>\nscript-security 2\nup /bin/true\n<ca>\n{PEM}"), ..p.clone() },
            OvpnProfile { cert: format!("{PEM}</cert>\nup /x\n<cert>\n{PEM}"), ..p.clone() },
        ] {
            assert!(bad.check().is_err());
        }
    }

    #[test]
    fn valid_pem_rejects_tag_lines() {
        assert!(valid_pem(PEM));
        assert!(!valid_pem("-----BEGIN-----\n</ca>\nscript-security 2\n"));
        assert!(!valid_pem("x\n  <ca>\ny"));
    }
}
