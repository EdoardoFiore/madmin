//! The PKI of OpenVPN servers (`pki_*`, `ovpn_profile`).
//!
//! Certificates and CRLs are made here with rcgen; private keys leave only
//! sealed (the vault), except a client's own key inside its profile. New
//! keys are ECDSA P-256. A CA taken over from easy-rsa keeps its RSA key and
//! subject key identifier, so the certificates and CRLs it signs chain to the
//! CA certificate clients already have. tls-crypt-v2 keys come from the
//! openvpn binary (`--genkey`), in a private directory removed afterwards.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration as StdDuration;

use madmind_api::pki::{OvpnProfile, PkiCertReply, PkiCreateCa, PkiCrl, PkiCrlReply, PkiIssue, PkiUsage, valid_serial};
use madmind_api::secrets::{SecretKind, SecretReply};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, RevokedCertParams, SerialNumber,
};
use sha2::{Digest as _, Sha256};
use time::{Duration, OffsetDateTime};

use crate::sysutil;
use crate::vault::Vault;

const OPENVPN: &str = "/usr/sbin/openvpn";
/// Private scratch space for the key files openvpn reads and writes.
const TMP_ROOT: &str = "/var/lib/madmind";
const GENKEY_TIMEOUT: StdDuration = StdDuration::from_secs(30);
/// A new certificate is valid from a little before now (clocks of peers).
const BACKDATE: Duration = Duration::minutes(5);

/// Where openvpn is and where its scratch files go (tests: elsewhere).
#[derive(Debug, Clone)]
pub struct Tools {
    pub openvpn: PathBuf,
    pub tmp: PathBuf,
}

impl Default for Tools {
    fn default() -> Self {
        Self { openvpn: OPENVPN.into(), tmp: TMP_ROOT.into() }
    }
}

fn e<E: std::fmt::Display>(what: &'static str) -> impl Fn(E) -> String {
    move |err| format!("{what}: {err}")
}

/// A random positive serial of 16 bytes.
fn serial() -> Vec<u8> {
    use chacha20poly1305::aead::OsRng;
    use chacha20poly1305::aead::rand_core::RngCore as _;
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[0] = (b[0] & 0x7f) | 0x10;
    b.to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if !valid_serial(s) {
        return Err(format!("invalid serial {s:?}"));
    }
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("invalid serial {s:?}")))
        .collect()
}

fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

fn params(cn: &str, days: u32, serial: &[u8]) -> CertificateParams {
    let now = OffsetDateTime::now_utc();
    let mut p = CertificateParams::default();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.not_before = now - BACKDATE;
    p.not_after = now + Duration::days(i64::from(days));
    p.serial_number = Some(SerialNumber::from_slice(serial));
    p
}

fn reply(
    v: &Vault,
    kind: SecretKind,
    cert: &rcgen::Certificate,
    key: &KeyPair,
    p: &CertificateParams,
    serial: &[u8],
) -> Result<PkiCertReply, String> {
    Ok(PkiCertReply {
        cert: cert.pem(),
        key: v.seal(kind, &key.serialize_pem())?,
        serial: hex(serial),
        not_after: p.not_after.unix_timestamp(),
        fingerprint: fingerprint(cert.der()),
    })
}

/// A new self-signed CA.
pub fn create_ca(v: &Vault, req: &PkiCreateCa) -> Result<PkiCertReply, String> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(e("key"))?;
    let sn = serial();
    let mut p = params(req.cn.trim(), req.days, &sn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let cert = p.self_signed(&key).map_err(e("CA"))?;
    reply(v, SecretKind::OvpnCaKey, &cert, &key, &p, &sn)
}

/// The issuer of a CA certificate and its (opened) key.
fn issuer(ca_cert: &str, ca_key: &str) -> Result<Issuer<'static, KeyPair>, String> {
    let key = KeyPair::from_pem(ca_key).map_err(e("CA key"))?;
    Issuer::from_ca_cert_pem(ca_cert, key).map_err(e("CA certificate"))
}

/// A server or client certificate signed by the CA (`ca_key` opened).
pub fn issue(v: &Vault, req: &PkiIssue) -> Result<PkiCertReply, String> {
    let ca = issuer(&req.ca_cert, &req.ca_key)?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(e("key"))?;
    let sn = serial();
    let mut p = params(&req.cn, req.days, &sn);
    p.use_authority_key_identifier_extension = true;
    let kind = match req.usage {
        PkiUsage::Server => {
            // what `remote-cert-tls server` asks of the server's certificate
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyAgreement];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            SecretKind::OvpnServerKey
        }
        PkiUsage::Client => {
            p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            SecretKind::OvpnClientKey
        }
    };
    let cert = p.signed_by(&key, &ca).map_err(e("certificate"))?;
    reply(v, kind, &cert, &key, &p, &sn)
}

/// The subject key identifier of a certificate, if it has one.
fn subject_key_id(pem: &str) -> Result<Option<Vec<u8>>, String> {
    use x509_parser::extensions::ParsedExtension;
    let (_, block) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).map_err(e("CA certificate"))?;
    let cert = block.parse_x509().map_err(e("CA certificate"))?;
    Ok(cert.extensions().iter().find_map(|x| match x.parsed_extension() {
        ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0.to_vec()),
        _ => None,
    }))
}

/// The CRL of the serials given, signed by the CA (`ca_key` opened).
pub fn crl(req: &PkiCrl) -> Result<PkiCrlReply, String> {
    let ca = issuer(&req.ca_cert, &req.ca_key)?;
    // the CRL names the CA by its own key identifier (easy-rsa's is SHA-1)
    let key_identifier_method = match subject_key_id(&req.ca_cert)? {
        Some(id) => KeyIdMethod::PreSpecified(id),
        None => KeyIdMethod::Sha256,
    };
    let now = OffsetDateTime::now_utc();
    let revoked_certs = req
        .revoked
        .iter()
        .map(|r| {
            Ok(RevokedCertParams {
                serial_number: SerialNumber::from_slice(&unhex(&r.serial)?),
                revocation_time: OffsetDateTime::from_unix_timestamp(r.revoked_at).map_err(e("revoked_at"))?,
                reason_code: None,
                invalidity_date: None,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let number = req.number.to_be_bytes();
    let first = number.iter().position(|b| *b != 0).unwrap_or(7);
    let params = CertificateRevocationListParams {
        this_update: now - BACKDATE,
        next_update: now + Duration::days(i64::from(req.days)),
        crl_number: SerialNumber::from_slice(&number[first..]),
        issuing_distribution_point: None,
        revoked_certs,
        key_identifier_method,
    };
    let list = params.signed_by(&ca).map_err(e("CRL"))?;
    Ok(PkiCrlReply { crl: list.pem().map_err(e("CRL"))?, next_update: params.next_update.unix_timestamp() })
}

// --- tls-crypt-v2 -------------------------------------------------------------

/// A private directory for one genkey, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(root: &Path) -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt as _;
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = root.join(format!(".pki-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).map_err(|err| format!("{}: {err}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn openvpn(t: &Tools, args: &[&str]) -> Result<(), String> {
    let out = sysutil::run(&t.openvpn, args, GENKEY_TIMEOUT)?;
    if out.success {
        Ok(())
    } else {
        Err(format!("openvpn --genkey: {}", out.stderr.lines().last().unwrap_or("failed")))
    }
}

fn path_str(p: &Path) -> Result<&str, String> {
    p.to_str().ok_or_else(|| "scratch path not UTF-8".to_string())
}

/// A tls-crypt-v2 server key, sealed.
pub fn tls_server(v: &Vault, t: &Tools) -> Result<SecretReply, String> {
    let dir = Scratch::new(&t.tmp)?;
    let out = dir.0.join("server.key");
    openvpn(t, &["--genkey", "tls-crypt-v2-server", path_str(&out)?])?;
    let key = std::fs::read_to_string(&out).map_err(e("tls-crypt-v2 key"))?;
    Ok(SecretReply { sealed: v.seal(SecretKind::OvpnTlsServer, key.trim())?, public: None })
}

/// A client profile (`key` and `tls_crypt_v2` opened): a new tls-crypt-v2
/// client key wrapped with the server's.
pub fn profile(t: &Tools, req: &OvpnProfile) -> Result<String, String> {
    let dir = Scratch::new(&t.tmp)?;
    let server = dir.0.join("server.key");
    let client = dir.0.join("client.key");
    sysutil::write_file(&server, format!("{}\n", req.tls_crypt_v2.trim()).as_bytes(), 0o600)
        .map_err(e("tls-crypt-v2 server key"))?;
    openvpn(t, &["--tls-crypt-v2", path_str(&server)?, "--genkey", "tls-crypt-v2-client", path_str(&client)?])?;
    let tls_client = std::fs::read_to_string(&client).map_err(e("tls-crypt-v2 client key"))?;
    // The opened client key is inlined between <key>..</key>: reject a `<`-led
    // line that could close the tag and inject profile directives (audit lead 9).
    if !madmind_api::pki::valid_pem(&req.key) {
        return Err("client key: invalid PEM".into());
    }
    Ok(req.render(&req.key, &tls_client))
}

#[cfg(test)]
mod tests {
    use super::*;
    use madmind_api::pki::PkiRevoked;
    use std::process::Command;

    fn vault() -> &'static Vault {
        crate::vault::global().unwrap_or_else(|e| panic!("{e}"))
    }

    fn openssl(dir: &Path, args: &[&str]) -> (bool, String) {
        match Command::new("openssl").args(args).current_dir(dir).output() {
            Ok(o) => (
                o.status.success(),
                format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)),
            ),
            Err(err) => panic!("openssl: {err}"),
        }
    }

    fn write(dir: &Path, name: &str, content: &str) {
        std::fs::write(dir.join(name), content).unwrap_or_else(|e| panic!("{e}"));
    }

    /// Certificates issued, then revoked, as openssl verifies them.
    fn chain(dir: &Path, ca_cert: &str, ca_key: &str) {
        let v = vault();
        let open = |sealed: &str, kind| v.open(kind, sealed).unwrap_or_else(|e| panic!("{e}"));
        let req =
            |usage| PkiIssue { ca_cert: ca_cert.into(), ca_key: ca_key.into(), cn: "alice".into(), days: 825, usage };
        let client = issue(v, &req(PkiUsage::Client)).unwrap_or_else(|e| panic!("{e}"));
        let server = issue(v, &req(PkiUsage::Server)).unwrap_or_else(|e| panic!("{e}"));
        assert!(open(&client.key, SecretKind::OvpnClientKey).contains("BEGIN PRIVATE KEY"));
        assert!(v.open(SecretKind::OvpnClientKey, &server.key).is_err(), "a server key is not a client's");
        assert_eq!(client.fingerprint.len(), 95);
        write(dir, "ca.pem", ca_cert);
        write(dir, "client.pem", &client.cert);
        write(dir, "server.pem", &server.cert);
        let (ok, out) = openssl(dir, &["verify", "-CAfile", "ca.pem", "-purpose", "sslclient", "client.pem"]);
        assert!(ok, "{out}");
        let (ok, out) = openssl(dir, &["verify", "-CAfile", "ca.pem", "-purpose", "sslserver", "server.pem"]);
        assert!(ok, "{out}");
        let (_, serial) = openssl(dir, &["x509", "-in", "client.pem", "-noout", "-serial"]);
        assert_eq!(serial.trim(), format!("serial={}", client.serial));

        let list = |revoked: Vec<PkiRevoked>| {
            crl(&PkiCrl { ca_cert: ca_cert.into(), ca_key: ca_key.into(), revoked, days: 3650, number: 2 })
                .unwrap_or_else(|e| panic!("{e}"))
        };
        write(dir, "crl.pem", &list(vec![]).crl);
        let (ok, out) =
            openssl(dir, &["verify", "-CAfile", "ca.pem", "-CRLfile", "crl.pem", "-crl_check", "client.pem"]);
        assert!(ok, "{out}");
        let revoked = list(vec![PkiRevoked { serial: client.serial.clone(), revoked_at: 1_700_000_000 }]);
        assert!(revoked.next_update > OffsetDateTime::now_utc().unix_timestamp() + 3000 * 86400);
        write(dir, "crl.pem", &revoked.crl);
        let (ok, out) =
            openssl(dir, &["verify", "-CAfile", "ca.pem", "-CRLfile", "crl.pem", "-crl_check", "client.pem"]);
        assert!(!ok && out.contains("revoked"), "{out}");
        let (ok, out) =
            openssl(dir, &["verify", "-CAfile", "ca.pem", "-CRLfile", "crl.pem", "-crl_check", "server.pem"]);
        assert!(ok, "{out}");
    }

    #[test]
    fn new_ca() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let v = vault();
        let ca = create_ca(v, &PkiCreateCa { cn: "Office CA".into(), days: 3650 }).unwrap_or_else(|e| panic!("{e}"));
        let key = v.open(SecretKind::OvpnCaKey, &ca.key).unwrap_or_else(|e| panic!("{e}"));
        assert!(ca.cert.contains("BEGIN CERTIFICATE") && key.contains("BEGIN PRIVATE KEY"));
        chain(dir.path(), &ca.cert, &key);
    }

    #[test]
    fn easy_rsa_ca() {
        // an RSA CA as easy-rsa makes it (SHA-1 key identifier, PKCS#8 key)
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let (ok, out) = openssl(
            dir.path(),
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                "ca.key",
                "-out",
                "ca.crt",
                "-days",
                "30",
                "-subj",
                "/CN=Easy-RSA CA",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        assert!(ok, "{out}");
        let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap_or_else(|e| panic!("{e}"));
        chain(dir.path(), &read("ca.crt"), &read("ca.key"));
    }

    #[test]
    fn refused() {
        let v = vault();
        let bad = PkiIssue {
            ca_cert: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into(),
            ca_key: "x".into(),
            cn: "alice".into(),
            days: 1,
            usage: PkiUsage::Client,
        };
        assert!(issue(v, &bad).is_err());
        assert!(unhex("0x").is_err() && unhex("ABC").ok() == Some(vec![0x0a, 0xbc]));
    }

    #[test]
    fn scratch_is_private_and_removed() {
        let root = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = {
            let s = Scratch::new(root.path()).unwrap_or_else(|e| panic!("{e}"));
            let mode =
                std::fs::metadata(&s.0).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o777);
            assert_eq!(mode.ok(), Some(0o700));
            s.0.clone()
        };
        assert!(!path.exists());
    }
}
