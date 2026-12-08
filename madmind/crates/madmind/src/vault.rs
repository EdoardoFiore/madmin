//! The key VPN secrets are sealed with, and what is done with it
//! ([`madmind_api::secrets`]).
//!
//! The key (32 random bytes and an id) is created at the first start in
//! `/var/lib/madmind/secrets.key` (0600) and never changes: a blob sealed
//! with it opens on this instance only, or on another one given the key (a
//! backup with a passphrase, `secret_reseal`). An existing key that cannot be
//! read is never replaced (every blob would be lost): sealing and opening
//! fail until it is fixed. Requests carrying secrets have their sealed
//! fields opened before they are parsed ([`open_request`]), so the
//! subsystems see plain values; the state files that keep those values are
//! sealed whole ([`seal_state`], [`open_state`]).

use std::io::{self, Write as _};
use std::path::Path;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::rand_core::RngCore as _;
use chacha20poly1305::aead::{Aead as _, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _, Nonce};
use madmind_api::secrets::{
    SEALED_PREFIX, SECRET_FIELDS, SecretKind, SecretReply, SecretReseal, SecretResealReply, split_sealed,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

pub const KEY_PATH: &str = "/var/lib/madmind/secrets.key";
/// Header of a sealed state file.
const STATE_HEADER: &[u8] = b"mms1-state\n";
const STATE_KIND: &str = "state";

#[derive(Serialize, Deserialize)]
struct KeyFile {
    id: String,
    key: String,
}

/// The sealing key.
pub struct Vault {
    id: String,
    key: [u8; 32],
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Vault {
    fn from_parts(id: &str, key_b64: &str) -> Result<Self, String> {
        let raw = STANDARD.decode(key_b64).map_err(|_| "key: not base64".to_string())?;
        let key: [u8; 32] = raw.try_into().map_err(|_| "key: not 32 bytes".to_string())?;
        if id.len() != 16 || !id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
            return Err("key id: 16 lowercase hex digits".into());
        }
        Ok(Self { id: id.to_string(), key })
    }

    /// A new random key, kept in memory only (tests).
    pub fn ephemeral() -> Self {
        Self { id: hex(&random::<8>()), key: random() }
    }

    /// The key of `path`, created when the file does not exist.
    pub fn load_or_create(path: &Path) -> Result<Self, String> {
        match std::fs::read(path) {
            Ok(b) => {
                let f: KeyFile = serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display()))?;
                Self::from_parts(&f.id, &f.key).map_err(|e| format!("{}: {e}", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let v = Self::ephemeral();
                let f = KeyFile { id: v.id.clone(), key: STANDARD.encode(v.key) };
                write_private(path, &serde_json::to_vec(&f).map_err(|e| e.to_string())?)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                info!(key_id = %v.id, "secrets key created");
                Ok(v)
            }
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn key_b64(&self) -> String {
        STANDARD.encode(self.key)
    }

    fn aad(&self, kind: &str) -> String {
        format!("{SEALED_PREFIX}{}.{kind}", self.id)
    }

    fn seal_raw(&self, kind: &str, plain: &[u8]) -> Result<String, String> {
        let nonce: [u8; 12] = random();
        let aad = self.aad(kind);
        let ct = ChaCha20Poly1305::new((&self.key).into())
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: aad.as_bytes() })
            .map_err(|_| "seal failed".to_string())?;
        let mut data = nonce.to_vec();
        data.extend_from_slice(&ct);
        Ok(format!("{aad}.{}", URL_SAFE_NO_PAD.encode(data)))
    }

    fn open_raw(&self, kind: &str, id: &str, data: &str) -> Result<Vec<u8>, String> {
        if id != self.id {
            return Err("sealed with another key".into());
        }
        let raw = URL_SAFE_NO_PAD.decode(data).map_err(|_| "not a sealed value".to_string())?;
        if raw.len() < 12 + 16 {
            return Err("not a sealed value".into());
        }
        let (nonce, ct) = raw.split_at(12);
        let aad = self.aad(kind);
        ChaCha20Poly1305::new((&self.key).into())
            .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: aad.as_bytes() })
            .map_err(|_| "sealed value does not open".to_string())
    }

    /// Seal a value of `kind` (checked as that kind first).
    pub fn seal(&self, kind: SecretKind, value: &str) -> Result<String, String> {
        kind.check_value(value)?;
        self.seal_raw(kind.as_str(), value.as_bytes())
    }

    /// Open a sealed value, which must be of `kind`.
    pub fn open(&self, kind: SecretKind, sealed: &str) -> Result<String, String> {
        let (id, k, data) = split_sealed(sealed).ok_or("not a sealed value")?;
        if k != kind {
            return Err(format!("sealed as {}, not {}", k.as_str(), kind.as_str()));
        }
        let plain = self.open_raw(k.as_str(), id, data)?;
        String::from_utf8(plain).map_err(|_| "sealed value is not text".to_string())
    }

    /// A WireGuard key (clamped as `wg genkey` does) or pre-shared key,
    /// sealed; the public key of a private one.
    pub fn generate(&self, kind: SecretKind) -> Result<SecretReply, String> {
        let mut b: [u8; 32] = random();
        match kind {
            SecretKind::WgPrivate | SecretKind::WgClient => {
                b[0] &= 248;
                b[31] &= 127;
                b[31] |= 64;
                let private = STANDARD.encode(b);
                Ok(SecretReply { sealed: self.seal(kind, &private)?, public: Some(wg_public(&b)) })
            }
            SecretKind::WgPsk => Ok(SecretReply { sealed: self.seal(kind, &STANDARD.encode(b))?, public: None }),
            other => Err(format!("{} is not generated here", other.as_str())),
        }
    }

    /// Seal a value from outside; the public key of a WireGuard private key.
    pub fn seal_reply(&self, kind: SecretKind, value: &str) -> Result<SecretReply, String> {
        let sealed = self.seal(kind, value)?;
        let public = match kind {
            SecretKind::WgPrivate | SecretKind::WgClient => {
                let raw = STANDARD.decode(value).map_err(|_| "not base64".to_string())?;
                let b: [u8; 32] = raw.try_into().map_err(|_| "not 32 bytes".to_string())?;
                Some(wg_public(&b))
            }
            _ => None,
        };
        Ok(SecretReply { sealed, public })
    }

    /// Values sealed with the key given (another instance's) sealed again
    /// with this one; those already this instance's kept; null otherwise.
    pub fn reseal(&self, req: &SecretReseal) -> Result<SecretResealReply, String> {
        let other = Self::from_parts(&req.key_id, &req.key)?;
        let values = req
            .values
            .iter()
            .map(|v| {
                let (id, kind, data) = split_sealed(v)?;
                if id == self.id {
                    return self.open_raw(kind.as_str(), id, data).ok().map(|_| v.clone());
                }
                let plain = other.open_raw(kind.as_str(), id, data).ok()?;
                let text = String::from_utf8(plain).ok()?;
                self.seal(kind, &text).ok()
            })
            .collect();
        Ok(SecretResealReply { values })
    }

    /// A state file's content, sealed.
    pub fn seal_state(&self, plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = STATE_HEADER.to_vec();
        out.extend_from_slice(self.seal_raw(STATE_KIND, plain)?.as_bytes());
        Ok(out)
    }

    /// A state file's content opened; one written before sealing (JSON) as it is.
    pub fn open_state(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        let Some(rest) = data.strip_prefix(STATE_HEADER) else {
            return Ok(data.to_vec());
        };
        let text = std::str::from_utf8(rest).map_err(|_| "sealed state: not text".to_string())?;
        let rest = text.trim().strip_prefix(SEALED_PREFIX).ok_or("sealed state: bad header")?;
        let mut parts = rest.splitn(3, '.');
        let (Some(id), Some(STATE_KIND), Some(blob)) = (parts.next(), parts.next(), parts.next()) else {
            return Err("sealed state: bad header".into());
        };
        self.open_raw(STATE_KIND, id, blob)
    }
}

fn wg_public(private: &[u8; 32]) -> String {
    let secret = x25519_dalek::StaticSecret::from(*private);
    STANDARD.encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
}

fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(content)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

// --- The process's key -------------------------------------------------------------

static VAULT: OnceLock<Result<Vault, String>> = OnceLock::new();

/// Load (or create) the key; at start, before any subsystem reads its state.
pub fn init(path: &Path) {
    let v = Vault::load_or_create(path);
    if let Err(e) = &v {
        warn!("secrets key unusable, VPN secrets cannot be opened: {e}");
    }
    let _ = VAULT.set(v);
}

/// The process's key (tests: a random one).
pub fn global() -> Result<&'static Vault, String> {
    #[cfg(test)]
    let v = VAULT.get_or_init(|| Ok(Vault::ephemeral()));
    #[cfg(not(test))]
    let v = VAULT.get_or_init(|| Err("secrets key not loaded".into()));
    v.as_ref().map_err(Clone::clone)
}

/// A state file's content to write: sealed.
pub fn seal_state(plain: &[u8]) -> io::Result<Vec<u8>> {
    global().and_then(|v| v.seal_state(plain)).map_err(io::Error::other)
}

/// A state file's content read: opened.
pub fn open_state(data: &[u8]) -> io::Result<Vec<u8>> {
    global().and_then(|v| v.open_state(data)).map_err(io::Error::other)
}

// --- Requests ----------------------------------------------------------------------

fn open_at(v: &Vault, node: &mut serde_json::Value, path: &[&str], kind: SecretKind, at: &str) -> Result<(), String> {
    let Some((first, rest)) = path.split_first() else {
        return match node {
            serde_json::Value::Null => Ok(()),
            serde_json::Value::String(s) => {
                if !s.starts_with(SEALED_PREFIX) {
                    return Err(format!("{at}: a secret must be sealed"));
                }
                *s = v.open(kind, s).map_err(|e| format!("{at}: {e}"))?;
                Ok(())
            }
            _ => Err(format!("{at}: a secret must be a sealed string")),
        };
    };
    if *first == "*" {
        if let serde_json::Value::Array(items) = node {
            for (i, item) in items.iter_mut().enumerate() {
                open_at(v, item, rest, kind, &format!("{at}[{i}]"))?;
            }
        }
        return Ok(());
    }
    match node.get_mut(*first) {
        Some(child) => open_at(v, child, rest, kind, &format!("{at}.{first}")),
        None => Ok(()),
    }
}

/// The request line with the sealed secrets of its call opened; the line as
/// it is for a call without secrets. Err: why it is refused (a value not
/// sealed, of another kind, that does not open), never the value.
pub fn open_request(line: &str) -> Result<Option<String>, String> {
    let fields: Vec<_> = {
        let method = serde_json::from_str::<serde_json::Value>(line)
            .ok()
            .and_then(|v| v.get("method").and_then(|m| m.as_str().map(String::from)));
        let Some(method) = method else { return Ok(None) };
        SECRET_FIELDS.iter().filter(|(m, _, _)| *m == method).collect()
    };
    if fields.is_empty() {
        return Ok(None);
    }
    let mut req: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("invalid request: {e}"))?;
    let v = global()?;
    if let Some(params) = req.get_mut("params") {
        for (_, path, kind) in fields {
            open_at(v, params, path, *kind, "params")?;
        }
    }
    serde_json::to_string(&req).map(Some).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn seal_and_open() {
        let v = Vault::ephemeral();
        let s = v.seal(SecretKind::IpsecPsk, "top \"secret\"").unwrap_or_else(|e| panic!("{e}"));
        assert!(s.starts_with(&format!("mms1.{}.ipsec_psk.", v.id())) && !s.contains("secret"), "{s}");
        assert_eq!(v.open(SecretKind::IpsecPsk, &s).as_deref(), Ok("top \"secret\""));
        // a blob opens only as its own kind, with its own key
        assert!(v.open(SecretKind::WgPsk, &s).is_err());
        let forged = s.replace(".ipsec_psk.", ".ovpn_password.");
        assert!(v.open(SecretKind::OvpnPassword, &forged).is_err());
        assert!(Vault::ephemeral().open(SecretKind::IpsecPsk, &s).is_err());
        let mut tampered = s.clone();
        tampered.pop();
        tampered.push(if s.ends_with('A') { 'B' } else { 'A' });
        assert!(v.open(SecretKind::IpsecPsk, &tampered).is_err());
        assert!(v.seal(SecretKind::WgPsk, "not a key").is_err());
    }

    #[test]
    fn wireguard_keys() {
        let v = Vault::ephemeral();
        let r = v.generate(SecretKind::WgPrivate).unwrap_or_else(|e| panic!("{e}"));
        let private = v.open(SecretKind::WgPrivate, &r.sealed).unwrap_or_else(|e| panic!("{e}"));
        let raw = STANDARD.decode(&private).unwrap_or_default();
        assert!(raw.len() == 32 && raw[0] & 7 == 0 && raw[31] & 128 == 0 && raw[31] & 64 == 64);
        // the same public key as sealing the private key from outside
        let again = v.seal_reply(SecretKind::WgClient, &private).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(again.public, r.public);
        // RFC 7748 6.1: Alice's key pair
        let alice = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c,
            0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
        ];
        assert_eq!(
            wg_public(&alice),
            STANDARD.encode([
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d,
                0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
            ])
        );
        assert!(v.generate(SecretKind::WgPsk).is_ok_and(|r| r.public.is_none()));
        assert!(v.generate(SecretKind::IpsecPsk).is_err());
    }

    #[test]
    fn key_file_and_reseal() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("secrets.key");
        let a = Vault::load_or_create(&path).unwrap_or_else(|e| panic!("{e}"));
        let mode = std::fs::metadata(&path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o600);
        let same = Vault::load_or_create(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(same.id(), a.id());
        // an unreadable key is never replaced
        std::fs::write(&path, "garbage").unwrap_or_else(|e| panic!("{e}"));
        assert!(Vault::load_or_create(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), "garbage");

        let b = Vault::ephemeral();
        let from_a = a.seal(SecretKind::WgPsk, KEY).unwrap_or_else(|e| panic!("{e}"));
        let own = b.seal(SecretKind::WgPsk, KEY).unwrap_or_else(|e| panic!("{e}"));
        let req = SecretReseal {
            key_id: a.id().into(),
            key: a.key_b64(),
            values: vec![from_a, own.clone(), Vault::ephemeral().seal(SecretKind::WgPsk, KEY).unwrap_or_default()],
        };
        let r = b.reseal(&req).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.values.len(), 3);
        assert_eq!(r.values[0].as_deref().map(|s| b.open(SecretKind::WgPsk, s)), Some(Ok(KEY.to_string())));
        assert_eq!(r.values[1], Some(own));
        assert_eq!(r.values[2], None);
    }

    #[test]
    fn state_files() {
        let v = Vault::ephemeral();
        let sealed = v.seal_state(b"{\"spec\":1}").unwrap_or_else(|e| panic!("{e}"));
        assert!(sealed.starts_with(STATE_HEADER) && !sealed.windows(4).any(|w| w == b"spec"));
        assert_eq!(v.open_state(&sealed).unwrap_or_default(), b"{\"spec\":1}");
        // written before sealing: as it is
        assert_eq!(v.open_state(b"{\"a\":2}").unwrap_or_default(), b"{\"a\":2}");
        assert!(Vault::ephemeral().open_state(&sealed).is_err());
    }

    #[test]
    fn requests() {
        let v = global().unwrap_or_else(|e| panic!("{e}"));
        let psk = v.seal(SecretKind::WgPsk, KEY).unwrap_or_else(|e| panic!("{e}"));
        let private = v.seal(SecretKind::WgPrivate, KEY).unwrap_or_else(|e| panic!("{e}"));
        let line = format!(
            r#"{{"id":1,"method":"wg_apply","params":{{"interfaces":[{{"private_key":"{private}","peers":[{{"preshared_key":"{psk}"}},{{"public_key":"x"}}]}}]}}}}"#
        );
        let out = open_request(&line).unwrap_or_else(|e| panic!("{e}")).unwrap_or_default();
        assert_eq!(out.matches(KEY).count(), 2, "{out}");
        assert!(!out.contains("mms1."));
        // plain, or of another kind: refused, the path named, never the value
        let plain = line.replace(&psk, KEY);
        let err = open_request(&plain).err().unwrap_or_default();
        assert!(err.contains("params.interfaces[0].peers[0].preshared_key") && !err.contains(KEY), "{err}");
        let swapped = line.replace(&psk, &private);
        assert!(open_request(&swapped).err().unwrap_or_default().contains("not wg_psk"));
        // a client's key never goes into an interface
        let client = v.seal(SecretKind::WgClient, KEY).unwrap_or_default();
        assert!(open_request(&line.replace(&private, &client)).is_err());
        // calls without secrets untouched
        assert_eq!(open_request(r#"{"id":2,"method":"health"}"#), Ok(None));
    }
}
