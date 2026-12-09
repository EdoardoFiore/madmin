//! Files of a module that its rows do not hold: certificates and keys a
//! configuration backup carries (`module_files_read`, `module_files_write`).
//!
//! A file is named, never given by a path: madmind knows where each name of
//! each module goes. A private key leaves and comes back only sealed
//! (`module_file`).
//!
//! - strongSwan: `x509/<file>`, `x509ca/<file>`, `private/<file>` (swanctl's
//!   directories);
//! - reverse proxy: `certs/<host id>/fullchain.pem` and `privkey.pem`, the
//!   certificate nginx serves for a host.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::modules::ManagedModule;
use crate::revproxy;

/// Of one file: its base64 has to fit a sealed value.
pub const FILE_MAX: usize = 48 * 1024;
pub const FILES_MAX: usize = 5000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleFilesRead {
    pub module: ManagedModule,
}

/// One file; exactly one of `content` and `sealed`, as [`is_private`] says.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleFile {
    pub name: String,
    /// base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// base64, sealed as `module_file`: a private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<String>,
}

impl std::fmt::Debug for ModuleFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModuleFile").field("name", &self.name).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModuleFilesReply {
    pub files: Vec<ModuleFile>,
    /// Files left out, and why.
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModuleFilesWrite {
    pub module: ManagedModule,
    pub files: Vec<ModuleFile>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ModuleFilesWriteReply {
    /// Names written (those already there with the same content are not).
    pub written: Vec<String>,
    pub warnings: Vec<String>,
}

/// A file name of swanctl's directories: no path, nothing hidden.
fn valid_file(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@+= -".contains(&b))
}

/// Whether `module` has a file of this name.
pub fn valid_name(module: ManagedModule, name: &str) -> bool {
    match module {
        ManagedModule::Strongswan => {
            name.split_once('/').is_some_and(|(d, f)| matches!(d, "x509" | "x509ca" | "private") && valid_file(f))
        }
        ManagedModule::Reverseproxy => name
            .strip_prefix("certs/")
            .and_then(|r| r.split_once('/'))
            .is_some_and(|(id, f)| revproxy::valid_id(id) && matches!(f, "fullchain.pem" | "privkey.pem")),
        _ => false,
    }
}

/// A private key: only sealed, 0600.
pub fn is_private(name: &str) -> bool {
    name.starts_with("private/") || name.ends_with("/privkey.pem")
}

impl ModuleFile {
    /// The bytes; `sealed` is open here (the vault opens a request's secrets).
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        let name = &self.name;
        let text = match (&self.content, &self.sealed, is_private(name)) {
            (None, Some(t), true) | (Some(t), None, false) => t,
            (_, _, true) => return Err(format!("{name}: a private file, only sealed")),
            (_, _, false) => return Err(format!("{name}: its content, not sealed")),
        };
        let bytes = STANDARD.decode(text).map_err(|_| format!("{name}: not base64"))?;
        if bytes.is_empty() || bytes.len() > FILE_MAX {
            return Err(format!("{name}: from 1 to {FILE_MAX} bytes"));
        }
        Ok(bytes)
    }
}

impl ModuleFilesWrite {
    pub fn check(&self) -> Result<(), String> {
        if self.files.len() > FILES_MAX {
            return Err(format!("files: at most {FILES_MAX}"));
        }
        let mut seen = std::collections::HashSet::new();
        for f in &self.files {
            if !valid_name(self.module, &f.name) {
                return Err(format!("{:?}: not a file of the module", f.name));
            }
            if !seen.insert(f.name.as_str()) {
                return Err(format!("{}: twice", f.name));
            }
            f.bytes()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        use ManagedModule::{Dns, Reverseproxy, Strongswan};
        let id = "0f8fad5b-d9cb-469f-a165-70867728950e";
        for n in ["x509/peer.pem", "x509ca/my ca.crt", "private/k_1@x.pem"] {
            assert!(valid_name(Strongswan, n), "{n}");
        }
        for n in [
            "x509/../swanctl.conf",
            "x509/a/b",
            "conf.d/x.conf",
            "x509/.hidden",
            "x509/",
            "/x509/a",
            "x509",
            "private/a\nb",
        ] {
            assert!(!valid_name(Strongswan, n), "{n}");
        }
        assert!(valid_name(Reverseproxy, &format!("certs/{id}/privkey.pem")));
        for n in [format!("certs/{id}/x.pem"), "certs/../x/fullchain.pem".into(), format!("sites/{id}/fullchain.pem")] {
            assert!(!valid_name(Reverseproxy, &n), "{n}");
        }
        assert!(!valid_name(Dns, "x509/peer.pem"));
    }

    #[test]
    fn private_only_sealed() {
        use serde_json::json;
        let check = |files: serde_json::Value| {
            serde_json::from_value::<ModuleFilesWrite>(json!({"module": "strongswan", "files": files}))
                .map_err(|e| e.to_string())
                .and_then(|w| w.check())
        };
        assert_eq!(
            check(json!([{"name": "x509/a", "content": "eA=="}, {"name": "private/a", "sealed": "eA=="}])),
            Ok(())
        );
        for bad in [
            json!([{"name": "private/a", "content": "eA=="}]),
            json!([{"name": "x509/a", "sealed": "eA=="}]),
            json!([{"name": "x509/a"}]),
            json!([{"name": "x509/a", "content": "not base64!"}]),
            json!([{"name": "x509/a", "content": ""}]),
            json!([{"name": "x509/a", "content": "eA=="}, {"name": "x509/a", "content": "eA=="}]),
            json!([{"name": "x509/a", "content": "eA==", "path": "/etc/x"}]),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
        let f = ModuleFile { name: "private/a".into(), sealed: Some("c2VjcmV0".into()), ..Default::default() };
        assert!(!format!("{f:?}").contains("c2Vj"));
    }
}
