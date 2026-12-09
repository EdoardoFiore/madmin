//! A module's certificates and keys for the configuration backups
//! (`module_files_read`, `module_files_write`, [`madmind_api::files`]): which
//! file each name is, what is written. A private key is sealed as it is read
//! and opened only here.

use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use madmind_api::files::{
    FILE_MAX, FILES_MAX, ModuleFile, ModuleFilesReply, ModuleFilesWrite, ModuleFilesWriteReply, is_private, valid_name,
};
use madmind_api::modules::ManagedModule;
use madmind_api::revproxy::valid_id;
use madmind_api::secrets::SecretKind;
use tracing::{info, warn};

use crate::acme::not_after;
use crate::sysutil;
use crate::transient;
use crate::vault::Vault;

const WRITE_TIMEOUT: Duration = Duration::from_secs(120);
const SWANCTL: [&str; 3] = ["x509", "x509ca", "private"];
const LINEAGE: [&str; 2] = ["fullchain.pem", "privkey.pem"];

/// The real system, or a directory in the tests.
struct Dirs {
    swanctl: PathBuf,
    /// certbot's live lineages.
    live: PathBuf,
    /// The proxy's restored certificates, until certbot has its own.
    certs: PathBuf,
    systemctl: PathBuf,
}

impl Default for Dirs {
    fn default() -> Self {
        Self {
            swanctl: "/etc/swanctl".into(),
            live: "/etc/letsencrypt/live".into(),
            certs: crate::revproxy::CERTS_DIR.into(),
            systemctl: "/usr/bin/systemctl".into(),
        }
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

/// What cannot be a certificate nginx would serve: it refuses the whole
/// configuration for one bad file.
fn bad_certificate(name: &str, bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).unwrap_or("");
    let ok = if is_private(name) { text.contains("PRIVATE KEY-----") } else { crate::acme::end_of(bytes).is_some() };
    (!ok).then(|| format!("{name}: not a PEM certificate or key, left out"))
}

impl Dirs {
    /// (name, path) of the files `module` has.
    fn list(&self, module: ManagedModule) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        match module {
            ManagedModule::Strongswan => {
                for d in SWANCTL {
                    let dir = self.swanctl.join(d);
                    out.extend(names(&dir).into_iter().map(|f| (format!("{d}/{f}"), dir.join(f))));
                }
            }
            ManagedModule::Reverseproxy => {
                // certbot's own first: a restored one is served only without it
                let live = names(&self.live).into_iter().filter_map(|n| {
                    let id = n.strip_prefix("madmin-")?.to_string();
                    Some((id, self.live.join(&n)))
                });
                let restored = names(&self.certs).into_iter().map(|n| (n.clone(), self.certs.join(n)));
                let mut seen = std::collections::BTreeMap::new();
                for (id, dir) in live.chain(restored) {
                    if valid_id(&id) && LINEAGE.iter().all(|f| dir.join(f).is_file()) {
                        seen.entry(id).or_insert(dir);
                    }
                }
                for (id, dir) in seen {
                    out.extend(LINEAGE.iter().map(|f| (format!("certs/{id}/{f}"), dir.join(f))));
                }
            }
            _ => {}
        }
        out
    }

    fn read(&self, vault: &Vault, module: ManagedModule) -> ModuleFilesReply {
        let mut reply = ModuleFilesReply::default();
        for (name, path) in self.list(module) {
            match read_one(vault, module, &name, &path) {
                Ok(Some(f)) if reply.files.len() < FILES_MAX => reply.files.push(f),
                Ok(Some(_)) => reply.warnings.push(format!("{name}: more than {FILES_MAX} files")),
                Ok(None) => {}
                Err(e) => reply.warnings.push(format!("{name}: {e}")),
            }
        }
        reply
    }

    fn write(&self, req: &ModuleFilesWrite) -> Result<ModuleFilesWriteReply, String> {
        let mut reply = ModuleFilesWriteReply::default();
        let base = match req.module {
            ManagedModule::Strongswan => &self.swanctl,
            // `certs/<id>/<file>`
            ManagedModule::Reverseproxy => self.certs.parent().ok_or("no directory")?,
            _ => return Err("the module has no files".into()),
        };
        for f in &req.files {
            let bytes = f.bytes()?;
            if req.module == ManagedModule::Reverseproxy
                && let Some(why) = bad_certificate(&f.name, &bytes)
            {
                reply.warnings.push(why);
                continue;
            }
            let mode = if is_private(&f.name) { 0o600 } else { 0o644 };
            match sysutil::write_file(&base.join(&f.name), &bytes, mode) {
                Ok(true) => reply.written.push(f.name.clone()),
                Ok(false) => {}
                Err(e) => reply.warnings.push(format!("{}: {e}", f.name)),
            }
        }
        if req.module == ManagedModule::Strongswan && !reply.written.is_empty() {
            // strongswan.service loads the certificates when it starts; the
            // connections follow (ipsec.rs sees charon's new start)
            match sysutil::run(&self.systemctl, &["try-restart", "strongswan.service"], WRITE_TIMEOUT / 2) {
                Ok(o) if o.success => {}
                Ok(o) => reply.warnings.push(format!("strongswan not restarted: {}", o.stderr)),
                Err(e) => reply.warnings.push(format!("strongswan not restarted: {e}")),
            }
        }
        Ok(reply)
    }
}

fn read_one(vault: &Vault, module: ManagedModule, name: &str, path: &Path) -> Result<Option<ModuleFile>, String> {
    use std::io::Read as _;
    if !path.is_file() {
        return Ok(None);
    }
    if !valid_name(module, name) {
        return Err("its name cannot be restored, left out".into());
    }
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    file.take(FILE_MAX as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.is_empty() || bytes.len() > FILE_MAX {
        return Err(format!("empty or over {FILE_MAX} bytes, left out"));
    }
    let text = STANDARD.encode(&bytes);
    let mut out = ModuleFile { name: name.into(), ..Default::default() };
    if is_private(name) {
        out.sealed = Some(vault.seal(SecretKind::ModuleFile, &text)?);
    } else {
        out.content = Some(text);
    }
    Ok(Some(out))
}

pub fn read(vault: &Vault, module: ManagedModule) -> ModuleFilesReply {
    Dirs::default().read(vault, module)
}

pub async fn write(req: ModuleFilesWrite) -> Result<ModuleFilesWriteReply, String> {
    let module = req.module;
    let reply = tokio::task::spawn_blocking(move || {
        if module != ManagedModule::Strongswan {
            return Dirs::default().write(&req);
        }
        // /etc/swanctl is outside madmind's sandbox
        let props = [
            "ProtectSystem=strict",
            "ReadWritePaths=/etc/swanctl",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "PrivateDevices=yes",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=CAP_DAC_OVERRIDE",
        ];
        transient::run_self("files-task", &req, &props, WRITE_TIMEOUT)
    })
    .await
    .map_err(|e| format!("module files: {e}"))??;
    info!(written = ?reply.written, "{module:?} files");
    for w in &reply.warnings {
        warn!("{module:?} files: {w}");
    }
    Ok(reply)
}

/// The `files-task` command, inside the transient unit.
pub fn command() -> Result<String, String> {
    let req: ModuleFilesWrite = transient::read_task()?;
    req.check()?;
    serde_json::to_string(&Dirs::default().write(&req)?).map_err(|e| e.to_string())
}

/// End of the certificates served for the hosts that certbot does not renew.
pub fn restored(certs: &Path) -> Vec<(String, i64)> {
    names(certs)
        .into_iter()
        .filter(|n| valid_id(n))
        .filter_map(|n| not_after(&certs.join(&n).join(LINEAGE[0])).map(|t| (n, t)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const ID2: &str = "1f8fad5b-d9cb-469f-a165-70867728950e";

    fn put(path: &Path, content: &str) {
        sysutil::write_file(path, content.as_bytes(), 0o644).unwrap_or_else(|e| panic!("{e}"));
    }

    fn dirs(d: &Path) -> Dirs {
        let systemctl = d.join("systemctl");
        let script = format!("#!/bin/sh\necho \"$@\" >> {}/calls\n", d.display());
        sysutil::write_file(&systemctl, script.as_bytes(), 0o755).unwrap_or_else(|e| panic!("{e}"));
        Dirs { swanctl: d.join("swanctl"), live: d.join("live"), certs: d.join("proxy/certs"), systemctl }
    }

    /// A read as the backend sends it back: the sealed ones open.
    fn back(v: &Vault, module: ManagedModule, reply: ModuleFilesReply) -> ModuleFilesWrite {
        let files = reply
            .files
            .into_iter()
            .map(|mut f| {
                f.sealed = f.sealed.map(|s| v.open(SecretKind::ModuleFile, &s).unwrap_or_else(|e| panic!("{e}")));
                f
            })
            .collect();
        let w = ModuleFilesWrite { module, files };
        assert_eq!(w.check(), Ok(()));
        w
    }

    #[test]
    fn strongswan_there_and_back() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let v = Vault::ephemeral();
        let a = dirs(&t.path().join("a"));
        put(&a.swanctl.join("x509/peer.pem"), "CERT");
        put(&a.swanctl.join("private/k.pem"), "KEY");
        put(&a.swanctl.join("private/.hidden"), "x");
        put(&a.swanctl.join("conf.d/mine.conf"), "x");
        let r = a.read(&v, ManagedModule::Strongswan);
        assert_eq!(r.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["x509/peer.pem", "private/k.pem"]);
        assert!(r.files[1].content.is_none() && r.files[1].sealed.as_ref().is_some_and(|s| s.starts_with("mms1.")));
        assert_eq!(r.warnings.len(), 1, "{r:?}");
        let b = dirs(&t.path().join("b"));
        let req = back(&v, ManagedModule::Strongswan, r);
        let w = b.write(&req).unwrap_or_else(|e| panic!("{e}"));
        assert!(w.written.len() == 2 && w.warnings.is_empty(), "{w:?}");
        let key = b.swanctl.join("private/k.pem");
        assert_eq!(std::fs::read_to_string(&key).unwrap_or_default(), "KEY");
        assert_eq!(std::fs::metadata(&key).map(|m| m.permissions().mode() & 0o777).unwrap_or(0), 0o600);
        // the same again: nothing written, strongSwan left alone
        assert!(b.write(&req).is_ok_and(|w| w.written.is_empty()));
        let calls = std::fs::read_to_string(t.path().join("b/calls")).unwrap_or_default();
        assert_eq!(calls, "try-restart strongswan.service\n");
    }

    #[test]
    fn proxy_certificates() {
        let t = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let d = t.path();
        let v = Vault::ephemeral();
        let a = dirs(d);
        let c = rcgen::generate_simple_self_signed(["a.lab".to_string()]).unwrap_or_else(|e| panic!("{e}"));
        let (crt, key) = (c.cert.pem(), c.signing_key.serialize_pem());
        for (dir, crt) in [
            (a.live.join(format!("madmin-{ID}")), crt.as_str()),
            (a.live.join("example.org"), "x"),
            (a.certs.join(ID), "older"),
            (a.certs.join(ID2), crt.as_str()),
        ] {
            put(&dir.join("fullchain.pem"), crt);
            put(&dir.join("privkey.pem"), &key);
        }
        let r = a.read(&v, ManagedModule::Reverseproxy);
        assert_eq!(r.files.len(), 4, "{r:?}");
        assert_eq!(r.files[0].content, Some(STANDARD.encode(&crt)), "certbot's own");
        let b = dirs(&d.join("b"));
        let mut req = back(&v, ManagedModule::Reverseproxy, r);
        req.files[2].content = Some(STANDARD.encode("garbage"));
        let w = b.write(&req).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((w.written.len(), w.warnings.len()), (3, 1), "{w:?}");
        assert!(!b.certs.join(ID2).join("fullchain.pem").exists());
        assert_eq!(restored(&b.certs).iter().map(|(h, _)| h.as_str()).collect::<Vec<_>>(), [ID]);
        assert_eq!(a.read(&v, ManagedModule::Dns), ModuleFilesReply::default());
        assert!(a.write(&ModuleFilesWrite { module: ManagedModule::Dns, files: vec![] }).is_err());
    }
}
