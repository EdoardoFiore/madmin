//! Files and commands shared by the subsystems that render a service's
//! configuration (OpenVPN, DNS): atomic writes with an explicit mode, and
//! commands with a deadline and a clean environment.

use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tracing::warn;

/// Write `content` to `path` with `mode`, unless it already holds it (then
/// only the mode is set). Atomic: a temporary file next to it, renamed.
/// True when written.
pub fn write_file(path: &Path, content: &[u8], mode: u32) -> io::Result<bool> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    // Some config trees (/etc/kea, /run/kea) belong to a lower-privileged user
    // that could plant a symlink at the target or at the temp name to make root
    // write through it or set a world-readable mode on a secret. Never follow a
    // link: a planted link at the target is dropped, and the temp file is
    // created exclusively (O_EXCL), so a link at the temp name makes the open
    // fail rather than resolve. (audit lead 18)
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            // not a legitimate madmind file: remove the link, write a fresh one
            std::fs::remove_file(path)?;
        } else if meta.file_type().is_file()
            && let Ok(old) = std::fs::read(path)
            && old == content
        {
            if meta.permissions().mode() & 0o777 != mode {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
            }
            return Ok(false);
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("madmind.tmp");
    // drop any stale/planted temp entry, then create_new (O_EXCL): a link or an
    // existing file at the temp name makes this fail instead of being followed.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    out.write_all(content)?;
    out.sync_all()?;
    // the umask may have narrowed the mode given to open
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, path)?;
    Ok(true)
}

/// Remove a file or a directory tree; one already gone is not an error.
pub fn remove(path: &Path) {
    let r = if path.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) };
    if let Err(e) = r
        && e.kind() != io::ErrorKind::NotFound
    {
        warn!("removing {}: {e}", path.display());
    }
}

/// What a command left: exit status and its output.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run `bin args` with no environment but PATH, stdin closed, killed after
/// `timeout`. Err only when it could not run or did not end in time.
pub fn run(bin: &Path, args: &[&str], timeout: Duration) -> Result<Output, String> {
    run_with_input(bin, args, None, timeout)
}

/// [`run`], with something on its standard input.
pub fn run_with_input(bin: &Path, args: &[&str], input: Option<Vec<u8>>, timeout: Duration) -> Result<Output, String> {
    let name = bin.file_name().map_or_else(|| bin.display().to_string(), |n| n.to_string_lossy().into_owned());
    let mut command = Command::new(bin);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut tries = 0;
    let mut child = loop {
        match command.spawn() {
            // a script the tests have just written, still open in the child
            // another test is forking
            Err(e) if cfg!(test) && e.kind() == io::ErrorKind::ExecutableFileBusy && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            r => break r.map_err(|e| format!("{name}: {e}"))?,
        }
    };
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        // on its own thread: a command may answer before it has read it all
        std::thread::spawn(move || {
            let _ = stdin.write_all(&text);
        });
    }
    // read both pipes while waiting: a chatty command must not block on a full pipe
    let mut out = child.stdout.take();
    let mut err = child.stderr.take();
    let reader = std::thread::spawn(move || {
        let mut o = String::new();
        if let Some(s) = out.as_mut() {
            let _ = s.read_to_string(&mut o);
        }
        o
    });
    let ereader = std::thread::spawn(move || {
        let mut o = String::new();
        if let Some(s) = err.as_mut() {
            let _ = s.read_to_string(&mut o);
        }
        o
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name} {}: no answer in {}s", args.join(" "), timeout.as_secs()));
            }
            Err(e) => return Err(format!("{name}: {e}")),
        }
    };
    Ok(Output {
        success: status.success(),
        stdout: reader.join().unwrap_or_default().trim().to_string(),
        stderr: ereader.join().unwrap_or_default().trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_only_changes() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let f = dir.path().join("sub/x.conf");
        assert!(write_file(&f, b"a\n", 0o644).unwrap_or_else(|e| panic!("{e}")));
        assert!(!write_file(&f, b"a\n", 0o640).unwrap_or_else(|e| panic!("{e}")));
        let mode = std::fs::metadata(&f).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        assert_eq!(mode, 0o640);
        assert!(write_file(&f, b"b\n", 0o640).unwrap_or_else(|e| panic!("{e}")));
        remove(&f);
        remove(&f);
        assert!(!f.exists());
    }

    #[test]
    fn never_writes_through_a_symlink() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));

        // a planted link at the TEMP name must not clobber its target
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"KEEP").unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap_or_else(|e| panic!("{e}"));
        let conf = dir.path().join("kea-dhcp4.conf");
        std::os::unix::fs::symlink(&victim, conf.with_extension("madmind.tmp")).unwrap_or_else(|e| panic!("{e}"));
        write_file(&conf, b"x", 0o644).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(std::fs::read(&victim).unwrap_or_else(|e| panic!("{e}")), b"KEEP");
        assert_eq!(std::fs::metadata(&victim).map(|m| m.permissions().mode() & 0o777).unwrap_or(0), 0o600);
        assert!(!std::fs::symlink_metadata(&conf).unwrap_or_else(|e| panic!("{e}")).file_type().is_symlink());

        // a planted link AT the target is dropped, not written through
        let victim2 = dir.path().join("victim2");
        std::fs::write(&victim2, b"KEEP2").unwrap_or_else(|e| panic!("{e}"));
        let conf2 = dir.path().join("other.conf");
        std::os::unix::fs::symlink(&victim2, &conf2).unwrap_or_else(|e| panic!("{e}"));
        write_file(&conf2, b"new", 0o644).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(std::fs::read(&victim2).unwrap_or_else(|e| panic!("{e}")), b"KEEP2");
        assert_eq!(std::fs::read(&conf2).unwrap_or_else(|e| panic!("{e}")), b"new");
    }

    #[test]
    fn commands() {
        let sh = Path::new("/bin/sh");
        let o = run(sh, &["-c", "echo out; echo err >&2; exit 3"], Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!o.success && o.stdout == "out" && o.stderr == "err");
        let o = run_with_input(sh, &["-c", "cat"], Some(b"in".to_vec()), Duration::from_secs(5));
        assert!(o.is_ok_and(|o| o.success && o.stdout == "in"));
        assert!(run(sh, &["-c", "sleep 5"], Duration::from_millis(200)).is_err());
        assert!(run(Path::new("/nonexistent/x"), &[], Duration::from_secs(1)).is_err());
    }
}
