//! madmind: MADMIN's privileged reconciler (MADMIN 2, docs/madmin2/architecture.md).
//!
//! Phase 1: the socket, protocol negotiation and health. Firewall, network,
//! VPN and services move here in the next phases.

mod acme;
mod capture;
mod cron;
mod ct;
mod ctlog;
mod dhcp;
mod dns;
mod eval;
mod events;
mod files;
mod firewall;
mod host;
mod ifaddr;
mod ipsec;
mod lifecycle;
mod monitor;
mod network;
mod nflog;
mod nl;
mod ovpn;
mod ovpn_auth;
mod panel;
mod pki;
mod revproxy;
mod server;
mod sessions;
mod shadow;
mod sysutil;
mod transient;
mod vault;
mod vici;
mod wg;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use madmind_api::{PROTOCOL_VERSION, SOCKET_PATH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tracing::{error, info};

const USAGE: &str = "\
usage: madmind serve  [--socket PATH] [--allow-uid UID]... [--allow-gid GID]... [--allow-user NAME]... [--state FILE] [--nft PATH]
                      [--wg-state FILE]
       madmind health [--socket PATH]
       madmind schema
       madmind fw-compile [FILE]   (IR JSON from FILE or stdin, nft script on stdout)
       madmind fw-boot [--state FILE] [--nft PATH]
                                   (boot copy of the firewall, or the fail-closed table)
       madmind module-task | panel-task | cron-task | host-task | files-task
                                   (what those calls run in a transient unit: JSON on stdin)
       madmind --version";

struct Args {
    command: String,
    socket: PathBuf,
    access: server::Access,
    file: Option<PathBuf>,
    state: PathBuf,
    nft: PathBuf,
    wg_state: PathBuf,
}

/// The uid of a local account in the text of /etc/passwd.
fn uid_of(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        if f.next() == Some(name) { f.nth(1)?.parse().ok() } else { None }
    })
}

fn parse_args(mut argv: impl Iterator<Item = String>) -> Result<Args> {
    let command = argv.next().unwrap_or_default();
    let mut args = Args {
        command,
        socket: PathBuf::from(SOCKET_PATH),
        access: server::Access::default(),
        file: None,
        state: PathBuf::from(firewall::STATE_PATH),
        nft: PathBuf::from(firewall::NFT),
        wg_state: PathBuf::from(wg::STATE_PATH),
    };
    while let Some(flag) = argv.next() {
        let mut value = || argv.next().with_context(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--socket" => args.socket = PathBuf::from(value()?),
            "--state" => args.state = PathBuf::from(value()?),
            "--nft" => args.nft = PathBuf::from(value()?),
            "--wg-state" => args.wg_state = PathBuf::from(value()?),
            "--allow-uid" => args.access.uids.push(value()?.parse().context("--allow-uid: not a number")?),
            "--allow-gid" => args.access.gids.push(value()?.parse().context("--allow-gid: not a number")?),
            "--allow-user" => {
                // Read here, not refused when missing: root still has to be answered
                let name = value()?;
                match uid_of(&std::fs::read_to_string("/etc/passwd").unwrap_or_default(), &name) {
                    Some(uid) => args.access.uids.push(uid),
                    None => eprintln!("madmind: no user {name}: only root is answered"),
                }
            }
            other if !other.starts_with('-') && args.file.is_none() => args.file = Some(PathBuf::from(other)),
            other => bail!("unknown option {other}"),
        }
    }
    Ok(args)
}

fn main() -> ExitCode {
    let task = match std::env::args().nth(1).as_deref() {
        Some("module-task") => Some(lifecycle::command()),
        Some("panel-task") => Some(panel::command()),
        Some("cron-task") => Some(cron::command()),
        Some("host-task") => Some(host::command()),
        Some("files-task") => Some(files::command()),
        _ => None,
    };
    if let Some(result) = task {
        return match result {
            Ok(reply) => {
                println!("{reply}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("madmind: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("madmind: {e:#}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match args.command.as_str() {
        "--version" | "version" => {
            println!("madmind {} (protocol {PROTOCOL_VERSION})", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "schema" => {
            println!("{:#}", madmind_api::schema());
            ExitCode::SUCCESS
        }
        "fw-compile" => match fw_compile(args.file.as_deref()) {
            Ok(script) => {
                print!("{script}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("madmind: {e:#}");
                ExitCode::FAILURE
            }
        },
        "fw-boot" => match firewall::boot(&args.nft, &args.state) {
            Ok(true) => {
                println!("madmind: firewall loaded from {}", args.state.display());
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("madmind: fail-closed firewall loaded");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("madmind: {e:#}");
                ExitCode::FAILURE
            }
        },
        "serve" | "health" => {
            let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("madmind: runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let result =
                if args.command == "serve" { runtime.block_on(serve(args)) } else { runtime.block_on(health(args)) };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("madmind: {e:#}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

async fn serve(args: Args) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .without_time() // journald adds it
        .with_ansi(false)
        .with_target(false)
        .init();

    // The key of the sealed secrets, before any state file is read
    vault::init(Path::new(vault::KEY_PATH));
    let fw = Arc::new(firewall::Firewall::new(args.nft.clone(), args.state.clone()));
    fw.start().await;
    // WireGuard: the last set again (after a reboot the tunnels are gone)
    let wg = Arc::new(wg::Wg::new(args.wg_state.clone()));
    let boot = wg.clone();
    tokio::spawn(async move { boot.start().await });
    // IPsec: the last set loaded into charon whenever charon (re)starts
    let ipsec = Arc::new(ipsec::Ipsec::new(PathBuf::from(ipsec::STATE_PATH), PathBuf::from(ipsec::VICI_PATH)));
    let watcher = ipsec.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(ipsec::WATCH_INTERVAL);
        loop {
            tick.tick().await;
            watcher.watch().await;
        }
    });
    // OpenVPN: the last set of instances (configuration, units) again
    let ovpn = Arc::new(ovpn::Ovpn::new(PathBuf::from(ovpn::STATE_PATH), ovpn::Paths::default()));
    let boot = ovpn.clone();
    tokio::spawn(async move { boot.start().await });
    // DNS: the last configuration of named again, then kept in line with
    // the addresses of the interfaces it listens on
    let dns = Arc::new(dns::Dns::new(PathBuf::from(dns::STATE_PATH), dns::Paths::default()));
    let watcher = dns.clone();
    tokio::spawn(async move {
        watcher.start().await;
        let mut tick = tokio::time::interval(dns::WATCH_INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            watcher.watch().await;
        }
    });
    // DHCP: the last configuration of Kea again, then kept in line
    // (interfaces coming up, Kea stopped from outside)
    let dhcp = Arc::new(dhcp::Dhcp::new(PathBuf::from(dhcp::STATE_PATH), dhcp::Paths::default()));
    let watcher = dhcp.clone();
    tokio::spawn(async move {
        watcher.start().await;
        let mut tick = tokio::time::interval(dhcp::WATCH_INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            watcher.watch().await;
        }
    });
    // Reverse proxy: the last set of nginx-revproxy again
    let proxy = Arc::new(revproxy::Revproxy::new(PathBuf::from(revproxy::STATE_PATH), revproxy::Paths::default()));
    let boot = proxy.clone();
    tokio::spawn(async move { boot.start().await });
    let services = server::Services { wg, ipsec, ovpn, dns, dhcp, proxy };
    let monitor = Arc::new(monitor::Monitor { net: PathBuf::from("/sys/class/net"), svc: services.clone() });
    tokio::spawn(monitor.run());
    // Captures of before a restart are gone; later ones expire
    capture::captures().clear();
    tokio::spawn(async {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            capture::captures().expire();
        }
    });
    // Blocked packets: the firewall's NFLOG group
    nflog::spawn();
    // Traffic log: conntrack DESTROY of the connections a logging rule marked
    ctlog::spawn();
    let server = server::Server::bind(&args.socket, args.access, fw.clone(), services)?;
    let repairs = fw.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(firewall::REPAIR_INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            repairs.repair().await;
        }
    });
    // Commit-confirm: an unconfirmed ruleset goes back at its deadline
    let expiry = fw.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(firewall::EXPIRE_INTERVAL);
        loop {
            tick.tick().await;
            expiry.expire().await;
        }
    });
    info!(socket = %server.path().display(), protocol = PROTOCOL_VERSION, "madmind {} ready", env!("CARGO_PKG_VERSION"));
    events::system(
        events::Level::Info,
        "madmind.started",
        None,
        format!("madmind {} started", env!("CARGO_PKG_VERSION")),
        events::data([("version", env!("CARGO_PKG_VERSION"))]),
    );
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);

    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_signal().await;
        let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
        let _ = tx.send(true);
    });
    if let Err(e) = server.run(rx).await {
        error!("{e:#}");
        return Err(e);
    }
    info!("madmind stopped");
    Ok(())
}

async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        _ => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// `madmind fw-compile`: the nft script of an IR document (tests, debugging).
fn fw_compile(file: Option<&std::path::Path>) -> Result<String> {
    use std::io::Read as _;
    let mut text = String::new();
    match file {
        Some(path) => text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
        None => {
            std::io::stdin().read_to_string(&mut text).context("reading stdin")?;
        }
    }
    let ruleset: madmind_api::firewall::Ruleset = serde_json::from_str(&text).context("invalid ruleset")?;
    Ok(madmind_nft::compile(&ruleset)?)
}

/// `madmind health`: exit 0 when the running daemon answers ok (updater, e2e).
async fn health(args: Args) -> Result<()> {
    let call = async {
        let stream = UnixStream::connect(&args.socket)
            .await
            .with_context(|| format!("connecting to {}", args.socket.display()))?;
        let (read, mut write) = stream.into_split();
        write.write_all(b"{\"id\":1,\"method\":\"health\"}\n").await?;
        let mut line = String::new();
        BufReader::new(read).read_line(&mut line).await?;
        let reply: serde_json::Value = serde_json::from_str(&line).context("reply is not JSON")?;
        if reply["result"]["status"] != "ok" {
            bail!("unhealthy: {}", line.trim());
        }
        println!("{}", line.trim());
        Ok(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), call).await.context("no answer within 5s")?
}

#[cfg(test)]
mod tests {
    use super::uid_of;

    #[test]
    fn account_uid() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nmadmin-x:x:990:1::/:\nmadmin:x:998:997:MADMIN:/opt:/bin/false\nbad:x\n";
        assert_eq!(uid_of(passwd, "madmin"), Some(998));
        assert_eq!(uid_of(passwd, "root"), Some(0));
        assert_eq!((uid_of(passwd, "mad"), uid_of(passwd, "bad"), uid_of("", "madmin")), (None, None, None));
    }
}
