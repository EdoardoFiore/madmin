# MADMIN 2 — architecture

MADMIN 2 runs on Ubuntu 26.04. Moving from 1.x (Ubuntu 24.04) means replacing the VM: clean
installation, restore of the configuration archive, new enrollment with the manager. There is no
in-place update from 1.x; a release updates instances from 2.11.0 on (`MIN_UPGRADE_FROM`).

Goals, in order:
- security of the code;
- robustness;
- reliability of rule application, with full control over sessions;
- traffic speed.

## Processes

| Process | Language | User | Role |
|---|---|---|---|
| `madmin` | Python (FastAPI) | `madmin`, systemd sandbox | UI/API, DB, candidate configuration, users/RBAC, application audit, manager agent. It does not write in `/etc` and runs no privileged command. It reads the untrusted inputs (archives, `.ovpn`, certificates). Since 2.38.0 it really runs like this: no capabilities, read-only filesystem except `data`, `backups` and `uploads`, listening on `/run/madmin/uvicorn.sock` (reachable only by nginx and root; `127.0.0.1:8000` answers only the health check, for the updater of earlier versions). |
| `madmin-prepare` | Python (oneshot, standard library only) | root | Runs before every start of `madmin` (and in the installer): creates the `madmin` user, gives it its directories without following links, makes `madmin.env` readable by the group, prepares `/run/madmin` (2750 `madmin:www-data`) and the nginx upstream `madmin_backend` (the socket only: since 2.56.0 there is no fallback `127.0.0.1:8000`), makes each card answer ARP only for its own addresses and keeps the cards netplan does not mention from taking routes and DNS servers from their network, unless no configured card leads to the Internet (`madmin-prepare cards`, an `ExecStartPre` of `madmin.service`: it needs the network up). A personal account called `madmin` (uid ≥ 1000) makes it fail. |
| `madmind` | Rust | root, `ProtectSystem=strict` with declared `ReadWritePaths`, no network port | The only one that reconciles privileged state. Listens on `/run/madmind/madmind.sock` (0660 root:madmin) and identifies the caller with SO_PEERCRED. `unsafe` is forbidden, except in FFI crates. |
| `madmind-boot` | Rust (oneshot) | root | Runs before `network-pre.target`. Applies the last confirmed version or a fail-closed ruleset. |

The privilege boundary is the typed API of the socket (crate `madmind-api`, JSON Schema). The backend
asks for a state and madmind decides how to reach it.

## Configuration model

1. The candidate lives in the DB.
2. "Apply" shows the diff (rules, NAT, VPN, services) and creates a **commit**: a numbered, immutable
   version of the typed state.
3. madmind runs these steps:
   - checks schema and semantics, checking every value again, those of a restore too;
   - compiles;
   - does a dry run;
   - applies in order: interfaces, VPN, firewall, services. If a step fails, it restores backwards.
4. **Commit-confirm**:
   - `manual` if the commit touches the reachability of management or the network;
   - `auto` (safe mode) in the other cases.

   When it expires without a confirmation it goes back to the previous version.

   State (2.12.0, firewall only): a change made by a person that changes the input, gw_excepts,
   gw_protect, prerouting chains or the sets is loaded with `firewall_apply_pending`. madmind keeps the
   boot copy (`/var/lib/madmind/firewall.nft`) as the last confirmed ruleset, marks the trial with
   `firewall.pending` next to it and loads the boot copy again at expiry (its own timer, checked every
   second), on `firewall_rollback` or at its own restart. `firewall_confirm` makes the loaded ruleset
   the new boot copy. The database follows madmind (`core/firewall/commit.py`): versions on trial
   become `confirmed` or `rolled_back`, and on a rollback the firewall state of the last confirmed
   version is written back to the database and recorded as a `rollback` version. Until the database is
   aligned, no ruleset built from it is loaded. `rollback N` is `POST /api/config/versions/{n}/restore`.
5. Continuous reconciliation: drift is corrected or reported.
6. Any earlier version can be restored (`rollback N`). The version history, with diffs, is the audit
   of the configuration.
7. Anti-lockout belongs to madmind (`/etc/madmin/madmind.toml`). The backend cannot turn it off.

A backup restore is a commit of the imported state. It goes through the same validation, so a
tampered archive cannot inject anything into system files.

Automatic data updates (FQDN/geo sets) are data operations. They need no confirmation and stay out of
rule versioning.

## madmind subsystems

- **Firewall**:
  - the Python core produces a typed IR of the ruleset (`core/firewall/ir.py`, schema in
    `madmind-api::firewall`); madmind checks every value again (names, addresses, interfaces,
    comments, jumps between chains) and compiles it (`madmind-nft`) into an nft script;
  - modules give their part with a `firewall_ir` hook (chains built from their tables, no side
    effects); the core hooks them where iptables used to, and leaves out entirely a module whose part
    is not self-contained;
  - `table inet madmin` loaded in a single transaction (create, delete, redefine): the old ruleset
    stays until the new one is fully loaded;
  - madmind loads it with `nft -f` (since 2.11.0 the only engine; 2.10.0 with
    `FIREWALL_ENGINE=nftables`) (`firewall_apply`, `CAP_NET_ADMIN` and `AF_NETLINK` in the unit),
    keeps it as the boot copy (`/var/lib/madmind/firewall.nft`, 0600) and every 30 s compares it with
    what it loaded: changed or gone, it loads it again and counts the repair; at boot
    `madmind fw-boot` loads the copy, or a fail-closed table if it is missing or does not load;
  - modules do not call the firewall: a commit that writes a module's tables, `module_chain` or
    `installed_module` (SQLAlchemy listener, `core/firewall/triggers.py`) asks the core to rebuild the
    IR and load it if it changed (after 1 s, and anyway every minute for state outside the DB:
    interface addresses, stopped services); core changes go through `apply_rules`, which loads at once
    and reports errors;
  - since 2.11.0 there is no iptables, ipset or iptables-persistent: an instance updated from an
    iptables engine loses the MADMIN chains and the ipset sets at the first load
    (`nft_engine.release_iptables`), so that two engines do not filter the same packets; parity of the
    module chains between the old iptables code and the `firewall_ir` hooks was verified in e2e before
    the removal;
  - IPv6 not supported (2.39.0): no IR rule applies to IPv6. On input it goes to the compiler's
    `ipv6_input` chain (loopback, established/related, ICMPv6 errors, ND/RA and MLD queries, DHCPv6
    replies from link-local, then drop), forward drops it, the NAT hooks let it through untouched; the
    same in the fail-closed table. Full support (dual-stack IR, v6 sets, evaluators, delegated
    prefixes, RA/DHCPv6 on the LANs) is a future phase;
  - only four managed hooks (since 2.7.0): input (reachability of the machine), forward (policy),
    prerouting dnat (port forward), postrouting snat; no output, mangle or raw;
  - input: the engine's established/related and loopback at the top, implicit drop at the bottom, so
    the application always reaches itself;
  - sets and verdict maps, persistent named counters;
  - priorities equivalent to iptables' (raw −300 … srcnat 100), so the current semantics stay the
    same;
  - NAT exemption for IPsec;
  - flowtable on forwarding (2.17.0): `flowtable fastpath` on physical devices, VLANs, bonds and veths
    (`core/firewall/fastpath.py`), a `flow add` rule for established TCP/UDP without IPsec at the top
    of forward; VPNs, bridges and tunnels excluded; the boot copy is compiled without a flowtable (a
    device may be missing at boot), madmind keeps only the devices present at each load;
    `FIREWALL_FLOWTABLE=false` turns it off.
- **Analysis**: tracer, shadowed or never-used rules, nft preview, all computed on the compiled model
  (one semantics only). The tracer is in madmind since 2.18.0 (`firewall_trace`, the same evaluation of
  `eval.rs` used for sessions, module chains included); since 2.19.0 the analysis of shadowed rules
  too (`firewall_shadow`, `shadow.rs`): no firewall semantics remains in Python.
- **Safe confirmation** (2.30.1): a confirmation request that arrives does not prove that the panel is
  still reachable, because it travels on a connection already open and accepted by ESTABLISHED. Before
  confirming, madmind judges as new the client's connections to the panel port (`sessions_list` with
  `src`): if they would be blocked, or if it cannot know, the API answers 409, the change stays on trial
  and only `force` confirms it. Loopback and IPv6 are not checked.
- **Sessions** (2.15.0): ctnetlink (list, delete; events later). madmind judges every IPv4 session
  against the loaded IR (module chains included) as if it started now: prerouting (DNAT/redirect),
  routing decision from the main table, then input or forward; what cannot be known (limits,
  interfaces without a route, unknown sets) makes the verdict uncertain and the session is not closed.
  Calls `sessions_list`, `sessions_select` (preview or closing of the denied ones, also per rule),
  `sessions_close`. The confirmed IR is saved next to the boot copy (`firewall.json`). After a
  confirmation the interface offers to close the sessions no longer allowed.
- **Network** (2.33.0, `network.rs`): netplan stays for the system base. `netplan_set`/`netplan_delete`
  write or remove only `99-madmin-<interface>.yaml` from typed values; `netplan generate` checks it
  (previous file put back if refused) and `netplan_apply` applies it, both in a transient unit.
  `netplan_read` returns the files, except those with credentials (Wi-Fi, 802.1X), of which it gives
  only the name. `pool_addresses` adds and removes the /32s of NAT pools (the plan stays in
  `core/firewall/natpool.py`). `madmin_restart` restarts MADMIN, the only unit the panel can restart.
- **Native VPNs**:
  - WireGuard through netlink, without wg-quick and without `.conf` (2.20.0): `wg_apply` receives the
    desired set of interfaces (keys, port, peers, addresses, routes, DNS) and applies it by difference
    (`wg.rs`: rtnetlink for links, addresses, routes and rules, the `wireguard` generic netlink family
    for keys and peers; an unchanged peer does not lose its session); a default route goes through a
    table and fwmark of its own with wg-quick's rules, at fixed priorities; DNS with `resolvectl`. The
    last set is in `/var/lib/madmind/wireguard.json` (0600) and madmind applies it again at start. The
    Python module builds the set from the DB (`modules/wireguard/sync.py`; keys generated and sealed by
    madmind since 2.26.0); at the first start after the update it brings down with wg-quick the
    interfaces it had brought up (the `.conf` files stay for a rollback);
  - strongSwan through VICI, without swanctl files (2.21.0): `ipsec_apply` receives the desired set of
    connections (addresses, proposals, identities, Child SAs, PSKs) and madmind loads it into charon on
    the VICI socket (`vici.rs`, `ipsec.rs`: `load-shared` before `load-conn`, an unchanged connection
    is not loaded again; `madmin_*` connections and `ike-madmin_*` keys no longer wanted are terminated
    and unloaded, the rest of charon is not touched). Start, stop and state through `ipsec_initiate`
    (negotiation log), `ipsec_terminate`, `ipsec_status`. The last set is in
    `/var/lib/madmind/ipsec.json` (0600); every 10 s madmind compares charon's start time (`stats`) and
    loads everything again when charon restarted. The Python module builds the set from the DB
    (`modules/strongswan/sync.py`); at the first start after the update it removes the `madmin_*.conf`
    files from `/etc/swanctl/conf.d`;
  - OpenVPN with the configuration written by madmind (2.22.0): `ovpn_apply` receives the desired set
    of instances (server: port, protocol, subnet, algorithms, DNS, pushed and kernel routes, a CCD file
    per client with address and iroute; client: remote, protocol, blocks of the imported profile,
    credentials) and madmind writes the files from typed values (`ovpn.rs`: no directive comes from the
    caller, content rewritten only if it changes), starts, restarts (configuration or `revision`
    changed; a CCD file alone does not) or stops the `openvpn-server@`/`openvpn-client@` units with
    systemctl, and removes its own instances no longer wanted. State and disconnection through the
    management socket (`ovpn_status`: `status 3`, `state`, `load-stats`; `ovpn_kill`). The last set is
    in `/var/lib/madmind/openvpn.json` (0600) and madmind applies it again at start. Since 2.27.0 the
    PKI travels in the set (certificates and CRL in PEM, server key and tls-crypt-v2 sealed) and
    madmind writes the files in `/etc/openvpn/server/<id>/` (keys 0600, CRL 0644, directory 0755: the
    server, dropped to nobody, reads the CRL again at every connection without a restart); the Python
    module builds the set from the DB (`modules/openvpn/sync.py`).
- **Services**: Rust renderers for bind, Kea, nginx-revproxy and OpenVPN. Each renderer writes
  atomically, passes the file to the service's validator and rolls back if it fails. Services are
  managed through systemd D-Bus, only for the declared units.
  - DNS (2.23.0): `dns_apply` receives the desired BIND9 configuration (mode, listen addresses,
    allow-query, forwarders, DNSSEC, master zones with their records, forward/stub zones with their
    servers) and madmind writes `named.conf.options`, `named.conf.local` and
    `/etc/bind/zones/db.<zone>` from typed values (`dns.rs`; SOA serial raised only when the zone
    changes), checks them with `named-checkconf` / `named-checkzone` on a copy, installs them (0644)
    and starts, reloads (`systemctl reload` = rndc), restarts or stops `named.service`; if named does
    not accept them it puts the previous ones back. `dns_check` runs the same checks without touching
    anything (record refused before the commit). The last configuration is in
    `/var/lib/madmind/dns.json` and madmind applies it again at start. The Python module builds the
    configuration from the DB (`modules/dns/sync.py`).
  - DHCP with Kea DHCPv4 instead of isc-dhcp-server (2.24.0): `dhcp_apply` receives the desired
    configuration (subnets with pools, gateway, DNS, domain, lifetimes, options and reservations;
    global options; each option checked against the type Kea gives it, so a wrong value does not make
    everything refused) and madmind writes `/etc/kea/kea-dhcp4.conf` as serialized JSON (`dhcp.rs`),
    has the running Kea test it on its control socket (`config-test`), installs it (0644) and has it
    reloaded (`config-reload`), or starts or stops `kea-dhcp4-server.service`; if Kea does not accept
    it the previous one is put back. `kea-dhcp4 -t` cannot be used: AppArmor limits Kea to `/etc/kea`
    and the directory belongs to `_kea` (madmind has `CAP_DAC_OVERRIDE` to write it and for the
    socket). Interfaces not present stay out (Kea would refuse everything) and every 15 s madmind
    realigns: it reloads when they appear, restarts Kea if it stopped. Leases and state through the
    socket (`lease4-get-all` with the `lease_cmds` hook, `status-get`). The last configuration is in
    `/var/lib/madmind/dhcp.json` and madmind applies it again at start. The Python module builds the
    configuration from the DB (`modules/dhcp/sync.py`; stable Kea subnet ids derived from the UUID).
  - Reverse proxy, instance `nginx-revproxy` (2.25.0): `proxy_apply` receives the desired set (proxy
    hosts with domains, upstream, options, access list, certificate yes/no and custom directives;
    access lists with bcrypt users and allow/deny rules) and madmind writes `nginx.conf`, the ACME
    catch-all, one vhost per host, one snippet and one htpasswd file per list under
    `/etc/nginx-revproxy` (`revproxy.rs`, 0644; `htpasswd/` is `0750 root:www-data`). Certificate paths
    are derived by madmind (`/etc/letsencrypt/live/madmin-<id>/`); a host without the files is served
    over HTTP. Custom directives pass the same check as in the backend (a tokenizer like nginx's, a list
    of forbidden directives, no closing of the `server` block). Before replacing the files nginx reads,
    the same configuration written in a test directory next to them is checked with `nginx -t`, run in
    a transient unit (`systemd-run`, its own sandbox with AF_INET, `CAP_CHOWN` and
    `CAP_NET_BIND_SERVICE`: even with `-t` nginx resolves the upstream names, opens ports 80/443 and
    gives the temporary directories to its user, and madmind has no network); then
    `systemctl start/reload/stop nginx-revproxy`, with the previous files put back if nginx does not
    accept them. `proxy_check` does the same check without installing anything (a refused host does
    not reach the DB). The last configuration is in `/var/lib/madmind/revproxy.json` and madmind
    applies it again at start. Unit, logrotate, directories and renewal hook are set up by
    `module_task` (2.35.0); certbot runs in a transient unit (`acme.rs`, `proxy_certificate`: only the
    host id and its domains, lineage `madmin-<id>`; revocation deletes the lineage anyway, an expired
    certificate cannot be revoked), `proxy_certificates` reads the expiry dates again from the files
    (certbot renews with its own timer) and `proxy_preflight` tells who else holds ports 80/443
    (`nginx -T` and `ss`, the instance excluded, recognised by its cgroup).
- **Secrets** (2.26.0): WireGuard private keys and PSKs, IPsec PSKs, the `<key>`/`<tls-*>` blocks and
  the password of imported OpenVPN profiles are in the DB only as blobs sealed with a key only madmind
  has (`/var/lib/madmind/secrets.key`, 0600, generated at the first start):
  `mms1.<key id>.<type>.<base64url>`, ChaCha20-Poly1305 with id and type authenticated (a blob opens
  only as the type it was sealed with: an instance's private key cannot come out as a client's
  profile).
  - WireGuard keys are generated by madmind (`secret_generate`, with the public key); values that come
    from outside (PSK typed in the form, imported profile) are sealed by `secret_seal`. The backend
    (`core/vault.py`) cannot open anything.
  - madmind opens the sealed fields of the calls that use them (`wg_apply`, `ipsec_apply`,
    `ovpn_apply`) before the typed parsing (`vault::open_request`, fields listed in
    `madmind-api::secrets::SECRET_FIELDS`): a value in clear, of another type or of another key is
    refused, and the error names the field, never the value. Python discards first the instance with an
    unusable secret, as for other values.
  - The `.conf` profile of a WireGuard client (download, QR, link by email) is composed by madmind
    (`wg_client_config`) with the client's keys: the only case in which a secret comes out, and only of
    type `wg_client`/`wg_psk`.
  - madmind's state files with secrets (`wireguard.json`, `ipsec.json`, `openvpn.json`,
    `revproxy.json`) are sealed whole (header `mms1-state`); those written before are still read.
  - Values in clear from before 2.26.0 or from an old archive: sealed at start and after a restore
    (`seal_existing` in the `on_startup`/`post_restore` hooks); `PrivateKey`/`PresharedKey` disappear
    from imported WireGuard profiles.
  - Backup: with a passphrase the (encrypted) archive carries madmind's key
    (`core/madmind_secrets.json`, `secret_export_key`) and a restore on another instance seals the
    blobs again with the local key (`secret_reseal`); without a passphrase secrets are restored only on
    the same machine, elsewhere they are emptied with a warning and the VPNs concerned must be
    configured again.
  - OpenVPN PKI (2.27.0, `pki.rs`, rcgen): madmind creates the CA (ECDSA P-256, `pki_create_ca`), signs
    server and client certificates (`pki_issue`, EKU serverAuth/clientAuth), the CRL (`pki_crl`,
    increasing number, AKI = SKI of the CA, so valid for an easy-rsa RSA CA too) and the server's
    tls-crypt-v2 key (`pki_tls_server`, `openvpn --genkey`). The rows hold certificates and CRL in PEM
    and every key sealed (`ovpn_ca_key`, `ovpn_server_key`, `ovpn_client_key`, `ovpn_tls_server`): the
    CA key never comes out in clear. A client's `.ovpn` profile is composed by madmind (`ovpn_profile`,
    with the client's tls-crypt-v2 key generated on the spot): the only case in which a key comes out,
    only the client's. No easy-rsa or openssl in the backend.
  - Instances from before 2.27.0: at start and after a restore (`pki.migrate_from_files`) the easy-rsa
    files (CA, server certificate and key, clients, `index.txt` for the revoked, tls-crypt-v2) move to
    the DB, keys sealed. Since 2.37.0 the directories on disk are read by madmind (`ovpn_legacy`, keys
    returned already sealed) and removed: at once if an earlier version had already taken them over,
    after 30 days otherwise (a rollback to a version before 2.27.0 needs them; dates in
    `DATA_DIR/openvpn/easyrsa.json`). From an old archive the PKI is read from the extracted files,
    without going through `/etc`.
- **System**:
  - the panel's nginx (2.34.0, `panel.rs`, call `panel`): port, public download site and certificate
    change by typed values (never a file or a directive), then `nginx -t` and reload; if nginx refuses,
    every file goes back as it was. Certificate and key are in `/etc/madmin/ssl` (key 0600): the data
    directory will belong to the unprivileged user. `setup`, at every start of the backend, moves them
    from the old path once;
  - root's crontab (2.34.0, `cron.rs`, call `cron`): one change at a time; the existing line is given
    by position and content (if the crontab changed in the meantime the change is refused), other
    people's lines stay as they were. The command line is composed by madmind: only a script in
    `/opt/madmin/cron-scripts`, owned by root and writable only by root, with quoted arguments;
  - captures (2.34.0, `capture.rs`, calls `capture_*`): one tcpdump per capture in its own transient
    unit (`madmin-capture-<id>`, `CAP_NET_RAW` only there), lines in a ring buffer read with a cursor,
    pcap in `/var/cache/madmind/captures` downloaded in pieces. Limits on duration, packets, size and
    number; a capture nobody reads for 30 s is stopped;
  - machine and manager (2.36.0, `host.rs`, calls `host_task`, `host_query`, `host_state`): MADMIN
    update (the backend downloads the release into `DATA_DIR/downloads`, madmind takes it by id, checks
    its hash and signature on a copy in `/opt/madmin/state/downloads` that only root writes and starts
    `madmin-update` in a unit of its own), `apt-get update`, OS update by category, reboot with a kernel
    on trial, restart of only the services needrestart lists, time of the automatic updates, sshd's CA
    and principals for support access (files put back if `sshd -t` refuses; since 2.56.0 the CA is
    installed only with a one-time authorization that only root can create, while removing it does not
    need one (2.56.4), and an access lasts at most 24 hours). `host_query` returns the output of
    `sshd -T`, `needrestart` and apt's simulation; `host_state` the updater's JSON files. The caller
    names an action with typed values, never a package, a path or a command.
  - panel, cron and module-task run in the same binary started by `systemd-run` (`transient.rs`), with
    the task in JSON on stdin and not on the command line (it may contain the certificate's private
    key);
  - apt, needrestart, reboot and update through transient units;
  - sshd's CA and principals;
  - module files in backups (2.37.0, `files.rs`, calls `module_files_read`, `module_files_write`;
    manifest `config_export.files`): swanctl certificates and keys (`x509/`, `x509ca/`, `private/`) and
    reverse proxy certificates (`certs/<host id>/fullchain.pem`, `privkey.pem`), named by name and
    never by path. A private key leaves and comes back only sealed (`module_file`); in the archive they
    are in `modules/<id>/files.json` and on another machine they are sealed again like the rows'
    secrets. An archive from before (copies in `files/etc/...`) is still restored; what is no longer
    expected is ignored.
  - restored reverse proxy certificates: in `/etc/nginx-revproxy/certs/<host id>`, outside certbot's
    directories, served until certbot has its own. certbot does not renew them (`proxy_certificates` →
    `renewed: false`) and its renewal configuration, which can contain commands run by root, is not
    restored: less than 30 days before expiry the daily check (`hooks/expiring.py`) asks for a new one.
- **Events** (2.28.0, first part of the Log queue):
  - madmind records what it does by itself and what it sees change in an in-memory ring buffer
    (`events.rs`, 5000 events numbered from 1 at every start, `boot` = id of the start): start,
    firewall loaded again because changed from outside or not loaded, unconfirmed change undone
    (expiry, restart), charon restarted, Kea realigned; and from `monitor.rs` (every 10 s, the first
    round only takes the snapshot) interfaces up/down, WireGuard peers with or without a recent
    handshake (180 s), OpenVPN clients connected/disconnected and client instances linked or not, IKE
    SAs established/closed/renewed, DHCP leases new/renewed/ended (every 30 s). Every event also goes
    to the journal.
  - The backend reads them with a cursor (`events_read`: `boot` + last `seq`; another `boot` starts
    again from the first kept, `lost` counts those lost) every 3 s and saves them in the `event_log`
    table together with the cursor (`event_cursor`) in a single transaction: a restart of either side
    neither loses nor repeats them. madmind does not touch the DB.
  - The backend writes its own (`core/events`, a queue like the audit's): logins, refused logins,
    lockouts, 2FA, users and permissions, firewall versions, trial/confirmation/rollback, closed
    sessions, capture started, modules turned on/off, backups and restores, start/stop and update of
    MADMIN, manager linked and support accesses, disk/RAM over 90% (and back under 85%), certificates
    and CRLs less than 30 days from expiry (the modules' `hooks/expiring.py` hook, once a day).
  - Categories `user`, `system`, `module`; levels info/warning/error; a module's
    `hooks/describe_event.py` hook adds the names (WireGuard client from the key, OpenVPN instance,
    IPsec tunnel). Retention per category (default 365/180/30 days) and categories forwarded to syslog
    (`MSGID EVENT`) in `event_settings`.
  - Log view: Events tab (filters by category, level, module, text; CSV export; settings), then
    Traffic, Blocked, Audit and System log.
- **Blocked packets** (2.29.0, second part of the Log queue):
  - A filter DROP/REJECT rule with `log_blocked`, and the implicit drops of INPUT/FORWARD if turned on
    (`fw_blocked_settings`), get before them a copy of the match with
    `log prefix "MB <key> " group 1` and a `limit rate` of their own (default 10/s, burst 20): the
    limit is on the log rule, the drop stays unconditional. Key = `ID_<rule id>`, `input`, `forward`.
    `log` rules are left out of the commit-confirm management view.
  - madmind reads NFLOG group 1 through netlink (`nflog.rs`, dedicated thread, NETLINK_NETFILTER ULOG
    subsystem: bind, 128-byte copy, bound again after an error every 30 s), keeps only the `MB `
    prefixes, decodes IPv4/IPv6 headers (ports, TCP flags, ICMP) and interface names from
    `/sys/class/net`, and puts the packets in a ring buffer (20000) read with a cursor (`blocked_read`,
    the same scheme as `events_read`, plus `kernel_lost` and `error`).
  - The backend (`core/blocked`) reads them every 3 s and saves them in `fw_blocked_log`, a PostgreSQL
    table partitioned by day on `ts` (`fw_blocked_log_YYYYMMDD`, created when the first packet of the
    day arrives), together with the cursor (`fw_blocked_cursor`). Retention (default 7 days) drops whole
    partitions, once a day.
  - API `/api/logs/blocked` (pages without a total, default last 24 h), `/stats`, `/export`,
    `/settings` (PATCH reloads the firewall); Blocked tab in the Log view, Log switch in the rule
    editors.
- **Traffic** (2.30.0, third part of the Log queue):
  - A filter ACCEPT rule or a port forward (DNAT) with `log_traffic` gets, once, at apply time, a
    `traffic_id` (1-65535); before the rule (for a port forward before its FORWARD companion, for a
    policy before the NAT mark) a rule with the same match writes the id into bits `0x0000ffff` of the
    `ct mark` at the first packet. Policy NAT stays on `0x00ff0000`.
  - madmind listens to conntrack DESTROY events (`ctlog.rs`, ctnetlink multicast group, dedicated
    thread) and records only connections with an id in the mark: start/end (`nf_conntrack_timestamp`),
    bytes and packets in both directions (`nf_conntrack_acct`, turned on by the unit with
    `ExecStartPre=+` before madmind), source and destination NAT derived from the reply tuple, reply
    yes/no, fast path. A ring buffer (50000) read with a cursor (`traffic_read`). madmind subscribes to
    the events only while the loaded ruleset marks connections for the log: without rules with traffic
    log the kernel prepares no DESTROY messages for madmind (it subscribes at once at load and stays 10
    minutes after the last rule, for connections still open). A connection in the fast path is
    forgotten by the kernel 30-40 s after the last packet: its recorded end includes that wait.
  - The backend (`core/traffic`) saves every 3 s into `fw_traffic_log`, partitioned by hour like the
    blocked packets (`core/partitions.py`; the daily partitions of 2.29.0 are still read and dropped),
    with the rule found again from the id (ids always assigned forward, a freed id comes back only
    after 65535), writing each batch with a COPY; default retention 7 days. Traffic and blocked
    together stay under a space limit (default 3 GB, `max_size_gb`, checked every 5 minutes together
    with retention): beyond it, the oldest hours of both tables are dropped, today's and the current
    hour's too; the log never stops. API `/api/logs/traffic` (`/stats` by bytes, `/export`,
    `/settings`), Traffic tab, switch in the editors.
  - A rule's log can turn itself off after 1-24 hours (`log_traffic_until`, 24 h proposed for a policy
    without port or destination): every minute expired rules lose the log, the firewall is loaded
    again and an event is left. The traffic log mark, like a `log` rule, does not ask for commit
    confirmation.
  - Dashboard: Firewall activity chart (active sessions from `nf_conntrack_count`, recorded
    connections and blocked packets per minute), `firewall_stats_history` one row per minute for 24
    hours.

## Modules

Python modules are spec producers. Each module has a `modules/<id>/sync.py` that builds the desired
set from the DB, checks every value again and sends it to madmind (`*_apply`); the routers call it
after every write, and so do the `on_startup` and `post_restore` hooks. There is no generic interface
in the loader: each service has its own request and response type.

**People and logins (2.57.0, `core/identity`)**: directories (Active Directory, read only) and accounts
are in the core; a module uses them only through `core/identity/api.py` and keeps an account's id, with
no foreign key. `identity_hook` in its manifest names a script with
`async def run(session, account_ids)`: close what those accounts have open. It must be repeatable, since
the core calls it again until it succeeds. OpenVPN logins reach madmind on the server's management socket; the
backend takes them with a long call (`ovpn_auth_wait`) and answers with `ovpn_auth_decide`, because madmind has
no network and cannot ask a directory. No answer = refused. Every login is kept in `identity_login` under a hash of
OpenVPN's session id: a token is good only while its login is there, and closing an account's sessions deletes them.

**Access profiles (2.58.0, `core/identity/access.py`)**: directory groups → what their members get in the modules.
The core reads the members at every check and never knows what it is giving. A module that can be given has
`identity_access_hook` in its manifest, a script with `async def resources(session)` (what the editor offers, texts
as keys of the module's translations) and `async def sync(session, grants)`. `sync` receives everything every time, makes
its rows match and returns `{resource: error}`; if it raises it is called again. A module that deletes a resource
calls `identity.forget`, so that a new one with the same id is not given to the old people.

**NAT of VPN servers (2.32.0, WireGuard and OpenVPN, `core/firewall/ir_vpn.py`)**: client traffic to
internal networks (RFC 1918 and 100.64.0.0/10 among the instance's routes or a client's AllowedIPs)
leaves with the VPN client's address; MASQUERADE applies only towards the WAN. `nat_lan` (per
instance, off on new ones) extends NAT to the LANs. Instances from before 2.32.0 have `nat_lan` NULL
until `sync.settle_nat_lan` (start and restore) writes there the behaviour they had. With site to site
the exemptions always come first. IPsec never does NAT towards the LANs.

Activation, takeover from an earlier version and deactivation (2.31.0) go through `module_task`
(`lifecycle.rs`): the module gives only its name and the moment (`setup`, `migrate`, `purge`), never a
path or a command. madmind's sandbox does not widen: the work runs in a transient unit (`systemd-run`,
`/etc` writable, only `CAP_DAC_OVERRIDE`, `CAP_CHOWN` and `CAP_NET_ADMIN`) that runs the same binary
as `madmind module-task`. Outside madmind only unprivileged commands remain (`qrencode`, `dig`); since
2.35.0 this holds for the reverse proxy too. Routers and UI stay where they are.

## Versions

- `main` → 2.x (`feat/madmin-2` until 2.56.5; first block 2.0.0). Every pushed block carries a bump, a CHANGELOG entry and
  a tag.
- The 1.5.x line (`feat/manager-agent`, 24.04) receives fixes only. Fixes are carried forward to 2.x
  with cherry-pick.
- madmind travels inside the signed release (`native/<os>/madmind`). The manifest lists the required
  apt packages.

## Phases

| Phase | Content | Exit |
|---|---|---|
| T | `tests/` (unit, api, frontend, e2e, fuzz), GitHub Actions from deploy to operation, dependencies at their latest version | Green CI at every push |
| F | Tabler 1.8.1 and vendor libraries updated | Views verified by Playwright |
| 0 | 26.04 base: installer, Python 3.14, strict mTLS, OS parsers, Kea, 26.04 wheels | Clean installation, 1.5.x restore, re-enroll, update/rollback |
| 1 | madmind foundations: socket, health, Python client, commits/versions in the DB | madmind in the release, health gate |
| 2 | Firewall core and modules on nftables together (typed IR and Rust compiler 2.8, modules 2.9, application behind a temporary switch 2.10, final switch 2.11, commit-confirm 2.12, sessions 2.15, flowtable 2.17: done) | No iptables, ipset or iptables-persistent (2.11.0) |
| 3 | Modules as specs, native VPNs, secrets in madmind (2.20-2.31: done) | No privileged file or command in the modules (the reverse proxy since 2.35.0) |
| 4 | Backend without privileges (2.33-2.38: done) | GA |

After GA (plans in [docs/roadmap](../roadmap/README.md)):
- [OpenVPN user authentication](../roadmap/openvpn-user-auth.md) with local credentials;
- [identity providers](../roadmap/identity-providers.md): Active Directory for the reverse proxy, panel permissions
  by group (Entra ID is postponed);
- [multi-WAN](../roadmap/multi-wan.md) (FRR/dynamic routing later);
- [Suricata IDS/IPS](../roadmap/suricata-ids-ips.md);
- [HA](../roadmap/high-availability.md) (keepalived + conntrackd);
- conntrack metrics per IP or user;
- XDP.
