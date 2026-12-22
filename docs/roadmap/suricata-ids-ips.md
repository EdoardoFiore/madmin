# Suricata IDS/IPS module

## Goal

A `suricata` module that inspects traffic with Suricata:

- **IDS**: passive inspection on chosen interfaces, alerts only;
- **IPS**: inline inspection of forwarded traffic, with rules that drop;
- alerts in the Log view and on the dashboard, with filters, export, retention and forwarding to
  syslog like the other logs;
- **automatic blocking**: the source of an alert above a chosen severity is put in a firewall set with
  a timeout (fail2ban style), visible and removable from the UI;
- rule sources (ET Open by default, ET Pro or others with a customer's code), updated every night,
  with per-rule overrides (disable, alert → drop, thresholds, suppressions).

Not in scope: TLS decryption, file extraction/sandboxing, Suricata on traffic to the machine itself in
IPS mode (the panel must never depend on Suricata being up), IPv6 (blocked by MADMIN anyway).

## Today

- The firewall IR has no `queue` action; forward starts with established/related accept and the
  flowtable `flow add` (`madmind-nft`), so later packets of a connection never reach a rule.
- Module chains are hooked by the core "where iptables hooked them" and cannot go before the core's
  established accept.
- Logs with the same shape already exist: blocked packets (`nflog.rs` → ring buffer →
  `blocked_read` → partitioned `fw_blocked_log`, `core/partitions.py`) and traffic
  (`ctlog.rs` → `fw_traffic_log`); a 3 GB space limit is shared by both.
- Programs that need the network run in transient units started by madmind (certbot, `acme.rs`);
  madmind itself has no IP socket.
- Licensed modules exist (`"license": {"feature": …}` in the manifest, `core/manager/licenses.py`).

## Design

### Packages and requirements

- `suricata` and `suricata-update` from Ubuntu 26.04 (version and build options to verify: Hyperscan
  on amd64, NFQUEUE and AF_PACKET support, AppArmor profile if any). Listed in the manifest's
  `system_dependencies` like the other modules.
- Activation checks resources: at least 4 GB RAM and 2 CPUs recommended with ET Open; below, the
  activation warns (and can refuse IPS).
- Licenses: Suricata is GPL-2.0, installed from apt and run as a separate program; the rules are
  downloaded on the machine by `suricata-update`, never shipped in the release. ET Pro or other
  commercial sources need the customer's code, kept as a madmind-sealed secret (new `SecretKind`).
- Natural candidate for a licensed feature (`ids`), decided with the commercial side.

### Modes

| Mode | Capture | Effect | Failure of Suricata |
|---|---|---|---|
| IDS | AF_PACKET on the chosen interfaces (copy of the traffic) | alerts | nothing: traffic is not in the path |
| IPS | NFQUEUE from the forward chain, `fanout` over N queues (one per worker) | `drop` rules drop | `bypass` (fail-open, default) or fail-closed, chosen per instance |

IPS covers **forward** only. Input stays outside: losing Suricata must never lock out the panel.

### Firewall (needs the shared prerequisites)

- New IR action `Queue { num, fanout, bypass }` and a **core "inspection" hook point** in forward,
  *before* the established/related accept, open to modules (generic: the core does not know about
  Suricata). A module adds its rules there through `firewall_ir` with a declared priority.
- What is queued: forward traffic between the chosen interface pairs (e.g. WAN ↔ LANs), optionally
  minus address objects (backup servers, trusted hosts).
- **Flowtable and bypass**: Suricata in NFQUEUE mode can mark a flow once inspection is complete
  (`bypass-mark` / `bypass-mask` in `suricata.yaml`). The IR copies the packet mark into `ct mark`
  bit `0x80000000` ([registry](README.md#shared-prerequisites)); the inspection rule skips
  connections with the bit, and the `flow add` rule offloads only connections that are not queued
  or carry the bit. Without this, IPS and fast path would be mutually exclusive.
- **Automatic blocks**: a dynamic set `ids_block` (`flags dynamic,timeout`) checked at the top of
  forward and of input (drop). madmind adds elements with a timeout (partial update: no configuration
  version, no commit-confirm). Allow-list of addresses that are never blocked (management networks,
  the admin's own address, the manager).

### madmind

- `ids_apply` (typed): mode, interfaces or queue numbers, `HOME_NET` (default: the LANs' networks),
  worker count, enabled rule sources, rule overrides (by SID: disable, drop, threshold, suppress),
  logging settings, auto-block policy (minimum severity, timeout, allow-list). madmind writes
  `suricata.yaml` and the override files (`disable.conf`, `modify.conf`, `threshold.config`) from
  typed values, tests the configuration with `suricata -T` in a transient unit, then starts,
  reloads (`suricatasc -c reload-rules`, or a restart for structural changes) or stops
  `suricata.service`; on refusal the previous files are put back. Last state in
  `/var/lib/madmind/ids.json`, applied again at start.
- `ids_rules_update`: `suricata-update` in a transient unit with `AF_INET` (like certbot), only the
  declared sources, then reload; daily timer owned by madmind (no cron line).
- **Alerts**: madmind follows `eve.json` (inotify, alerts, anomalies and stats only; Suricata's own
  rotation handled), puts alerts in a ring buffer read with a cursor (`ids_read`, same scheme as
  `blocked_read`) and applies the auto-block policy itself (no round trip through the backend).
- `ids_status`: running, version, rules loaded, last update, per-queue drops and kernel drops, bypass
  count (from Suricata's stats and the unix socket).
- Unit sandbox for Suricata: its own systemd unit with the capabilities it needs (`CAP_NET_ADMIN`,
  `CAP_NET_RAW`, `CAP_IPC_LOCK` for AF_PACKET rings), not madmind's.

### Backend and UI

- Table `ids_alert_log`, partitioned by hour like `fw_traffic_log` (`core/partitions.py`), counted in
  the shared space limit; retention per module.
- Log view: **IDS** tab (time, severity, signature, category, src/dst, protocol, action
  alerted/dropped/blocked, interface; filters; CSV export); from an alert: *suppress this signature*,
  *for this source*, *block source now*, *open in trace*.
- Module page: mode, interfaces/pairs, sources and update state, rule browser with search and
  overrides, auto-block policy and the current blocked list (remove an element).
- Dashboard widget: alerts per hour by severity, top signatures, top sources.
- Events: Suricata started/stopped/failed, rules updated or update failed, IPS in bypass (Suricata
  down while fail-open), auto-block added.
- Permissions: `ids.view`, `ids.manage` (mode, sources, policy), `ids.rules` (overrides),
  `ids.block` (manual blocks and removal).
- Backup: configuration and overrides yes; alerts no (logs, like the other logs); the commercial code
  sealed like other secrets.

## Blocks

1. Shared prerequisites (queue action, inspection hook point, dynamic sets, mark bit, flowtable
   exception) — see [README](README.md#shared-prerequisites).
2. Module skeleton, `ids_apply` in IDS mode (AF_PACKET), `suricata -T`, start/stop, status.
3. Rule sources and `ids_rules_update`, overrides, rule browser.
4. Alerts: `eve.json` reader, `ids_read`, partitioned table, IDS tab, dashboard widget, events.
5. IPS mode: NFQUEUE, fail-open/closed, bypass mark with the flowtable, drop rules.
6. Auto-block with allow-list, manual blocks, documentation and manual test procedure.

## Tests

- Unit: configuration rendering, override files, eve parsing, auto-block decisions.
- e2e in CI: IDS on a veth pair with a test signature (`alert http … content:"madmin-ids-test"`),
  IPS dropping the same request; fail-open: kill Suricata, traffic flows; fail-closed: it stops.
- Throughput check on a test VM (manual, `docs/test-ids.md`): iperf with and without IPS, with and
  without the bypass mark, CPU per worker; numbers recorded in the procedure.

## Open decisions

- Licensed or free module?
- Default for IPS failure: fail-open (availability) or fail-closed (security)? Recommendation:
  fail-open, with a red banner while Suricata is down.
- Rule set default: ET Open full, or a curated subset to fit small VMs?
- Should IDS also be offered on WireGuard/OpenVPN interfaces (decrypted traffic) in v1?
