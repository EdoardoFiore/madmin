# High availability (active/passive pair)

## Goal

Two MADMIN machines act as one gateway. When the active one fails (machine, network, MADMIN), the
passive one takes over within seconds:

- the virtual addresses (VIPs) of the WANs and LANs move to it;
- established connections survive (NAT included), thanks to session sync;
- VPN servers, DHCP, DNS and the reverse proxy keep working with the same configuration and keys;
- the configuration is made once, on the primary, and copied to the secondary.

Not in scope: active/active, more than two nodes, stretched clusters over a WAN, automatic fencing
through cloud APIs (a hook is designed, providers come later), IPv6.

## Today

- One machine, one PostgreSQL, one madmind; README: "One MADMIN per machine, without high
  availability".
- Configuration as numbered, immutable commits (`core/versions`, `core/firewall/commit.py`); a
  backup restore is a commit of the imported state.
- Secrets sealed with a per-machine madmind key; `secret_export_key` / `secret_reseal` already move
  them to another machine for a restore. 2FA, SMTP and backup passwords are encrypted with
  `SECRET_KEY` of `madmin.env`.
- madmind keeps the last applied state of every subsystem and applies it again at start; it reads
  conntrack (`ct.rs`, `ctlog.rs`) and has no IP socket.
- Kea runs with `libdhcp_lease_cmds.so`; DNS, WireGuard, IPsec, OpenVPN, the reverse proxy each have
  their own `*_apply`.

## Design

### Topology and roles

- **Primary** and **secondary**, fixed roles for the configuration. **Active** and **passive**,
  changing roles for the traffic (VRRP). After a failover the secondary is active but the primary
  stays the place where configuration is made; while the primary is down the secondary's panel is
  read only, with an explicit "promote to primary" for a long outage (pfSense-style).
- A **sync link**: a dedicated interface (or VLAN) between the two, carrying VRRP, conntrackd and
  configuration sync. Recommended mandatory in v1.
- Every HA interface has a **node address** on each machine and a shared **VIP**; gateways of the LANs
  and the WANs' public addresses are VIPs. On a single public address per WAN (common with small
  providers) the WAN VIP is the only public address and node addresses are private: documented as a
  supported layout.

### Pairing

`Settings → High availability → Pair`: the primary creates a one-time token; on the secondary (fresh
install) the token pairs the two over the sync link with mutual TLS (as the manager's enrollment).
Pairing transfers, once, what must be identical:

- `SECRET_KEY` (2FA, SMTP, backup passwords) — the secondary's own is replaced;
- madmind's secrets key (`secret_export_key` → import on the secondary), so sealed blobs open on both
  and WireGuard/IPsec/OpenVPN keys are the same;
- the release keys trust and the channel, so updates behave the same.

The manager sees the pair as two instances linked by a cluster id; licenses cover the pair.

### Configuration sync

- Each **confirmed** commit on the primary (never a change on trial) is exported as a typed state
  archive — the same content as a backup — and pushed to the secondary, which imports it as a commit
  ("sync from primary #n"), going through the same validation as a restore. Logs, events, audit,
  sessions are per node and are not synced.
- **Node-specific values** stay out of the sync: interface node addresses, hostname, the sync link,
  the HA priority. They live in a per-node table; the shared configuration refers to interfaces by
  name and to VIPs.
- Each node applies the configuration to its own madmind; on the passive node services that must run
  on one node only are **staged** (files written, unit stopped) — see the table below.
- A sync that fails is shown on both panels (banner, event) and retried; the panel shows the last
  version synced and the difference.

### VRRP and session sync (madmind)

- **keepalived**, managed by madmind (`ha_apply`, typed: instances per interface, VRIDs, VIPs,
  priorities, `nopreempt`, unicast peers over the sync link, authentication). madmind writes
  `keepalived.conf` (new `ReadWritePaths`), validates it (`keepalived -t`), drives the unit.
  **No notify scripts**: keepalived's `notify_fifo` reports state changes to a FIFO madmind reads, so
  madmind is the one that reacts (and the rule "no command from configuration" holds).
- **Tracking**: an instance goes to FAULT when its interface is down or the node's health fails
  (MADMIN health, madmind health, optionally a WAN monitor of [multi-WAN](multi-wan.md)); one VRRP
  *sync group* moves all VIPs together, so LANs and WANs never split between the nodes.
- **conntrackd** (FTFW mode over the sync link), configured by madmind. On MASTER: commit the
  external cache into the kernel (`conntrackd -c`) and request a resync; on BACKUP: flush the
  internal cache. Expectation entries (FTP, SIP helpers) synced too if helpers are used.
- Flowtable: offloaded flows still have their conntrack entries, which conntrackd syncs; after the
  failover the flows are offloaded again on the new node at their next packet (to verify on 26.04).
- Firewall: VRRP (protocol 112) and conntrackd (UDP, configurable port) accepted on the sync link
  only, generated by the core when HA is on, like the panel's anti-lockout.

### Services per node

| Service | Active | Passive | On failover |
|---|---|---|---|
| Firewall, NAT | loaded | loaded (same ruleset, SNAT to VIPs) | nothing: sessions already synced |
| WireGuard | up | up (same keys, no VIP: no traffic) | peers' next packet reaches the new node; handshake within seconds |
| OpenVPN servers | running, bound to the VIP | staged | started; clients reconnect (`ping-restart`) |
| IPsec | connections loaded and initiated | loaded, not initiated | initiated; DPD on the peer; minutes in the worst case (strongSwan's HA plugin not in v1) |
| DHCP (Kea) | Kea HA `hot-standby` with `libdhcp_ha.so`, lease updates over the sync link | standby | Kea's own takeover |
| DNS (BIND) | running | running | nothing (VIP moves) |
| Reverse proxy | running | running; certificates synced as module files | nothing; certbot renews only on the primary |
| Scheduled jobs (cron) | on the active only | disabled | enabled by madmind on MASTER |
| Manager agent, updates | both nodes report; update orchestration per pair | | |

### Updates

Rolling, driven from the primary's panel (or by the manager): update the passive node → health
check → planned failover → update the other node → optional fail back. A pair never runs two
versions longer than the update itself; the configuration sync refuses to push between different
schema versions.

### UI

- *Settings → High availability*: pairing, state of both nodes (role, VRRP state per instance,
  conntrackd stats, last configuration sync), planned failover, maintenance mode (node keeps its
  backup state and is ignored by tracking), "promote to primary".
- Network interfaces: node address and VIP per HA interface.
- Banner on the secondary: "configuration managed by <primary>", and on both while the peer is
  unreachable or the sync is behind.
- Events: state changes, failover with reason, sync failures, split brain detected.

### Split brain

Both nodes MASTER happens when the sync link fails but the nodes are alive. Mitigations: VRRP over the
sync link *and* a second path (unicast over a LAN), `nopreempt`, an event and a red banner when both
see themselves as master (each node sees the other's VRRP adverts on the LAN). On VMs, a fencing hook
(provider API to move the VIP or stop the peer) is designed in `ha_apply` but implemented later.

### Clouds and hypervisors

VIPs need gratuitous ARP to be accepted and MAC/IP anti-spoofing to allow the VIP on the port. Many
public clouds block multicast and do not move IPs on gratuitous ARP: there, unicast VRRP plus the
provider's API (the fencing hook) is needed. The first target is hypervisors under the customer's or
our control (VMware, Proxmox, KVM with port security off), documented with a check list.

## Blocks

1. Data model: per-node values vs shared configuration; interface VIPs; no behaviour change.
2. Pairing (token, mTLS over the sync link, transfer of `SECRET_KEY` and madmind's key).
3. Configuration sync of confirmed commits, read-only secondary, sync state in the UI.
4. madmind `ha_apply`: keepalived with `notify_fifo`, VIPs, tracking, firewall rules for the sync link.
5. conntrackd: session sync and the MASTER/BACKUP transitions.
6. Services per node (staged/started), cron on the active only, events.
7. Kea HA.
8. Rolling updates and planned failover; manager awareness of pairs.
9. Documentation, manual test procedure (`docs/test-ha.md`: pull the power of the active during a
   download, a VPN session and a DHCP renewal), split-brain checks.

## Tests

- Unit: state machine of the transitions, rendering of keepalived/conntrackd/Kea HA configuration,
  per-node filtering of the synced state.
- e2e in CI: two MADMINs in containers or VMs of the CI with a sync veth; VIP moves when the active's
  madmin is stopped; a long TCP connection through NAT survives.
- Manual on two VMs (procedure above), with numbers: failover time, connections lost.

## Open decisions

- Configuration only on the primary (recommended) or on whichever node is active?
- Is the sync link mandatory in v1? Recommendation: yes.
- OpenVPN/IPsec on both nodes with the VIP (faster failover, more complex) or started on failover
  (simpler, slower)? Recommendation: started on failover in v1.
- Licensing of HA (feature of the pair) and how the manager shows and updates a pair.
