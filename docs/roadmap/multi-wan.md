# Multi-WAN

## Goal

A MADMIN with two or more internet uplinks:

- **failover**: traffic leaves through the best working WAN and moves when it fails;
- **load balancing**: new connections spread over several WANs by weight, sticky per source when
  needed;
- **policy routing**: a firewall policy chooses the WAN or the gateway group for its traffic (e.g.
  VoIP on the fibre, guests on the LTE backup), like FortiGate SD-WAN rules or pfSense gateway groups;
- **correct replies**: a connection that came in on WAN2 (port forward, VPN server, panel) answers on
  WAN2.

Not in scope for v1: dynamic routing (BGP/OSPF with FRR, listed after GA), IPv6 (MADMIN blocks it),
SLA measurement per application, bandwidth shaping.

## Today: one WAN everywhere

"The WAN" is the interface of the default route (`get_default_interface()`,
`core/network/utils.py`, `ip route show default`). It is read in 28 places, among them:

| Where | Use of the WAN |
|---|---|
| `core/firewall/defaults.py`, `orchestrator.py`, `router.py` | default rules, NAT turned on by itself when the outbound interface is the WAN, port forward default |
| `core/firewall/ir_vpn.py`, `hooks/firewall_ir.py` and `sync.py` of WireGuard and OpenVPN | MASQUERADE of VPN clients only towards the WAN |
| `core/network/router.py` (`default_route` marker), `frontend/.../network.js` | WAN label, `--protect-wan` |
| `core/migrations/0006_wan_protection_interface.py` | protected WAN by stored name |
| `modules/dhcp/router.py` and views | WAN left out of DHCP subnets |
| `core/provisioning/service.py` | managed LAN |
| `modules/openvpn/service.py` | public IP of the endpoint |

The kernel side has one main routing table with one default route; netplan writes the interfaces
(`network.rs`, `99-madmin-<if>.yaml`). WireGuard already installs routes and rules of its own for a
full-tunnel client (`wg.rs`: own table and fwmark, fixed rule priorities).

## Design

### Model

- **WAN** (`core/network`, new table `wan_link`): interface, gateway (static, or *dynamic* from
  DHCP/PPP), weight, monitor targets (1-3 IPs, default the gateway then a public anycast),
  thresholds (loss %, latency ms, consecutive failures), `routing_table` (allocated, 100 + id) and
  `mark_id` (1-127, the multi-WAN bits of the [mark registry](README.md#shared-prerequisites)).
- **Gateway group**: ordered tiers of WANs. Tier 1 is used while at least one member is up; members
  of a tier share traffic by weight. One group is the **default** (replaces "the default route").
- **Firewall policy**: a new optional field `gateway_group` on forward policies (Standard view: "Route
  through"). Empty = default group.
- `wan_interfaces()` / `primary_wan()` in `core/network/wan.py` replace `get_default_interface()` in
  the 28 call sites: "is this a WAN" becomes membership in `wan_link`, "the WAN" becomes "the WANs".
  With one WAN configured nothing changes: the migration creates `wan_link` from the current default
  route (fresh installs: the installer does).

### Kernel plumbing (madmind)

- Per WAN: a routing table with its default route via its gateway, and two `ip rule`s:
  `fwmark <mark_id>/0x7f000000 lookup <table>` and `from <WAN address> lookup <table>` (replies of
  locally bound services, VPN servers on a WAN address). Fixed priorities in a range of their own,
  below WireGuard's.
- The **main** table keeps one default route: the best WAN of the default group, for traffic without
  a mark (the machine's own traffic, before the output hook exists).
- New madmind call `wan_apply` (typed: interfaces, gateways, tables, marks, groups, monitor settings),
  state in `/var/lib/madmind/wan.json`, applied again at start like the other subsystems. Dynamic
  gateways are read from systemd-networkd's leases (to verify on 26.04: netplan's
  `dhcp4-overrides: use-routes: false` plus madmind installing the routes, or networkd
  `RouteTable=`; netplan files stay written by `network.rs`).

### Firewall (needs the shared prerequisites)

In the new `mangle` prerouting hook (and output):

```
ct mark & 0x7f000000 != 0  meta mark set ct mark & 0x7f000000   # existing connection: same WAN
iifname @wans  ct state new  ct mark set (ct mark & ~0x7f000000) | <mark of iif>   # came in on a WAN: reply there
ct state new  <policy match>  meta mark set <group choice>  ct mark set ...        # outbound: chosen WAN
```

- *Group choice*: a verdict map from the group's **current** state: one WAN (failover) or
  `numgen random mod N map {…}` / `jhash ip saddr mod N` (sticky by source) for load balancing.
  These maps are the data the monitor changes (partial update, no new configuration version).
- NAT: MASQUERADE per outbound interface already follows the WAN the packet leaves from; the rules
  that today say "towards the WAN" become "towards any WAN" (`oifname @wans`). A policy with an
  explicit outgoing IP/IP pool keeps it only when it leaves through that IP's interface (the UI
  warns).
- Port forwards: on any WAN by default (or a chosen one); replies follow the inbound mark.
- Flowtable: offload happens after the routing decision; marked flows offload normally.
- The evaluator (`eval.rs`): the trace shows which WAN a connection would use and why (group, tier,
  state); session verdicts include the WAN.

### Health monitor

madmind has no IP sockets (`RestrictAddressFamilies=AF_UNIX AF_NETLINK`, no `CAP_NET_RAW`), and it
should stay so. The probes run in a **long-lived transient unit** started by madmind
(`madmin-wanprobe`, the same binary with `madmind wan-probe`, `AF_INET` + `CAP_NET_RAW` only there,
`SO_BINDTODEVICE` per WAN), which writes one JSON line per measurement on stdout read by madmind.
madmind owns the decision:

- per WAN: loss and latency over a sliding window, hysteresis (down after N failures, up after M
  successes), states `up` / `degraded` / `down`;
- on change: update the group maps and the main default route, **close the connections marked with a
  dead WAN** (their NAT address is gone: they would hang) through the existing conntrack code
  (`ct.rs`, filter by mark), log an event (`events.rs`), and report the state in `wan_status`.

### UI

- *Network → WAN*: WAN list with live state (latency, loss, up/down since), gateway groups (tiers,
  weights), monitor settings, manual "take out of service".
- Firewall policy editor: "Route through" (gateway group).
- Dashboard widget: per-WAN state and traffic.
- Events: WAN down/up, failover, group with no member up.

### Effects on the rest

- **VPN servers**: listen on all addresses; replies use the `from <WAN address>` rules. The client
  profile's endpoint: a list of `remote` lines (OpenVPN) or a DNS name with several A records; for
  WireGuard one endpoint per profile (document it).
- **IPsec**: a tunnel is bound to one local address. v1: the tunnel's local WAN is chosen in the
  tunnel; failover of tunnels (a second tunnel on WAN2 brought up when WAN1 is down) is phase 2.
- **DNS forwarders, updates, the manager agent**: machine traffic follows the main default route,
  i.e. the best WAN.
- **`--protect-wan`**: protects every WAN.
- **Manager**: inventory and stats report the WANs.

## Blocks

1. `wan_link` model, `core/network/wan.py`, the 28 call sites moved, migration from the single WAN.
   No behaviour change with one WAN (the riskiest refactor: all the tests must stay green).
2. madmind `wan_apply`: tables, rules, main default route; failover between WANs by hand.
3. Probe unit, monitor, automatic failover, connections of a dead WAN closed, events.
4. Mangle rules: inbound replies on their WAN, gateway groups, load balancing.
5. Policy routing per firewall policy, trace/sessions/shadow aware of the WAN.
6. UI polish, dashboard, documentation, manual test procedure.

## Tests

- Unit: mark/table allocation, group maps, monitor state machine (Rust, with synthetic samples).
- e2e in CI: two veth "WANs" in namespaces with their own gateways and NAT; kill one, check that new
  connections leave through the other and that a port forward on WAN2 answers on WAN2.
- Manual (`docs/test-multi-wan.md`): two real uplinks on test VMs, failover under a running download,
  VPN client reconnecting.

## Open decisions

- PPPoE WANs (dynamic gateway and interface): in v1 or later?
- Load balancing default: per connection (`numgen`) or sticky per source (`jhash`)? Recommendation:
  sticky per source, it breaks fewer sites with IP-bound sessions.
- Should a failover also move established connections that still work on a "degraded" WAN?
  Recommendation: no, only those of a WAN that is `down`.
