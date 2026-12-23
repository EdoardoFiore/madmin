# MADMIN roadmap after GA

Plans for the features that come after the MADMIN 2 GA (phases T-4 of
[architecture.md](../madmin2/architecture.md#phases)). Each plan is a design to be reviewed before
the work starts: decisions still open are listed at the end of each one.

| Plan | What | Size | Depends on |
|---|---|---|---|
| [OpenVPN user authentication](openvpn-user-auth.md) | Local username/password for OpenVPN clients, on top of the certificate. **Done** (2.57.0, TOTP in 2.59.0) | S-M (2-3 blocks) | Block 1 of identity providers (core accounts) |
| [Identity providers](identity-providers.md) | Active Directory for OpenVPN, panel and reverse proxy; accounts and access profiles in the core, shown in *Users*. **OpenVPN and panel done in 2.57.0, access profiles for OpenVPN in 2.58.0**; panel permissions by group, reverse proxy, self-service and a DC at a remote site to do | L-XL (6 blocks, useful from the 3rd) | OpenVPN user authentication (developed together) |
| [Multi-WAN](multi-wan.md) | Several WANs, gateway health checks, failover and load balancing, policy routing per firewall rule | L (5-6 blocks) | [Shared prerequisites](#shared-prerequisites) |
| [Suricata IDS/IPS](suricata-ids-ips.md) | `suricata` module: IDS on interfaces, inline IPS through NFQUEUE, alerts in the Log view, automatic blocking | L (5-6 blocks) | [Shared prerequisites](#shared-prerequisites) |
| [High availability](high-availability.md) | Active/passive pair: VRRP (keepalived), session sync (conntrackd), configuration sync, DHCP HA | XL (7-9 blocks) | Multi-WAN recommended first |

Postponed: [Microsoft Entra ID](entra-id.md) (Azure), a second provider on top of identity providers. The
design is kept, the work is not scheduled.

## Suggested order

1. **OpenVPN user authentication** with blocks 1-3 of **Identity providers** (core accounts, AD, OpenVPN
   with AD): what customers ask for most in remote access. The other identity blocks (panel,
   reverse proxy) do not touch the firewall and can go in parallel with the points below.
2. **Shared prerequisites**, then **Multi-WAN**: it changes the core assumption "the WAN is the
   interface of the default route", which HA, Suricata and every module read.
3. **Suricata IDS/IPS**: a module, but it needs the new IR features; a natural candidate for a
   licensed module (`"license": {"feature": "ids"}` in the manifest, [licenses](../../backend/core/manager/licenses.py)).
4. **High availability**: the largest change; it builds on the WAN model of multi-WAN (VIPs per WAN)
   and on the configuration commit model.

Every block follows the usual rule: bump, CHANGELOG entry, tag; tests in `tests/` (unit, api, e2e)
plus a manual procedure in `docs/` for what CI cannot show (two VMs, real failover, real traffic).

## Shared prerequisites

Multi-WAN, Suricata and HA all need the firewall IR to do things it does not do today. Doing them
once, before the features, avoids three different ways of doing the same thing.

1. **Registry of the `ct mark` / `meta mark` bits.** Today the traffic log uses `0x0000ffff`
   (`core/firewall/models.py`) and policy NAT `0x00ff0000` (`core/firewall/ir.py`, `commit.py`). The
   new users are:

   | Bits | Owner | Use |
   |---|---|---|
   | `0x0000ffff` | traffic log | `traffic_id` (unchanged) |
   | `0x00ff0000` | policy NAT | NAT choice (unchanged) |
   | `0x7f000000` | multi-WAN | id of the WAN / gateway chosen for the connection (1-127) |
   | `0x80000000` | Suricata | "inspection done, may bypass" (IPS bypass mark) |

   One module (`core/firewall/marks.py`) owns the masks; madmind checks that no two IR rules write
   overlapping masks for different owners. WireGuard's own fwmark for a full-tunnel default route
   (`wg.rs`) is a *packet* mark set by the kernel on the tunnel's encrypted packets: the multi-WAN
   rules must leave packets that already carry it alone.

2. **A `mangle` prerouting hook** (`type filter hook prerouting priority mangle`) and an **output
   hook** in the IR (`madmind-api::firewall::Hook`), today limited to input, forward, prerouting dnat,
   postrouting snat. Multi-WAN sets the routing mark before the routing decision; locally generated
   traffic (VPN servers, DNS forwarders, updates) needs the same in output.

3. **New actions and expressions** in `madmind-api::firewall::Action` and `madmind-nft`:
   `Queue { num, fanout, bypass }` (Suricata), `SetMark`/`RestoreMark` (`meta mark set ct mark`),
   `numgen`/`jhash` maps for weighted choice (multi-WAN load balancing), and **dynamic sets with
   timeout** (`flags dynamic,timeout`, elements added from the ruleset or by madmind: automatic blocks
   of Suricata, sticky choices).

4. **Partial updates without a full reload**: adding/removing elements of a named set or map
   (`nft add element`) from madmind, outside the commit model, as the FQDN/geo sets already are
   ("data operations", [architecture](../madmin2/architecture.md#configuration-model)). A WAN going
   down or an IP blocked by Suricata must not create a configuration version nor ask for confirmation.

5. **Flowtable rules**: the `flow add` rule at the top of forward (`madmind-nft`, `FLOWTABLE`) must
   learn two exceptions: connections queued to Suricata until they carry the bypass bit, and nothing
   else changes for multi-WAN (offload happens after the routing decision, so marked flows offload
   normally).

Each item comes with: schema in `madmind-api`, compiler support and tests in `madmind-nft`, the
evaluator (`eval.rs`, used by trace, sessions and shadow analysis) taught the new hooks and actions,
and the Python IR builder. The evaluator is the part most easily forgotten: a hook it does not know
makes the trace and the session verdicts wrong without any error.

Size: M (2 blocks), before multi-WAN.
