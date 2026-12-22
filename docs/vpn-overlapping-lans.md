# VPN with overlapping remote LANs

MADMIN does not check whether the same remote network is declared on several VPNs. The configuration
is accepted without warnings, but only one VPN really carries the traffic. This page explains which
one, how to notice and how to fix it.

## Which VPN wins

On the same machine, for a destination in the remote LAN:

1. **IPsec** (strongSwan): if a Child SA covers the pair local LAN ↔ remote LAN, the kernel policy
   (`ip xfrm policy`) encrypts the packet before any route. The WireGuard and OpenVPN routes are
   ignored.
2. **Most specific route**: among routes, the longest prefix wins (`/25` beats `/24`), whatever the
   VPN.
3. **With the same prefix, the lowest metric**:
   - WireGuard: metric 0 (`proto 77`, installed by madmind);
   - OpenVPN: metric 100 or more (`proto boot`, installed by OpenVPN).

   With WireGuard and OpenVPN on the same remote LAN, traffic therefore goes through WireGuard.

**Within one WireGuard instance** two clients with the same remote LAN (`remote_lans`) cannot coexist:
WireGuard assigns a network to one peer only. The last client applied takes it and the first loses the
traffic, without errors. OpenVPN behaves the same with the `iroute`s of two clients of the same
instance.

A real example (lab of 2026-12-13, MADMIN B with IPsec, a WireGuard server and an OpenVPN server, all
towards A's LAN 192.168.103.0/24):

```
# ip route show 192.168.103.0/24
192.168.103.0/24 dev wg_lab-wg proto 77 scope link
192.168.103.0/24 via 10.181.0.3 dev tun96 proto boot metric 100
192.168.103.0/24 via 10.181.0.2 dev tun96 proto boot metric 200
# ip xfrm policy | grep -A1 "dst 192.168.103.0/24"
src 192.168.105.0/24 dst 192.168.103.0/24
        dir out priority 375423
```

Here traffic goes through IPsec. If the IPsec tunnel stops, it goes through WireGuard and then
OpenVPN, but only if the other side makes the same choice (see below).

## Why it is a problem

- **Asymmetric paths.** If A sends through IPsec and B answers through WireGuard (because on B the
  IPsec tunnel is down, or the Child SA covers different networks), replies arrive on an interface
  other than the one used to send. The firewall (connection state, per-interface filters) drops them.
  Symptom: ping works in one direction and TCP connections hang.
- **Wrong firewall rules.** Rules per Child SA or per VPN instance apply only to the tunnel that really
  carries the traffic. A rule written on the other VPN has no effect.
- **A failover that seems to be there but is not.** A second VPN on the same LAN is not a managed
  failover: it depends on the order of the routes and on the state of both machines.

## Checking

On the MADMIN machine (SSH, port 22123):

```bash
# where traffic towards a host of the remote LAN leaves from
ip route get 192.168.103.10
# does IPsec have a policy for that pair of networks?
ip xfrm policy | grep -B1 -A1 "dst 192.168.103.0/24"
swanctl --list-sas | grep -E "INSTALLED|ESTABLISHED"
# networks assigned to the WireGuard peers
wg show all allowed-ips | grep 192.168.103.
# routes of every VPN for that network
ip route show 192.168.103.0/24
```

Repeat on the other machine with the local LAN. Both sides must use **the same VPN** in both
directions.

From the panel, for every remote LAN look in:
- IPsec, Child SA: *remote networks*;
- WireGuard, client in site-to-site mode: *remote LANs*, or the imported profile: *AllowedIPs*;
- OpenVPN, client: *remote LANs*, or the imported profile: routes.

## Fixing

1. **One remote LAN, one VPN.** Choose the tunnel that must carry it and remove the network from the
   others (Child SA, `remote_lans`, AllowedIPs of the client profiles). Do the same on the other side.
2. **Two sites with the same network** (for example 192.168.1.0/24 on both sides): MADMIN has no
   bidirectional 1:1 NAT designed for this case. Renumber one of the two LANs.
3. **Several WireGuard or OpenVPN clients with the same remote LAN** on the same instance: leave it to
   one client only.
4. **Need redundancy?** Automatic switching from one VPN to another is not handled. Rely on one tunnel
   and its automatic reconnection (IPsec: DPD and MADMIN's periodic check), not on two different VPNs
   for the same network.
5. After the change, repeat the checks of [Checking](#checking) on both sides and try a TCP connection
   in both directions, not just a ping.

## Note: starting from both sides (IPsec)

If both sides start the same IPsec tunnel, `swanctl --list-sas` may show two IKE SAs, each with its
Child SA (same `reqid`). In the lab traffic flowed normally. It is not an overlap of LANs. To have a
single pair of SAs, start the tunnel from one side only.
