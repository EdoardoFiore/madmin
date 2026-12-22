# VPN test between two MADMIN machines

A manual test, on test VMs, of what the e2e tests in CI cannot show: two real MADMINs, a real kernel
and real NAT between them, a real reboot. Repeat it after a change to the VPN modules, to the start of
services or to madmind. Run for 2.53.0 between two Ubuntu 26.04 VMs (A = .103, B = .105).

Automated tests stay in GitHub Actions only. Here only the test VMs are used.

## Topology

- A and B on the same management /24 (their WANs). To reach them over SSH after the installation:
  [SSH access through the API](ssh-access-api.md).
- Each VM has a **fake LAN** in a namespace `lan`: veth `lab0` 192.168.<n>.1/24 on the MADMIN side ↔
  `eth0` 192.168.<n>.10 in the namespace, with default via .1. An HTTP server in the namespace answers
  with the client address it sees: this tells "without NAT" (original address) from "with NAT"
  (MADMIN's address).
- A **road-warrior** client runs in a namespace `rw` on A, behind A's NAT (veth 10.79.0.0/24, default
  via A).

Fake LAN (`labnet.sh <n>`, to run again after every reboot, it is not persistent):

```bash
#!/bin/bash
# labnet.sh <octet>: namespace "lan" behind lab0 (192.168.<octet>.1/24), echo server on .10:18080
set -e
O=$1
ip netns del lan 2>/dev/null || true; ip link del lab0 2>/dev/null || true
ip netns add lan
ip link add lab0 type veth peer name eth0 netns lan
ip addr add 192.168.$O.1/24 dev lab0; ip link set lab0 up
ip -n lan addr add 192.168.$O.10/24 dev eth0; ip -n lan link set eth0 up; ip -n lan link set lo up
ip -n lan route add default via 192.168.$O.1
cat > /root/echo.py <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = self.client_address[0].encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PY
setsid ip netns exec lan python3 /root/echo.py 192.168.$O.10 18080 < /dev/null > /dev/null 2>&1 &
sleep 1; ip netns exec lan curl -s --max-time 3 http://192.168.$O.10:18080/; echo
```

Road-warrior WireGuard client in the namespace `rw` (`rwsetup.sh <profile.conf>`). The keys go under
`/etc/wireguard`, because AppArmor does not let `wg` read other directories:

```bash
#!/bin/bash
set -e
P=$1
get() { sed -n "s/^$1 *= *//p" "$P" | head -1; }
ip netns del rw 2>/dev/null || true; ip link del rwh 2>/dev/null || true
ip netns add rw; ip link add rwh type veth peer name eth0 netns rw
ip addr add 10.79.0.1/24 dev rwh; ip link set rwh up
ip -n rw addr add 10.79.0.2/24 dev eth0; ip -n rw link set eth0 up; ip -n rw link set lo up
ip -n rw route add default via 10.79.0.1
umask 077; get PrivateKey > /etc/wireguard/rw.key; get PresharedKey > /etc/wireguard/rw.psk
ip -n rw link add wgrw type wireguard
ip netns exec rw wg set wgrw private-key /etc/wireguard/rw.key peer "$(get PublicKey)" preshared-key /etc/wireguard/rw.psk \
   endpoint "$(get Endpoint)" allowed-ips "$(get AllowedIPs | tr -d ' ')" persistent-keepalive 5
ip -n rw addr add "$(get Address)" dev wgrw; ip -n rw link set wgrw up
for n in $(get AllowedIPs | tr ',' ' '); do ip -n rw route add "$n" dev wgrw; done
sleep 3; ip netns exec rw wg show wgrw | grep -E "handshake|transfer"
```

The check at every step: `ip netns exec lan curl -s http://192.168.<other>.10:18080/` (or from `rw`)
prints the address the other LAN sees.

## Steps and expected results

1. **IPsec site to site.** Tunnel on A and on B, Child SA LAN-A ↔ LAN-B. Start both. Right after the
   start, `swanctl --list-sas` shows ESTABLISHED and INSTALLED, without waiting for traffic. From
   LAN-A, LAN-B sees 192.168.A.10, and the other way round.
2. **Post-quantum IPsec.** On both sides IKE `aes256-sha256-x25519-ke1_mlkem768` and ESP
   `aes256gcm16-x25519-ke1_mlkem768`. `swanctl --list-sas` shows `CURVE_25519/KE1_ML_KEM_768` on the
   IKE line. On the ESP line it appears after a rekey (`swanctl --rekey --child <name>`): the first
   Child SA is born without a key exchange of its own. Starting one side while the other is stopped
   gives "No matching proposal ... or the tunnel is not enabled on the peer". This is expected.
3. **WireGuard road warrior.** Server on B (split, route LAN-B), then `PATCH /instances/{id}` with
   `endpoint` = B's address. Without this step the profile carries the detected public IP. Client
   profile in `rw` on A.
   - LAN-B sees the client's VPN address.
   - With `nat_lan: true` it sees 192.168.B.1 within a few seconds.
   - Set back to `false`, the VPN address returns.
4. **WireGuard site to site.**
   - On B: `PATCH /site-to-site {enabled: true, lans: [LAN-B]}`, then a client with
     `remote_lans: [LAN-A]`.
   - Profile imported on A: `/instances/import`, `client_lan_interfaces: ["lab0"]`, split.
   - The two LANs see each other with their own addresses.
5. **OpenVPN**, as 3 and 4: `openvpn --config` in `rw` and import on A. The log shows
   `key agreement: X25519MLKEM768`.
6. **Reboot of B.** These come back by themselves:
   - madmin, madmind and strongSwan, with the tunnel up again;
   - the WireGuard and OpenVPN servers.

   A's clients reconnect within the `ping-restart`, 120 s for OpenVPN. The fake LANs must be created
   again with `labnet.sh`.
7. **Overlapping LANs.** If in the test the same remote LAN ends up on several VPNs, see
   [VPN with overlapping remote LANs](vpn-overlapping-lans.md).

## Cleanup

Stop and delete the test tunnels and instances from the panel, then
`ip netns del lan; ip netns del rw; ip link del lab0`. If a client in client mode applied DNS to the
tunnel link, `resolvectl status` is clean again once the interface is gone.
