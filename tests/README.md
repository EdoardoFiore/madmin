# Tests

Run only in GitHub Actions, never on a workstation or on the test server.

| Folder | What | Workflow |
|---|---|---|
| `unit/` | pure functions: validators, renderers, parsers, crypto | `ci.yml` |
| `api/` | the backend against a PostgreSQL service, every router with right/wrong permissions | `ci.yml` |
| `frontend/` | Playwright on the SPA of an installed MADMIN (after `e2e/`): every menu route without errors or CSP violations, firewall editor flows | `e2e.yml` |
| `e2e/` | `setup-madmin.sh` on a clean Ubuntu 26.04 runner: units, auth, every GET route, firewall apply, every module activated, restarts; real tunnels: WireGuard and OpenVPN clients in a namespace (with and without NAT towards the LAN), IPsec site to site with a second charon as peer (classic and hybrid ML-KEM proposals). Next: traffic in netns, update/rollback, restore | `e2e.yml` |
| `fuzz/` | cargo-fuzz on madmind's API and schema | `ci.yml` (short), scheduled (long) |

Every security fix gets a regression test here.

`e2e/` and `frontend/` need a running install: `MADMIN_URL`, `MADMIN_E2E_USER`, `MADMIN_E2E_PASSWORD` (see `e2e.yml`), DEBUG on for `/api/openapi.json`, passwordless sudo.

## Reboot smoke test (by hand, on a test VM)

What CI cannot do: a real reboot. Run it after a change to startup order, madmind's restore or a module's `on_startup`.

1. DNS running with one master zone and the listener on one LAN interface and one WireGuard interface; one WireGuard server instance enabled, a second one disabled.
2. `reboot`.
3. After boot, without opening the panel:
   - `systemctl is-active named madmind madmin` → all `active`;
   - `wg show interfaces` → only the enabled instance;
   - `grep listen-on /etc/bind/named.conf.options` → 127.0.0.1, the LAN address and the tunnel address (within 15 s of the tunnel coming up), never `any` unless "all interfaces" is chosen;
   - `dig @<LAN address> <record of the zone>` answers; `nft list chain inet madmin mod_dns_input` opens port 53 only on the chosen interfaces.
4. Stop DNS from the panel, reboot again: `named` stays inactive, port 53 closed.

## Two-VM VPN check (by hand, on test VMs)

What the namespaces of `e2e/` cannot show: two MADMIN machines, real kernels and NAT between them, a real reboot. Done for 2.53.0 between two 26.04 VMs on the same /24 (A and B). Each VM gets a LAN in a namespace: `ip netns add lan`, veth `lab0` 192.168.<n>.1/24 ↔ `eth0` 192.168.<n>.10 in `lan`, default route via .1, and an HTTP server there that answers with the client address it sees (so "no NAT" and "NAT" are visible). A road-warrior client runs in a namespace `rw` behind A's own NAT (veth 10.79.0.0/24, default via A).

1. IPsec: tunnel on both, Child SA LAN-A ↔ LAN-B. Start both, both ESTABLISHED/INSTALLED right after the start; `curl` LAN-A → LAN-B sees 192.168.A.10 and back. Then both with `aes256-sha256-x25519-ke1_mlkem768` (IKE) and `aes256gcm16-x25519-ke1_mlkem768` (ESP): `swanctl --list-sas` shows `CURVE_25519/KE1_ML_KEM_768` on both lines. Starting one side while the other is stopped fails with "No matching proposal ... or the tunnel is not enabled on the peer": expected.
2. WireGuard server on B (split, route LAN-B), `PATCH endpoint` to B's address, client profile into `rw` on A (`wg set`, keys under `/etc/wireguard`: AppArmor). LAN-B sees the VPN address; `nat_lan: true` → sees 192.168.B.1 within seconds; off again → the VPN address.
3. WireGuard site to site: B `PATCH /site-to-site {enabled, lans: [LAN-B]}`, client with `remote_lans: [LAN-A]`, profile imported on A (`/instances/import`, `client_lan_interfaces: ["lab0"]`, split). Both LANs see each other's own addresses.
4. OpenVPN: the same as 2 and 3 (`openvpn --config` in `rw`; import on A). The log shows `key agreement: X25519MLKEM768`.
5. Reboot B: MADMIN, madmind, strongSwan (tunnel up again), WireGuard and OpenVPN servers back without action; A's clients reconnect within `ping-restart` (120 s).

Two VPNs on the same server announcing the same remote LAN (here WireGuard and OpenVPN for LAN-A, plus IPsec) is accepted without a warning: the IPsec policy wins, then the route with the lower metric. Avoid it in real configurations.
