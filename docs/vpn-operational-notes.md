# VPN: operational notes

How the VPN modules behave in operation, as found in the tests between two machines (2.53.0,
[procedure](test-vpn-two-vms.md)) and in the security review of 2.56.0.

## IPsec (strongSwan)

- **Start.** Starts phase 1 (IKE) and right after every enabled Child SA. Before 2.53.0 it started
  only phase 1: the Child SAs waited for the first packet or the periodic check, up to about a minute.
- **"No matching proposal".** The IKE/ESP algorithms do not match the peer's, or the tunnel on the
  other side is stopped or disabled.
- **Stopped or disabled tunnel.** Since 2.56.0 it leaves no active rule in the firewall: traffic
  between the two networks no longer goes through FORWARD in clear.
- **Post-quantum (ML-KEM).** Proposals `aes256-sha256-x25519-ke1_mlkem768` (IKE) and
  `aes256gcm16-x25519-ke1_mlkem768` (ESP), the same on **both** sides. The defaults stay classical.
  The first Child SA is born without a key exchange of its own: `KE1_ML_KEM_768` appears on the ESP
  line of `swanctl --list-sas` from the first rekey.

## WireGuard

- **Endpoint.** It is not set when the instance is created through the API: without it, client
  profiles carry the detected public IP. Set it with `PATCH /instances/{id}` `{"endpoint": "host"}`
  (the UI does), then download the profiles.
- **NAT towards the LAN** (`nat_lan`). Applied and removed in a few seconds, without restarting the
  instance.

## OpenVPN

- **After a server restart** clients reconnect at their `ping-restart` (120 s, set by MADMIN
  servers), not at once.
- **Post-quantum control channel.** On Ubuntu 26.04 (OpenSSL 3.5) it negotiates X25519MLKEM768 by
  itself with clients that offer it (OpenVPN 2.6+ on OpenSSL 3.5). No setting is needed.
- `persist-key` in the profiles is ignored by OpenVPN 2.7 (a warning in the log). It stays for older
  clients.

## Firewall of WireGuard and OpenVPN servers

- **Connections towards the clients.** Since 2.56.0 only replies reach the clients by themselves. A
  new connection from the LAN to a client needs a rule.
- **Between OpenVPN clients.** Traffic follows the group rules and the instance's default policy, as
  traffic towards the LANs does.
- **Remote LANs of a client** (`remote_lans`). They open traffic in the firewall: adding a client
  that has them needs `wireguard.manage` or `openvpn.manage`, the `.clients` permission alone is not
  enough.

## MADMIN as a client (imported profile)

WireGuard and OpenVPN apply to the tunnel link the DNS servers of the profile or those pushed by the
server, with domain `~.`, as `wg-quick` does. MADMIN's own DNS lookups can therefore go through those
servers. On a site-to-site link this is usually unwanted:

- WireGuard: remove the `DNS =` line from the profile before importing it;
- OpenVPN: do not push DNS from the server (empty DNS list if the server is a MADMIN).

Check: `resolvectl status <interface>`.

## Overlapping remote LANs

The same remote LAN on several VPNs is accepted without warnings, but the traffic takes one path
only. See [VPN with overlapping remote LANs](vpn-overlapping-lans.md).
