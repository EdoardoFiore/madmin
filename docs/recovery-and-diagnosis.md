# Recovery and diagnosis

What to do when the panel does not answer, an update did not succeed or a service does not start. Run
the commands as root, over SSH (port 22123) or from the machine's console.

## First check

```bash
systemctl status madmin madmind nginx postgresql
curl -s --unix-socket /run/madmin/uvicorn.sock http://localhost/api/health; echo
journalctl -u madmin -u madmind -b -n 200 --no-pager
python3 /opt/madmin/updater/madmin-update status
```

The health check answers `warmup` for the first 5 minutes after MADMIN or madmind started, then `healthy`; 503 when
the database cannot be reached.

| Symptom | Where to start |
|---|---|
| The panel does not open but `madmin` is running | [Access lost](#access-lost-after-a-firewall-change) |
| The panel answers 502 | `madmin` is stopped: `journalctl -u madmin -e` |
| `madmin` keeps restarting after an update | [Going back to the previous version](#going-back-to-the-previous-version) |
| Traffic blocked after a reboot, panel included | [Firewall closed at boot](#firewall-closed-at-boot) |
| A service (VPN, DNS, DHCP, proxy) does not start | [A module does not start](#a-module-does-not-start) |

## Access lost after a firewall change

**Wait two minutes.** A change that affects access to the machine stays on trial for 120 seconds
(`FIREWALL_CONFIRM_TIMEOUT`): without a confirmation madmind puts the previous configuration back by
itself.

If the change was already confirmed, the console is needed. Loopback is always accepted, so the API
answers on `https://127.0.0.1:7443` even when everything is closed from outside:

- to add an access rule: [Opening SSH through the API](ssh-access-api.md);
- to go back to a previous version of the firewall, with the token `$T` obtained as on that page:

```bash
B=https://127.0.0.1:7443; H="Authorization: Bearer $T"
curl -sk -H "$H" $B/api/config/versions                         # list, with number and state
curl -sk -H "$H" -X POST $B/api/config/versions/<n>/restore
curl -sk -H "$H" -X POST $B/api/firewall/commit/confirm         # within 120 s
```

From loopback MADMIN does not check that the panel can be reached from outside: try it from another
computer **before** confirming.

## Going back to the previous version

An update that does not come back healthy within 5 minutes is undone by itself, and one interrupted by
a reboot is completed or undone at the next start. To go back by hand:

```bash
python3 /opt/madmin/updater/madmin-update rollback
```

> The rollback also puts back the database and the data as they were **before the update**: changes
> made afterwards are lost. The snapshot is kept for 7 days. `--keep-database` leaves the database as
> it is, but the previous version might not be able to read it.

If the instance is linked to a manager and MADMIN does not work, `madmin-rescue` reports it to the
manager every 5 minutes: from there a superuser can choose a reboot, a rollback or the installation of
a release.

## Firewall closed at boot

Before the network starts, `madmin-firewall-boot` loads the last confirmed configuration. If it is
missing or does not load, it blocks all inbound and forwarded traffic until MADMIN starts. This is
intended, and it leaves no fallback SSH access: the console is needed.

```bash
systemctl status madmin-firewall-boot
nft list table inet madmin | head -40
systemctl restart madmin                    # rebuilds the firewall from the database
nft -f /var/lib/madmind/firewall.nft        # if MADMIN does not start: last confirmed configuration
```

## A module does not start

The configuration is written by madmind, which reports why it was refused:

```bash
journalctl -u madmind -n 100 --no-pager
```

| Module | Service | Check |
|---|---|---|
| WireGuard | none, kernel interfaces | `wg show` |
| OpenVPN | `openvpn-server@<id>`, `openvpn-client@<id>` | `journalctl -u openvpn-server@<id>` |
| IPsec | `strongswan` | `swanctl --list-conns`, `swanctl --list-sas` |
| DNS | `named` | `dig @127.0.0.1 <name>` |
| DHCP | `kea-dhcp4-server` | `journalctl -u kea-dhcp4-server` |
| Reverse proxy | `nginx-revproxy` | `journalctl -u nginx-revproxy`, `/var/log/nginx-revproxy` |

Do not edit the files of these services by hand: madmind rewrites them at the first change from the
panel and at each of its starts.

## Ubuntu 26.04 behaviours found in the tests

- **`wg` reads only under `/etc/wireguard`.** Its AppArmor profile denies other directories: a key
  file in `/root` or `/tmp` gives a permission error even to root.
- **`kea-dhcp4 -t` cannot test a configuration outside `/etc/kea`**, again because of AppArmor. The
  check is done by the running Kea, at madmind's request.
- **`swanctl` accesses only `/etc/swanctl` and `/run/charon.vici`.** To use it with another socket, for
  example with a second test charon in a namespace: `aa-exec -p unconfined -- swanctl ...`.
- **Docker on the same machine blocks forwarded traffic.** It sets iptables' FORWARD policy to `DROP`,
  and a packet must pass every table: a MADMIN rule that allows it is not enough. A gateway should not
  run Docker.
- **`sshd -t` and `sshd -T` can fail with "Missing privilege separation directory".** With socket
  activation `/run/sshd` exists only after the first connection: `mkdir -p -m 0755 /run/sshd`.
- **Changing SSH's port needs a restart of the socket**, not of the service:
  `sshd -t && systemctl daemon-reload && systemctl restart ssh.socket`.
