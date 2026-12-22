# Reboot test

A manual test, on a test VM, of a real reboot: CI cannot do it. Repeat it after a change to the boot
order, to the madmind restore or to an `on_startup` hook.

## Preparation

- DNS running, with a master zone, listening on a LAN interface and on a WireGuard one.
- Two WireGuard server instances: one enabled, one disabled.
- The SSH port open from the management network ([how](ssh-access-api.md)), with the change
  **confirmed**: a change still on trial is lost at the reboot.

## Steps

1. `reboot`.
2. Without opening the panel, check:

   | Command | Expected result |
   |---|---|
   | `systemctl is-active named madmind madmin` | all `active` |
   | `systemctl --failed` | no MADMIN unit |
   | `wg show interfaces` | only the enabled instance |
   | `grep listen-on /etc/bind/named.conf.options` | 127.0.0.1, the LAN address and the tunnel's (within 15 s of the tunnel coming up). Never `any`, unless "all interfaces" is chosen |
   | `dig @<LAN address> <record of the zone>` | answers |
   | `nft list chain inet madmin mod_dns_input` | port 53 open only on the chosen interfaces |

3. Stop DNS from the panel and reboot again: `named` stays stopped and port 53 closed.

For VPNs between two machines, the reboot is a step of [that test](test-vpn-two-vms.md).
