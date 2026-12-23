# MADMIN documentation

## Use

- [User manual](user-manual.md): the panel, section by section, with configuration examples.

## Running an instance

- [Recovery and diagnosis](recovery-and-diagnosis.md): access lost, failed update, service that does
  not start, where to look.
- [Opening SSH through the API](ssh-access-api.md): after the installation, from a script.
- [Manager SSH support](manager-ssh-support.md): installing and checking the SSH CA.
- [VPN: operational notes](vpn-operational-notes.md): behaviours of IPsec, WireGuard and OpenVPN to
  know.
- [VPN with overlapping remote LANs](vpn-overlapping-lans.md): which VPN carries the traffic and how to
  fix it.

## Manual tests on test VMs

Automated tests run in GitHub Actions ([tests/README.md](../tests/README.md)). These procedures cover
what cannot be tried there. To create a test VM on Windows: [VM with Multipass](multipass-staging.md).

| Procedure | When to repeat it |
|---|---|
| [Reboot](test-reboot.md) | A change to the boot order, to the madmind restore or to an `on_startup` hook |
| [Update](test-update.md) | Before every release, and always when there is a database schema step |
| [VPN between two machines](test-vpn-two-vms.md) | A change to the VPN modules, to the start of services or to madmind |

## Releases

- [Publishing a release](publishing-a-release.md): step-by-step guide.
- [Releasing MADMIN](RELEASING.md): formats, keys, updater checks.

## Development

- [MADMIN 2 architecture](madmin2/architecture.md): processes, subsystems, design choices.
- [Roadmap after GA](roadmap/README.md): plans for OpenVPN user authentication, identity providers
  (Active Directory, Entra ID), multi-WAN, Suricata IDS/IPS and high availability.
