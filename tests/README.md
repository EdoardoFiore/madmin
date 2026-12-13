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

Procedure: [docs/test-vpn-due-vm.md](../docs/test-vpn-due-vm.md).
