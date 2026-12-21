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

## Checks by hand, on test VMs

What CI cannot do (procedures in Italian):

- [reboot](../docs/test-riavvio.md): startup order, madmind's restore, a module's `on_startup`;
- [update](../docs/test-aggiornamento.md): from the previous version, before every release. CI only installs from scratch, where the schema steps do not run;
- [VPN between two machines](../docs/test-vpn-due-vm.md): the VPN modules, the start of the services, madmind.
