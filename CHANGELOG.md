# Changelog

All notable changes to MADMIN. Versions follow [Semantic Versioning](https://semver.org/):

- **patch** (1.3.1): fixes only;
- **minor** (1.4.0): new features, or a change to a module (modules ship inside MADMIN);
- **major**: a break of compatibility. 2.0.0 is MADMIN 2 (Ubuntu 26.04, branch `feat/madmin-2`); 1.5.x stays on Ubuntu 24.04 for fixes only.

Every block of work that is pushed bumps the version (`MADMIN_VERSION` in `backend/config.py`), adds an entry here and is tagged `vX.Y.Z`. Only some versions become a signed release; a release id is `<version>+<git commit>`, so two builds of the same version are told apart by the commit (`-dirty` = uncommitted changes, test builds only).

## [2.61.7] - 2026-12-29

### Fixed

- With 2.61.6 a machine whose WAN stopped being a configured card (a clone with a new MAC address, a card replaced, the
  WAN taken out of netplan) got an address but no gateway. The restriction on the cards nobody configured is now looked
  at again at every start of MADMIN, once the network is up, and removed when no configured card leads to the Internet.
  A configured WAN whose provider does not answer changes nothing.

## [2.61.6] - 2026-12-29

A network card nobody configured no longer decides where the traffic goes.

### Fixed

- Behind MADMIN `8.8.8.8` and `1.1.1.1` did not answer while other DNS servers did. Ubuntu asks for an address on every
  card netplan does not mention, and adds a route to each DNS server of the lease: those servers were then looked for
  in the LAN. 2.61.1 stopped MADMIN's own DHCP server from causing it, but not for a card added while the machine is
  running (it got its address before MADMIN knew the card), nor when the DHCP server is another one. Such a card may
  still take an address, but no route, gateway, DNS server or IPv6 router
  (`/etc/systemd/network/zzzz-dracut-default.network.d/50-madmin.conf`). Applied by the update, without a reboot;
  from the next reboot when one of these cards has an address given by hand, which applying it would remove.

A secondary card that needs the routes of its network has to be configured in **Network**. Nothing changes when the
WAN itself is in no netplan file.

## [2.61.5] - 2026-12-23

Tests only; no change in behaviour.

### Changed

- The e2e tests run only in the main repository, not in its copies.

## [2.61.4] - 2026-12-23

`main` is the branch of MADMIN 2; no change in behaviour.

### Changed

- The e2e tests run on every push to `main` (they followed `feat/madmin-2`), besides the `v2.*` tags.
- The staging, release and architecture documents name `main` instead of `feat/madmin-2`. The staging procedure
  installed 2.56.5.

## [2.61.3] - 2026-12-23

Documentation only; no change in behaviour.

### Fixed

- The installation command in the README cloned the branch `feat/madmin-2`, stopped at 2.56.5. It now clones `main`.

## [2.61.2] - 2026-12-23

Fixes to people, directories and VPN logins from a review of the code.

### Fixed

- **Directories were no longer checked while a module was in trouble**: when OpenVPN could not follow the access
  profiles (madmind not answering, a certificate not made), who was disabled in Active Directory kept
  the open sessions until it could, and deleting a profile or a directory answered 500. The checks
  now go on by themselves, and the profile says what did not work.
- **OpenVPN 1.17.1**: after a password change or new one-time codes, the next login of that person made valid again the
  token of their other devices that were off meanwhile (a stolen laptop, for one). A token is now good only for the
  login it comes from. After this update, open VPN sessions with user name and password ask for it once more.
- Many logins at once with a slow domain controller could use up the database connections and stop the panel.
- An OpenVPN login just after a restart of MADMIN could wait 45 seconds and be refused.
- Restoring a backup failed on the users when a person of the directory had a panel user with another name
  than in the archive. The present user is now disabled and the one in the archive takes its place.
- The event of a login refused by the directory was shown in English only.

## [2.61.1] - 2026-12-23

A MADMIN with more than one card on the bridge of its LAN.

### Fixed

- **DHCP**: the server no longer gives addresses to MADMIN's own cards. Ubuntu asks for one on every card netplan does
  not mention: those on the same bridge as the LAN got addresses of the network MADMIN itself serves. An address
  already taken this way goes at the next reboot, or when its lease ends.
- Each card answers ARP only for its own addresses (`arp_ignore=1`, `arp_announce=2`, in
  `/etc/sysctl.d/98-madmin-arp.conf`). With two cards in the same network the clients could send their traffic to the
  wrong one, where the firewall drops it: no DNS and no Internet. Applied by the update, without a reboot.

## [2.61.0] - 2026-12-23

An automation can tell a machine that has just started from one that is stable.

### Changed

- `/api/health` answers `"status": "warmup"` for the first 5 minutes after MADMIN or madmind started, with the seconds
  left in `warmup_remaining_s`; then `healthy` as before. A restart, an update or a reboot starts the 5 minutes again.
  The HTTP code does not change (200, or 503 without the database): only who reads `status` sees the difference.
  The dashboard shows "Just started".

## [2.60.0] - 2026-12-23

One place to create users, and a directory that can be narrowed.

### Added

- **Directories → Where to look for people / for groups**: limit a domain to an organizational unit, chosen with
  **Browse** or typed. Who is outside is not listed and cannot sign in; people already added who would be left out
  are named before saving.
- **OpenVPN 1.17.0, WireGuard 1.14.0**: login, NAT and site-to-site options of a server are in one **Advanced settings**
  card, closed at first. Its title shows what is on, and how many clients still lack an account.

### Changed

- **Users → New**: one menu creates panel users, local people, people from Active Directory, access profiles and
  directories, each with a line that says what it is for. What needs a directory is off until one is
  connected; the Access profiles tab and the directory buttons of OpenVPN are hidden.
- Mandatory fields are marked with `*` in the forms of the panel and of the modules. A new OpenVPN client needs an
  account when the server asks for a user name and password.

### Fixed

- A page left open during an update showed names such as `identity.userBase` instead of the texts: it now loads
  itself again when moving to another section.
- **Managed LAN** (`--provision-lan`): the address range changed in the DHCP module went back to the default at the
  next restart, and the DNS servers changed through the provisioning API did not reach the clients.
- The installer says when it ignores an unknown option, such as `-flw` for `-f -l -w`.
- A window closed while it was still appearing (a quick click on Close, a save answered at once) stayed open.

## [2.59.0] - 2026-12-23

A second factor on the VPN.

### Added

- **OpenVPN 1.16.0**: a server with user name and password can also require the one-time code of an authenticator app
  (`static-challenge`). Each person sets it up from the page of their profile's download link, which shows the QR code
  until the first login with it. Profiles must be handed out again.
- **Users → People → One-time codes**: create them and show the QR code, or remove them when the phone is lost.
- The code is checked before the password: with a wrong one the directory is not asked. A code works once,
  and the client is not told whether the password or the code was wrong.

### Fixed

- The download page of a VPN profile (OpenVPN, WireGuard 1.13.1) was cut off at the top on phones, and showed when the
  link expires in UTC without saying so.

## [2.58.0] - 2026-12-23

VPN access that follows the groups of Active Directory.

### Added

- **Users → Access profiles** (superusers): the members of some directory groups, nested ones included, get the
  OpenVPN servers chosen, each with an optional firewall group. The number of people is shown before
  saving. Groups are read again every 5 minutes.
- **OpenVPN 1.15.0**: who joins a group gets a client, and the download link by email if wanted. Who leaves is
  disconnected and the client is suspended, not deleted: back in the group, the same profile file works.
  A suspended client can be kept by hand.
- Profiles and their members are in the configuration backup.
- Modules: `identity_access_hook` in the manifest, for what a module lets profiles give.

### Changed

- A server given by a profile, or with suspended clients, cannot go back to the certificate alone.
- An account that is in a profile cannot be deleted: it would come back at the next check. It can be blocked.

Profiles do not give permissions on the panel.

## [2.57.1] - 2026-12-23

Fixes from the tests on two real machines, with a Samba domain controller.

### Fixed

- **Restoring a backup over a module in use**: the VPN modules failed to restore when a tunnel had traffic
  statistics (IPsec) or a client had a download link (OpenVPN, WireGuard). Those rows, not in the archive,
  are now removed with what they refer to.
- **Wrong passwords no longer lock the account in the domain**: with the usual threshold of 5, five wrong
  attempts on the VPN or the panel locked it everywhere. MADMIN reads the domain's threshold and leaves the last
  attempt to its owner. The service account must be able to read `badPwdCount`; fine-grained password policies
  are not read.
- An account found disabled or expired at the login itself was refused without telling the VPN client why.
- The directory picker shows at most 100 people also with servers that ignore the limit (Samba).
- Clearer errors when the certificate is not accepted or the DNS server does not answer.

## [2.57.0] - 2026-12-23

OpenVPN with user name and password, and Active Directory: people picked by searching the domain can
use the VPN and, when chosen, the panel.

### Added

- **Users → Directories** (superusers): Active Directory domains, over LDAPS or StartTLS with the
  certificate always verified. The domain controllers are found in DNS, their certificate can be read
  and compared, and the connection is tried before it is saved. MADMIN only reads the directory.
- **Users → People**: the accounts used to sign in to services, picked by searching the directory (also by
  group) or local. They can be blocked here, whatever the directory says.
- **Panel access for people of a directory**: they sign in with their domain password (`name`,
  `DOMAIN\name` or `name@domain`), with MADMIN's 2FA. The user starts with no permission.
- **OpenVPN 1.14.0**: a server can require user name and password besides the certificate. Each client
  belongs to one account, and only that account can use it. Clients can be created straight from
  the directory.
- Accounts of a directory are read again every 5 minutes: whoever is disabled, expired or gone loses the VPN
  and the panel. When the directory does not answer, open sessions last 4 more hours.
- Modules: `identity_hook` in the manifest, called when the sessions of some accounts must be closed;
  `core/identity/api.py` for the rest.
- Events for logins to the VPN, refusals with their reason, and changes to people and directories.

### Changed

- The last active local superuser cannot be disabled, demoted or deleted: it is the way in when the
  directory does not answer.

### Fixed

- OpenVPN: a client still signing in, or just refused, was shown as connected.

### Notes

- Servers stay on the certificate alone until the option is turned on. Turning it on restarts the server; the
  profiles must be downloaded again and the clients without an account are refused.
- The backend decides every VPN login: while it is stopped nobody new connects, and open sessions stay.
- A password changed in the directory does not close a VPN session already open.

## [2.56.6] - 2026-12-22

Documentation in English; no change in behaviour.

### Changed

- All the documentation is now in English only. The Italian documents were translated and renamed:
  `manuale-utente.md` → `user-manual.md`, `PUBBLICARE-RELEASE.md` → `publishing-a-release.md`,
  `recupero-diagnosi.md` → `recovery-and-diagnosis.md`, `accesso-ssh-api.md` → `ssh-access-api.md`,
  `assistenza-ssh-manager.md` → `manager-ssh-support.md`, `test-riavvio.md` → `test-reboot.md`,
  `test-aggiornamento.md` → `test-update.md`, `test-vpn-due-vm.md` → `test-vpn-two-vms.md`,
  `vpn-note-operative.md` → `vpn-operational-notes.md`, `vpn-lan-sovrapposte.md` → `vpn-overlapping-lans.md`,
  `madmin2/architettura.md` → `madmin2/architecture.md`; the DNS module README too. Links in the
  README, the other documents, the systemd units (`Documentation=`) and the code comments follow the
  new names. The user manual uses the labels of the English interface. Older entries of this
  changelog keep the names the files had then.

## [2.56.5] - 2026-12-21

First signed release. Same behaviour as 2.56.4, the first version that carries the release keys: an instance installed from 2.56.4 can check it and update to it.

## [2.56.4] - 2026-12-21

### Added

- Release signing keys (`scripts/release-keys/`): two Ed25519 and two ML-DSA-65, primary and reserve. An instance installed from this version on trusts them and accepts only updates signed with both algorithms.

### Changed

- **License: Apache License 2.0** for all of MADMIN, the modules and `madmind` included (`LICENSE`, `NOTICE`; the README said MIT, `madmind` proprietary). Releases and installations carry both files.
- `.gitignore`: private release keys (`*.key.pem`) and `dist/`.
- Release guide: the first signed release on an instance installed before the keys existed, all the public keys in the manager's settings.

### Fixed

- Manager's SSH CA: leaving the manager from the panel, or being revoked by it, takes the CA away from sshd again. Since 2.56.0 this needed the root-only authorization, which the backend cannot create, so the CA stayed trusted (nobody could log in with it: no grant was open). madmind now asks for the authorization only to set the CA (`ssh_trust`), not to remove it (`ssh_forget`).
- Instances that left a manager with 2.56.0-2.56.3: the CA still trusted is removed at the first start of MADMIN. A removal that fails is tried again at the next start.
- `python -m core.manager ssh-refresh` says so and exits with 1 when the CA could not be installed, and refuses on a revoked instance. It always reported success.
- `python -m core.manager unenroll` no longer leaves an unused SSH authorization behind for up to 10 minutes.
- Firewall counters: two snapshots at once (the firewall page open while a rule changes) added the same counter row, and the second answered 500 or could hold up the change being applied. A snapshot is now alone until its commit; a page that finds one in progress shows the last stored totals.
- Unit test of the 2FA confirmation: no longer fails when the code expires while the test runs.
- Documentation: the manager has no rotation of its SSH CA. It changes only when the manager's whole PKI is made again, which needs a new enrolment of every instance anyway.

## [2.56.3] - 2026-12-21

Documentation and cleanup; no change in behaviour.

### Added

- `docs/recupero-diagnosi.md`, `docs/assistenza-ssh-manager.md`, `docs/test-riavvio.md`, `docs/test-aggiornamento.md`: procedures that came out of the tests; `docs/README.md` is the index.
- `docs/multipass-staging.md` and `tests/multipass/cloud-init.yaml`: a disposable test VM with Multipass on Windows (#13, by Nicola Bombaci), with SSH access after the installation.

### Changed

- README rewritten for MADMIN 2 as it is now.
- User manual, SSH and VPN notes, READMEs of the WireGuard, OpenVPN and IPsec modules brought up to date (implicit deny, tables of the Advanced view, crontab scripts, backup permissions, PKI made by madmind, order of the chains).
- Correction to 2.56.0: `ssh-refresh` installs again the manager's CA saved at enrolment. After a rotation of the CA the instance must be enrolled again.

### Removed

- The modules' own `release.yml` workflows (from the former Module Store, never run by GitHub from there) and the wrong `MODULES_DIR` in `backend/.env.example`.

## [2.56.2] - 2026-12-20

### Fixed
- madmind SSH grant: only the 24h upper bound is enforced now (lead 1); a past or
  near expiry is allowed (it just yields an immediately-expired principal, which
  sshd rejects). Rejecting a past expiry added no security and broke the
  expired-grant e2e path.

## [2.56.1] - 2026-12-20

### Fixed
- e2e test `test_host.py::test_support_ssh` updated for the lead-1 change: it now
  arms the root-only authorization before `ssh_trust`/`ssh_forget` and asserts the
  refusal without it. The 2.56.0 code was correct; the test still encoded the old
  "backend may set the SSH CA" behaviour.

## [2.56.0] - 2026-12-20

Hardening from the security audit run-1. Groups A + B + D + C: 19 findings
fixed, lead 1 closed (root-only SSH trust anchor), leads 4 and 14 accepted as-is
by the owner (the manager is trusted for backup content; no reauth on user-admin
writes for now). Verified with `pytest tests/unit` (558 passed) and madmind
`cargo clippy -D warnings` + `cargo test` on the 26.04 test VM, plus a live
deploy smoke test on a test instance.

### Security
- **Auth**: a manager support account can no longer manage users (create/update/
  delete, 2FA reset, permissions), so it cannot mint a permanent superuser and
  grant itself standing consent (lead 3). The self-service `/me` password and
  TOTP checks are rate limited per user (lead 15). Password-change and 2FA
  pending tokens are bound to the signed `user_id`, not the mutable username
  (lead 21).
- **Backup**: a plain (unauthenticated) archive is refused on restore when a
  passphrase is configured or the file is named `.enc` (lead 10).
- **Firewall**: a rule imported with address-object refs that do not resolve is
  skipped (API) or disabled (backup) instead of widening to "any" (lead 17).
- **VPN**: a client's `remote_lans` (a forward ACCEPT) now requires `<vpn>.manage`,
  not just `<vpn>.clients` (lead 8). The WireGuard/OpenVPN firewall group
  description is HTML-escaped and validated (stored XSS, lead 13).
- **Reverse proxy**: the forward-target guard unwraps IPv4-mapped IPv6, so the
  panel cannot be republished on 80/443 via `::ffff:<ip>` (lead 12).
- **Network**: WAN edit protection locks the stored interface name (migration
  0006), not the live default route (lead 16).
- **Audit log**: 422 validation errors no longer store the echoed input, which
  leaked a rejected PSK/passphrase to `logs.view` (lead 20).
- **Public VPN downloads**: the public-IP lookup is cached and off the event
  loop, so a magic-link holder cannot stall the single-worker backend (lead 23).
- **nginx/serve**: the backend upstream dropped the legacy `127.0.0.1:8000`
  backup peer, and the legacy health-port bind is non-fatal, so a local uid
  squatting that port cannot intercept panel traffic (lead 5).
- **Updater/rescue**: `madmin-update` re-hashes the payload against the signed
  manifest before unpack (TOCTOU, lead 11); `madmin-rescue` validates the
  manager-supplied `release_id` before using it in a root path (lead 2); the
  installer accepts only a bare IPv4 from ifconfig.me (lead 22).
- **madmind (privileged daemon)**: `write_file`/DHCP never follow a planted
  symlink and `take_release`/`take_index` open with `O_NOFOLLOW` + a size cap
  (leads 18/19); `valid_pem` rejects inline-tag injection in OpenVPN profiles
  (lead 9).

- **Firewall statefulness (group C)**: a stopped/disabled IPsec tunnel no longer
  emits a forward ACCEPT or NAT exemption (lead 6); the OpenVPN/WireGuard "replies
  to the clients" accept is now ESTABLISHED,RELATED, so no forwarded segment can
  open NEW connections to the clients and OpenVPN client-to-client goes through
  the group rules (lead 7).
- **madmind SSH trust anchor (lead 1)**: setting or forgetting the manager SSH CA
  now needs a one-time, root-only authorization that the manager CLI drops before
  giving up root; the running backend (uid madmin) cannot create it, so it cannot
  make sshd trust a CA of its own. The CA is pinned at enrollment; `ssh_grant`
  only opens the principal window and is capped at 24h. Rotating the SSH CA now
  needs a root step (`python -m core.manager ssh-refresh` or re-enroll).

### Notes
- Leads 4 (manager-authored backup provenance) and 14 (reauth on user-admin
  credential writes) are accepted as-is by the owner for now: the manager is
  trusted for backup content, and user-admin writes stay without reauth. The
  plaintext-archive downgrade (lead 10) is still fixed regardless.

## [2.55.0] - 2026-12-16

### Fixed
- Swagger UI and ReDoc now work with the panel's strict Content-Security-Policy: the installer scopes the required inline-script and CDN allowances to the documentation routes only.

### Tests
- e2e: verifies the docs CSP exception is limited to the documentation routes and does not loosen the panel's global script policy.

## [2.54.0] - 2026-12-13

The WAN is the default-route interface everywhere in the UI, as in the backend (issue #11).

### Fixed
- Network and Gateway Access (PR #12, Nicola Bombaci): the interface view labelled and protected (`--protect-wan`) `eth0` as the WAN, and the Gateway Access matrix left `eth0` out of the LANs, whatever the default route said. With the WAN on another name (`ens18`, `ens3`) the wrong interface was read-only and the real WAN appeared among the LANs. Both now use the `default_route` marker of `/api/network/interfaces`; virtual interfaces and the two-LAN minimum unchanged.
- DHCP (module 1.4.1): the subnet's interface choice (new subnet, edit) left out `eth0` instead of the WAN, so a WAN not named `eth0` could be picked for a DHCP server. `/api/modules/dhcp/interfaces` marks the default-route interface as `/api/network/interfaces` does and the views leave it out; when the list cannot be loaded the choice is empty instead of offering `eth0`.

### Tests
- frontend (PR #12): WAN not named `eth0`, `eth0` not the WAN, several candidates, no default route, the two-LAN boundary of Gateway Access.
- unit: the DHCP interfaces endpoint marks the default-route interface, none without a default route.

## [2.53.2] - 2026-12-13

### Docs
- Removed files no longer needed: `docs/TEMP-stato-lavori.md` (temporary pointer to the manager's work notes, meant to go once the work was merged) and `docs/madmin2/preanalisi.md` (the MADMIN 2 starting-point analysis, all its phases done; kept in git history).

## [2.53.1] - 2026-12-13

### Docs
- Operating procedures moved out of the READMEs into `docs/` (READMEs keep a link): `accesso-ssh-api.md` (SSH through the API after install), `test-vpn-due-vm.md` (two-VM VPN check with the lab scripts), `vpn-note-operative.md` (IPsec start and ML-KEM, WireGuard endpoint, OpenVPN reconnection and post-quantum control channel, DNS of imported client profiles).
- New `vpn-lan-sovrapposte.md`: the same remote LAN on several VPNs (accepted without a warning): which one carries the traffic (IPsec policy, then longest prefix, then metric: WireGuard 0, OpenVPN 100+), two clients of one instance with the same LAN, asymmetric paths, how to check and fix.
- WireGuard README: the instance options table was split by the 2.53.0 note.

## [2.53.0] - 2026-12-13

Real tunnels in the e2e tests, and the IPsec start they found broken. Checked by hand between two MADMIN 2.52.0 VMs, this fix applied on one (IPsec classic and ML-KEM, WireGuard and OpenVPN road warrior and site to site, with and without NAT towards the LAN, reboot).

### Fixed
- strongSwan (module 1.11.1): starting a tunnel (button, watchdog reconnect, boot) negotiated the IKE_SA only. vici's `initiate` with the connection name alone does not create Child SAs: they came up with the first packet on a trap policy, or when the watchdog noticed them missing, up to a minute later. Each enabled Child SA is now initiated by name; the first brings the IKE_SA up.
- strongSwan: NO_PROPOSAL_CHOSEN also says the tunnel may be disabled on the peer (what charon answers without that connection loaded), not only that the algorithms differ.

### Tests
- e2e: OpenVPN client in a namespace reaching the LAN with its own address, with MADMIN's when `nat_lan` is on (as the WireGuard test).
- e2e: IPsec site to site with a real peer (a second charon in the wan namespace): LAN and peer site reach each other without NAT; then hybrid post-quantum `x25519-ke1_mlkem768` for IKE and, after a rekey, for the Child SA.
- unit: `bring_tunnel_up` initiates every enabled Child SA.

### Docs
- `tests/README.md`: the two-VM VPN check by hand (topology, steps, expected results). User manual: IPsec start, NO_PROPOSAL_CHOSEN, ML-KEM. README: reopening SSH through the API (address objects, commit-confirm). Module READMEs: WireGuard `endpoint` after creation, DNS of imported client profiles (WireGuard and OpenVPN), OpenVPN reconnection after a server reboot and its post-quantum control channel.

## [2.52.0] - 2026-12-13

Post-quantum readiness: hybrid release signatures (Ed25519 + ML-DSA), ML-KEM in IPsec proposals. Pairs with MADMIN Manager 1.22.0.

### Added
- **Release signatures with several keys** (protocol "Release signatures"): `manifest.json.sig` and `index.json.sig` are the raw Ed25519 signature of one key, as before, or the `MADMIN-SIG 1` container with one signature per key (`ed25519`, `ml-dsa-44|65|87`). Rule, the same in `madmin-update`, the backend and the manager: for every algorithm the verifier has trusted keys of, one signature of that algorithm must verify. Trusting Ed25519 and ML-DSA keys requires both (hybrid); an instance trusting only Ed25519 keys accepts a container by its Ed25519 line, so the ML-DSA keys can be added by a release signed by both.
- `release-key.sh --alg ml-dsa-65` (also `ml-dsa-44`, `ml-dsa-87`; OpenSSL 3.5+). `sign-release.sh` and `sign-index.sh` take one or more private keys (each passphrase asked once, a shared one only once) and print the algorithm and id of each.
- Protocol: `SIG_MAGIC`, `SIG_MAX` (16 KiB), `SIG_ALGS`, `key_algorithm`, `key_id`, `parse_signatures`, `build_signatures`, `check_signatures`, `SignatureError`.
- strongSwan (module 1.11.0): proposals accept the additional key exchanges of IKEv2 (RFC 9370, `ke1_mlkem768` and the like; strongSwan 6.0.4 has ML-KEM through its openssl plugin). The tunnel and Phase 2 forms offer an optional ML-KEM on top of the DH / PFS group (IKEv2, none by default). Defaults unchanged.

### Changed
- `index.json.sig` may be up to 16 KiB: backend, `madmin-update`, `madmin-rescue` and madmind.
- A trusted key file that is not an Ed25519 or ML-DSA public key is logged and ignored; a key of an algorithm the system's openssl does not know still counts (its signature fails: never skipped).
- Docs: `RELEASING.md` (keys, signatures), `PUBBLICARE-RELEASE.md` (hybrid keys from the ceremony), `scripts/release-keys/README.md`.

### Compatibility
- Updaters before 2.52.0 read only the raw form: instances must run 2.52.0 or later before the first release signed with the container. Installs from a checkout of 2.52.0 or later do.

## [2.51.0] - 2026-12-13

Fixes of a release from the manager's vulnerability scans; one reading of the `canary` label. Pairs with MADMIN Manager 1.21.0.

### Added
- `build-release.sh` writes the versions of the venv's Python packages in the manifest (`python`, informative: the instance ignores it).
- `sign-release.sh --index`: the index draft of the manager carries the MADMIN venv vulnerabilities its scans found on the instances (`suggested_fixes`, "Serve release MADMIN"). Those the release fixes (its version of the package not lower than the fixed one) become the `fixes` of its entry, shown before the passphrase, with the ones still open. `--security auto` (new default): `critical` or `high` when one of the fixes is, else `none`, so a release that fixes a serious vulnerability is installed automatically without remembering the option; a level given wins, `--no-fixes` leaves the fixes empty.
- `sign-index.sh` lists the fixes of every entry before signing.
- Protocol: `is_canary` (the manager label: any value but missing, empty, `0`, `false`, `no`, `off`), `DRAFT_SUGGESTED`, `pypi_name`, `py_version_key`, `suggested_fixes`, `fixes_for`, `security_for`. No change on the wire.

### Security
- `suggested_fixes` is never signed: `sign-release.sh` and `sign-index.sh` drop it (the manager also refuses an index carrying it), so the fleet's findings never reach the instances or a public repository.

## [2.50.2] - 2026-12-13

### Changed
- The custom release repository of a standalone instance is shown only in Settings → Manager, no longer in a banner on every page (the "security update available" banner of *Solo avviso* stays).

2.50.1 is not used: it was the number of a test build on the test server only.

## [2.50.0] - 2026-12-13

Release repository chosen by a standalone instance (Manager 1.20.0 can make its `/repo/` public).

### Added
- **Settings → Manager → Repository delle release** on a standalone instance (no manager, none kept after leaving): an `https://` URL with the layout of a manager's `/repo/` (`index.json`, `index.json.sig`, `releases/<id>.release`), the server's CA (optional; otherwise the system's CAs, always verified) and what to do: *Nessun controllo*, *Solo avviso* (banner when a security release is out), *Sicurezza automatica* (security releases installed in the night window). `PUT /api/manager/repository` and `POST /api/manager/repository/remove`, password and 2FA, event `manager.repository`. The index is downloaded and verified with the installed release keys before the repository is saved. Kept in `DATA_DIR/manager/repo.json` + `repo_ca.pem` (not in configuration backups); enrolling drops it.
- Banners: the custom repository in use, always; a security release to install (*Solo avviso*); the end of support of a standalone instance (never forced).
- `python -m core.manager status` shows the custom repository.

### Changed
- A standalone instance never gets the forced end-of-support update or its postponement, and follows no ring or hold of a manager it left.
- 403 from a repository says it must be public for a standalone instance.
- Docs: manual (standalone repository), `PUBBLICARE-RELEASE.md` (automatic suspension, standalone instances, public repository).

## [2.49.0] - 2026-12-13

Automatic security and end-of-support updates. Rings and hold come from MADMIN Manager 1.19.0; with an older manager the ring is computed from the instance id.

### Added
- **Automatic updates** (`core/manager/autoupdate.py`), with a repository (managed, presence, disconnected): the newest security release of the signed index is installed in the instance's night window (the apt-daily-upgrade time, 03:00 without one, plus minutes spread per instance) of the first night after its publication plus the ring's days. At the end of support (`supported_until` + 14 days) the newest release is installed the same way; the customer can postpone it once by 14 days. A release that failed or was rolled back is not tried again; one the repository lacks (404) is skipped for a day. Installed through the same path as a manager command (madmind and the updater check it against the index as root).
- Protocol: answer `updates {ring, hold}` (ring 0 = canaries; a hold lasts at most 7 days from publication), `report.state.autoupdate {planned, last}`, constants `UPDATE_RINGS_*`, `UPDATE_HOLD_MAX_DAYS`, `EOL_*`, `update_ring`, `parse_updates`.
- **Settings → Manager → Aggiornamenti** for every instance: the automatic update planned, the last one and its result, the ring, the end-of-support date with **Rinvia di 14 giorni**, **Installa** next to a newer release (from the repository, now), **Carica .release** (a signed release file uploaded in 3 MB chunks, also without a repository). Banner on every page the day before an automatic update and from 30 days before the end of support.
- API: `POST /api/manager/updates/install`, `/updates/postpone`, `/updates/upload` (+ `PUT /updates/upload/{id}`, `POST /updates/upload/{id}/install`, `DELETE`); password and 2FA asked again.
- madmind `update` task: `manual: true` (an uploaded file) installs without `--from-repo` and with a health gate that does not wait for the manager.

### Changed
- One installation at a time across manager commands, automatic updates and the local page (`update.install`).

## [2.48.0] - 2026-12-13

Simpler release signing. Needs MADMIN Manager 1.18.0 for the single upload.

### Added
- `sign-release.sh --index index.draft.json [--security high|critical]`: the new release is added to the manager's index draft (candidate, size and sha256 of the `.release` just written, supported 6 months) and the index is signed with the same key: one command, one passphrase, three files to upload together.
- `docs/PUBBLICARE-RELEASE.md`: every step to create, sign and publish a release, from the signing keys to the rollout (linked from the README).

### Changed
- `sign-release.sh` and `sign-index.sh` ask the passphrase of an encrypted key once (it was asked for the signature and again for the check); shared code in `scripts/sign-common.sh`.

## [2.47.0] - 2026-12-13

Signed release index. Works with any MADMIN Manager; the index is served from 1.17.0.

### Added
- **Signed release index** (`protocol.parse_index`): the releases a repository offers with the size and sha256 of each file, channel, security level, vulnerabilities fixed, end of support and withdrawal, signed offline with the release keys (`scripts/sign-index.sh`, see `docs/RELEASING.md`).
- `madmin-update verify|install --index INDEX.json --from-repo`: before the archive is opened, the whole file's size and sha256 against the signed index; withdrawn releases refused, candidates only with `/etc/madmin/channel` = `candidate`, serial never lower than the last accepted (`state/index-serial`), expired index refused. Once an index was accepted, releases from a repository need one. `madmin-update verify-index INDEX.json`.
- madmind `update` task: `index: true` takes `index.json` + `.sig` from the downloads next to the release (size limits) and passes them to the updater; every update from the manager is `--from-repo`. The rescue does the same.
- The manager's index (`/agent/index.json`) or, after leaving with the repository kept, the old manager's (`/repo/index.json`, repository certificate renewed 30 days before its end through `/repo/renew`) is fetched every 6 hours, checked with the installed release keys and cached; an older serial is ignored.
- **Settings → Manager → Aggiornamenti**: version, supported until (warning 30 days before), newer releases with their security level and vulnerabilities fixed, index validity, **Controlla ora**. API `GET /api/manager/updates`, `POST /api/manager/updates/check`.
- `setup-madmin.sh --channel stable|candidate` (`/etc/madmin/channel`, root's).

## [2.46.1] - 2026-12-13

### Fixed
- Settings → Manager: right after leaving the manager the status still said the reports were arriving, until the agent noticed (30 s).

## [2.46.0] - 2026-12-13

Link modes. Needs MADMIN Manager 1.16.0 (an older manager treats a presence-only report as managed, and does not issue the repository certificate).

### Added
- **Settings → Manager → Condivisione**: *Gestita* (as before) or *Solo presenza*: the manager sees only name, hostname, version, kernel and address, gets a report every 15 minutes (`presence_interval`) and can only install or revoke licenses and move to another address of itself; any other command is refused (`precondition`). No stats, history, support or session. Going presence only ends the support consent and the access open now; going back to managed asks for the password (and 2FA).
- **Scollega dal manager…** (password and 2FA): *Mantieni gli aggiornamenti di sicurezza* leaves the manager keeping it as the release repository (`POST /agent/unenroll {keep_repo, csr}`: a certificate of scope `repo`, kept with the CA in `repo.json` / `repo_identity.pem`; used from 2.47.0 for the security updates), or *Isola completamente* (standalone, nothing of the manager left). The repository can be dropped later (**Rimuovi repository**). Refused (409) while a license from the manager is active.
- CLI: `python -m core.manager unenroll [--keep-repo] [--force]` (refused with active licenses unless `--force`), `python -m core.manager repo-forget`; `status` shows a kept repository.
- Banner on every page when a license token is within 7 days of its end (the manager renews them a third into their life: one this close means the manager has not been reached for weeks).
- API: `PUT /api/manager/mode`, `POST /api/manager/disconnect`, `POST /api/manager/repo/forget`; `GET /api/manager` gives `mode`, `repo`, `licenses`.

## [2.45.0] - 2026-12-13

### Changed
- The manager is no longer a page of its own (menu Manager removed). In **Settings**, a compact card **Manager** above Gestione sistema shows the link (manager, instance id, last report, state) and the support access: request, consent, access open now, «sempre consentita» as two switches. The backups kept by the manager are in the **Backup** card, as a repository next to the local and remote ones, with **Ripristina**.
- Consenting to support asks for a reason (optional), prefilled with the operator's request. It is sent to the manager with the consent (`state.support.consent.reason`): the operator opening access under it does not have to give one again (MADMIN Manager 1.15.0).

## [2.44.2] - 2026-12-12

### Fixed
- Manager support: opening access to the panel failed on the instance ("errore interno: StatementError"): the temporary account's expiry, cut to the end of the consent, was stored without its time zone.

## [2.44.1] - 2026-12-12

### Fixed
- Page Manager on an instance not linked to a manager: the list of backups on the manager answered with an error (409) instead of an empty list.

## [2.44.0] - 2026-12-12

Support access from the manager only with the customer's consent; restore from the manager only on the instance. Works with MADMIN Manager 1.14.0 or later for support (`support.ui.open` and `support.ssh.grant` are now at version 2); a 1.13 manager can still do everything else.

### Added
- Page **Manager** (menu, superusers): link to the manager (address, instance id, last report), support, backups on the manager.
- Support consent: the customer allows the manager's operators access to the panel (temporary superuser) and/or root SSH, for 1–24 hours, with password and 2FA again; it can be withdrawn at any time. Alternative: «sempre consentita» per kind, until changed. Without consent the manager can no longer open access: the agent refuses `support.ui.open` and `support.ssh.grant`, and what is open under a consent ends with it (accounts deleted, SSH grant revoked, session closed).
- Support requests: an operator's request arrives with the reports and shows a banner on every page (who, why, what, until when) with Consenti / Rifiuta; an active consent shows a banner with Revoca.
- Restore from the manager on the instance: page Manager → Backup sul manager → Ripristina (password and 2FA), `python -m core.manager backups` and `python -m core.manager restore --latest|--id ID`, and `setup-madmin.sh --manager-restore latest|<id>` to restore right after a reinstall with a token. MADMIN restarts after the restore.

### Removed
- The `backup.restore` command: the manager can no longer write a configuration on the instance.

## [2.43.2] - 2026-12-12

### Fixed
- Manager: after a boot, the instance sent its first 24-hour resource history only 15 minutes later (the instance page on the manager stayed empty meanwhile). The time of the last history sent started at 0 and was compared with the machine's uptime clock.

## [2.43.1] - 2026-12-12

### Fixed
- An instance installed or updated from a release told the manager it was a development checkout (build "dev", layout 0), and the manager refused OS actions and updates through it ("Installazione senza updater"). `madmin-update` wrote the release's `manifest.json` readable by root only, while the backend runs as `madmin` and reads it. The updater now leaves it readable (0644). The backend, when the manifest cannot be read, takes the version and the build from the name of the release directory (`releases/<version>+<build>`): a release installed by an older updater, this one included, reports correctly.

## [2.43.0] - 2026-12-12

Manager agent on protocol v1 as rewritten in MADMIN Manager 1.13.0 (no manager was in production): **this release talks only to Manager 1.13.0 or later, and earlier releases do not talk to it**. Instances enrolled before enroll again.

### Changed
- Manager agent: no socket stays open. Instead of the control WebSocket (`/agent/ws`), the instance sends a report (`POST /agent/report`, mutual TLS) every `next_in` seconds as the manager says (60 s by default, 10 s while something is going on), with ±20 % jitter, and gets its commands in the answer. Results go in the following reports until the manager acknowledges them; a finished command, an expired support access or an OS action sends the next report early (at least 3 s apart). Capabilities and facts are sent only when their digest changes or the manager asks; the state (support access, licenses, running commands, CAs, update journal, kernel trial) is in every report, so there are no events any more.
- Support access and tunnels: the session channel (`WSS /agent/session`) is opened only when an answer asks for it and closed by the manager; its commands answer on it.
- Resource history for the manager: in the reports (24 hours at 15-minute resolution every 15 minutes, a point a minute when the manager asks) instead of the `stats.history` command.
- Refusals: 403 `revoked` stops the agent and removes the support access, 403 `suspended` keeps everything and reports again in 15 minutes, 429 waits `Retry-After`. A 403 from nginx (an expired certificate) is a failure that is retried, never a revocation.
- `madmin-rescue` acts also when MADMIN runs but its agent's status file is older than 15 minutes (agent stuck).

## [2.42.0] - 2026-12-12

Reboot of the machine from the panel.

### Added
- Settings > System management: the yellow button is now **Reload MADMIN** (restarts the service only, as before). The arrow next to it opens the red **Riavvia firewall**: a reboot of the whole machine through madmind, confirmed with the password and, for users with 2FA, the code (`POST /api/system/reboot`, `services.manage`). A wrong confirmation is counted by the login rate limiter and never logs the user out.
- **Riavvio necessario** banner on every page (`GET /api/system/host`): installed packages that ask for a reboot, a kernel newer than the running one, a reboot already scheduled. "Riavvia firewall" for who may; "Più tardi" hides it until the next login or a new reason.
- A kernel booted on trial is confirmed by MADMIN itself on an instance without a manager: madmind answering, the physical interfaces that were up before the reboot up again, for 5 minutes. Before, only the manager confirmed it, so a reboot of a standalone instance always went back to the previous kernel after 15 minutes. An instance with a manager still waits for the manager.
- `core/auth/reauth.py`: the confirmation of a sensitive action (password, 2FA code), for the reboot and, next, the manager's support consent, connection mode and restore. `reauthDialog` in `utils.js`.

### Tests
- Unit: reboot records the interfaces and is refused while an update or a restore runs; local kernel confirmation (confirmed, left to the manager, not confirmed with an interface down); re-authentication (password, 2FA required, code not replayed).
- e2e: the reboot is refused without the right password; `/api/system/host` answers.

## [2.41.0] - 2026-12-12

Reverse proxy 1.9.0: the custom configuration of a host is checked against a list of allowed directives (issue #4).

### Changed
- A host's custom configuration may contain only: headers (`add_header`, `proxy_set_header`, `proxy_hide_header`, `proxy_pass_header`, `proxy_ignore_headers`), timeouts and buffers of the proxied connection, request and response limits, `gzip*`, `expires`, `etag`, `sub_filter*`, `location` and `if` blocks, `set`, `rewrite` and `error_page`. Until now a list of refused directives was used, which left open what it did not name: directives of the modules nginx loads, and any new one.
- `rewrite` and `error_page` lead only inside the host (a path, or a named location for `error_page`): a URL or a variable as target, which could send clients to another site, is refused.
- Only `location` and `if` open a block.
- The backend and madmind run the same check, tested on the same cases.

### Upgrade notes
- A host whose custom configuration has a directive no longer allowed stays online without it, as before for refused directives: the hosts list shows *Custom config suspended* and the host form shows why. Fix it and save the host again.

### Tests
- Shared cases (`tests/fixtures/nginx_custom.json`) run by the backend's and madmind's check; the two lists of allowed directives compared.

## [2.40.1] - 2026-12-12

### Fixed
- madmind's tests build again (2.40.0 left the new interface path out of the test fixtures of the DNS service), and the startup restore test raises madmind's error with its code.

## [2.40.0] - 2026-12-12

DNS 1.7.0: the issues opened on GitHub about the DNS server (#6, #7, #8, #9, #10).

### Added
- DNS can listen on WireGuard and other tunnel interfaces: the page lists them (the other modules keep their list of physical interfaces). madmind reads the addresses of the chosen interfaces itself and follows them: an interface that gets its address after named started, or changes it, is listened on within 15 seconds, with no save.
- Master zones: primary server (SOA MNAME), responsible e-mail (SOA RNAME) and name servers (NS) can be set, with their addresses written only for names inside the zone. A name server inside the zone without an address, or an address for one outside it, is refused.
- Reverse zones (`in-addr.arpa`, `ip6.arpa`) get `localhost` as SOA and NS and no made-up address record. "Reverse zone from subnet" fills in the name of the zone from an IPv4 /8, /16 or /24 network.

### Changed
- Port 53 opens only on the interfaces DNS listens on (on every interface when "all interfaces" is chosen). A query reaching the address of a chosen interface through another one is now dropped.
- A zone is checked by named-checkzone before it is saved, as records and settings already were: a refused zone is not saved.

### Upgrade notes
- Zones without name servers keep their file (`ns1.<zone>` at 127.0.0.1). Existing reverse zones lose that `ns1` record: their SOA and NS become `localhost`, their serial goes up.
- New columns of `dns_zone` (`soa_mname`, `soa_rname`, `nameservers`), added by a schema step of the module. Archives from earlier versions restore with the defaults.

### Documentation
- DNS README and user manual: the operating modes as BIND runs them, who may query vs where the server listens vs the firewall, DNSSEC (validation, not encryption), name servers and reverse zones. Examples with documentation names and addresses only.

### Tests
- Unit: listener interfaces by name, port 53 per interface, the interface list with and without tunnels, SOA/NS validation and what is sent to madmind; startup of DNS and WireGuard against madmind's mock (enabled restored, disabled down, a second start changes nothing, a missing interface, madmind refusing). madmind: addresses read from rtnetlink, chosen interfaces never widened to any, SOA/NS/glue and the reverse zone rendering, checks. e2e: SOA, NS, glue and PTR answered by named, `named-checkzone` and `named-checkconf -z` pass, refused name servers; a WireGuard interface listened on once it gets its address, port 53 open on it only. A reboot smoke test for a VM is described in `tests/README.md`.

## [2.39.0] - 2026-12-12

IPv6 is blocked (issue #3). MADMIN does not support IPv6 yet: until now it let it through untouched, so a machine that got an IPv6 address (SLAAC from the provider or the hypervisor) answered on it with none of the firewall rules.

### Changed
- Nothing new reaches the machine or crosses it over IPv6, whatever the rules say. The machine's own IPv6 keeps working: loopback, replies to the connections it opens, the ICMPv6 a link needs (errors, neighbor and router discovery, MLD queries) and DHCPv6 replies.
- The same at boot, in the fail-closed table loaded before MADMIN starts.

### Upgrade notes
- After the update, IPv6 connections to the machine or through it are refused: a service reached over IPv6 (the panel, SSH, a VPN endpoint) has to be reached over IPv4. Connections already open stay up.

### Tests
- madmind: golden scripts with the IPv6 chain, the boot table, the chain name reserved in the IR. e2e: in network namespaces, IPv6 to the machine and through it refused even where an IPv4 rule accepts the port, echo requests unanswered, the machine's own IPv6 (neighbor discovery, its connections and pings) working.

## [2.38.1] - 2026-12-12

Fixes from the issues opened on GitHub (#1, #2, #4, #5). DNS 1.6.1, reverse proxy 1.8.1.

### Fixed
- DNS settings: a custom query ACL (addresses and networks) can be chosen and edited in the page. Until now the page showed it as "local networks" and a save replaced it.
- DNS settings: the interfaces the server listens on are chosen apart from who may query it ("all interfaces" or "selected only"). Choosing "everyone" no longer clears the selection, an empty selection is no longer saved as every interface ticked, and an interface that is missing right now stays selected.
- DNS: chosen interfaces with no address (missing, down) made named listen on every address. It now listens on 127.0.0.1 only until one of them has an address.
- DNS settings are checked by named-checkconf before they are saved: a refused value leaves both the saved and the running configuration as they were (as records already did).
- Reverse proxy: `satisfy` and `auth_basic` are refused in a host's custom configuration. `satisfy any` let either the users or the address rules of an access list suffice, `auth_basic off` lifted its password.
- User manual: typo in the login section.

### Changed
- Passwords need at least 12 characters (was 8), still with an uppercase letter, a digit and a special character. Existing passwords keep working; the rule applies when one is set or changed, installer included.

### Upgrade notes
- A host whose custom configuration contains `satisfy` or `auth_basic` is served without its custom configuration (logged), as for any refused directive: remove those lines and save it again.

### Tests
- Unit: listener addresses that never widen to any, ACL validation (custom lists, negation, length), password length, `satisfy` / `auth_basic` refused (backend and madmind). e2e: two unchanged saves of a custom ACL and an absent interface keep them, named.conf.options listens on 127.0.0.1 only, a refused value changes nothing.

## [2.38.0] - 2026-12-09

Phase 4, last block: MADMIN's backend runs without any privilege. Whatever needs root is asked to madmind over its socket, as typed requests.

### Changed
- `madmin.service` runs as the system user `madmin`: no capability, no new privileges, the system read-only, its own directories (`data`, `backups`, `uploads`) the only ones it can write. A backend made to run foreign code can no longer touch the system's files or commands directly.
- The backend listens on `/run/madmin/uvicorn.sock`, which only nginx and root can reach: until now any local user could call it on port 8000, around nginx and its limits, and choose the address the login limiter and the audit log see. Port 8000 on the loopback answers the health check only.
- New `madmin-prepare.service`, run as root before every start: it creates the user, gives it its directories (an instance updated from an earlier version, or rolled back and updated again, has root's files there), lets it read `etc/madmin.env` and points nginx to the socket.
- madmind answers root and the user `madmin`.
- `python -m core.manager` is still started by root and works as `madmin`, so what it writes belongs to the service.

### Fixed
- Deleting a firewall rule sometimes failed (error 500, the rule stayed): the counters stored every 5 minutes, or by the open firewall page, could add the rule's counter again halfway through the deletion.
- Two firewall changes at the same moment, or one during a rollback of commit-confirm, could wait for each other without end. They now queue.

### Upgrade notes
- The update and its rollback work as before. After a rollback nginx reaches the earlier version on port 8000 by itself.
- A person's account named `madmin` (uid 1000 or more) stops the update, which is undone: MADMIN needs that name for its service.
- A drop-in that moves the backups elsewhere (`MADMIN_BACKUP_DIR`) must also add that directory to `ReadWritePaths`, and give it to `madmin`.

### Tests
- Unit: the client's address on the socket, the health check alone over TCP, nginx moved to the socket and put back, ownership changed without following links. madmind: the user it answers. e2e: the process without capabilities, who reaches the socket, owners and modes, root's files given back at a start, the manager's command line, rules added and deleted in parallel while the counters are stored.

## [2.37.0] - 2026-12-09

Phase 4, fifth block: the files a configuration backup carries. The backend no longer reads or writes a module's certificates and keys (openvpn 1.13.0, strongswan 1.10.0, reverseproxy 1.8.0).

### Changed
- strongSwan's certificates and keys and the reverse proxy's certificates are read and written by madmind, by name and never by path (`module_files_read`, `module_files_write`). A private key is in the archive only sealed, as the VPN secrets already were: without a passphrase it restores only on the same machine. Archives from earlier versions still restore.
- Restoring strongSwan's certificates or keys restarts its service, which loads them only when it starts.
- A restored proxy certificate is kept apart from certbot's directories and served until certbot has its own. Those that earlier versions restored inside certbot's directories are moved at the first start.
- A server's easy-rsa folder from before 2.27.0 is read by madmind and then removed: at once when an earlier release had already taken it over, after 30 days otherwise (a rollback to a version before 2.27.0 needs it). From an old archive the PKI goes straight into the database, the folder is no longer put back on disk.

### Fixed
- A proxy certificate restored on another machine was never renewed, and asking for a new one failed because certbot found a directory it did not know: it is now issued again when it has less than 30 days left, or on request.

### Removed
- `irrecoverable_files` and `legacy_files` in the modules' manifests: `config_export.files` says that a module has files.

### Tests
- madmind: files read, sealed and written, easy-rsa folders read and removed, restored certificates served, replaced, revoked and moved. Unit: export and restore of the files, keys of another instance, old archives, the PKI from disk and from an archive. e2e: a backup restored after its files are lost, an archive in the old layout with an easy-rsa server.

## [2.36.0] - 2026-12-09

Phase 4, fourth block: the machine itself. What the manager agent does on the OS goes through madmind (`host_task`, `host_query`, `host_state`); the core runs no privileged command any more.

### Changed
- MADMIN's update from the manager: the release is downloaded to the data directory; madmind takes it by its id, checks hash and signature on a copy only root can write, and starts the updater on that copy.
- `os.refresh`, `os.upgrade`, `os.reboot`, the kernel's confirmation, the restart of services with outdated libraries and the time of the automatic updates: an action with typed values, never a package or a command. madmind itself checks that a service to restart is one needrestart lists.
- Support SSH (the manager's CA, the principals of an open grant) is written by madmind, which puts the files back when sshd refuses them.
- The SSH ports, needrestart and apt's simulation of an upgrade are read through madmind. Without its answer port 22 is taken as protected.
- The restart after a configuration restore goes through madmind.

### Removed
- The agent no longer installs the release's `/etc` files itself: every updater an instance can come from (2.11.0 and later) does it.

### Tests
- madmind: release taken, refused and started, OS actions, support SSH with sshd refusing. Unit: the agent's commands on the mock, SSH ports. e2e: an SSH login with a manager certificate accepted only while the grant is open, the automatic updates' time, releases refused (link, hash, signature).

## [2.35.0] - 2026-12-09

Phase 4, third block: what was left of the reverse proxy (module 1.7.0) goes through madmind. No module runs a privileged command any more.

### Changed
- The dedicated nginx instance's systemd unit, log rotation, directories and certbot's renewal hook are written and removed by madmind (`module_task`).
- Certificates: madmind runs certbot in a unit of its own, from the host's id and domains (`proxy_certificate`).
- The check of ports 80 and 443 (the panel's nginx, other processes) goes through madmind (`proxy_preflight`); when it cannot be done the view says so.
- The note of a port conflict is in the data directory, no longer in `/etc/madmin/reverseproxy`.

### Fixed
- The end of a certificate stayed the one of its first issue after certbot had renewed it, so the view and the "certificate expiring" events were wrong: it is read again from the files at every start and once a day.
- Revoking an expired certificate did nothing but remove it from the list, and certbot went on renewing it: it is now deleted all the same. When certbot cannot delete it the API says so and the certificate stays in the list.
- An nginx site listening on an address with port 80 or 443 (`listen 10.0.0.1:443`), or with its whole `server` block on one line, was not seen as a conflict.
- The first certificate issued for a host was not served until another change applied the configuration again.

### Removed
- The move from the layout before the dedicated instance (1.x): a 2.x installation never had it.
- The packages `apache2-utils`, Jinja2 and MarkupSafe: nothing used them any more.

### Tests
- madmind: certificates issued, listed and revoked with a fake certbot, the instance set up and removed, who holds the ports. Unit: the hooks, certificates and their end, the port check, the conflict's note. e2e: a certificate served on 443, renewed, refused and revoked, a conflicting site, the module deactivated and activated again.

## [2.34.0] - 2026-12-09

Phase 4, second block: the panel's nginx, root's crontab and packet captures go through madmind.

### Changed
- Panel port, public download port and certificate: madmind writes nginx's files from typed values, checks them with `nginx -t` and reloads (`panel`). When nginx refuses them every file goes back as it was.
- The panel's certificate and key are in `/etc/madmin/ssl` (the key readable by root only), no longer in the data directory. An existing instance moves them at the first start after the update; the old copies stay in `data/ssl` for a rollback.
- The self-signed certificate is now ECDSA P-256 with a subject alternative name, made without openssl.
- Scheduled jobs: madmind edits root's crontab and builds the command line (`cron`). A script must belong to root and be writable by root only, as must its directory; a job is not changed when the crontab was edited meanwhile. Other lines, plain comments included, are kept as they are.
- Packet captures: madmind runs tcpdump in a unit of its own for each capture (`capture_*`), keeps the pcap in its cache directory and stops a capture that nobody reads any more.

### Fixed
- A certificate with an EC key was refused at upload as not matching its key; a certificate and key that do not belong together now give a clear error (400) instead of an internal one.
- The list of scheduled jobs failed when root's crontab held a comment or a variable.
- A failed change of the public download port removed the working configuration of the previous one.

### Tests
- madmind: port, public site and certificate with nginx refusing them, crontab edits and refused scripts, capture limits and buffer. Unit: certificate and key checks, the crontab and capture services on the mock. e2e: the panel on another port and back, EC and RSA certificates, an older install's certificate moved, public downloads, a scheduled job, a capture with its pcap, one left by the browser.

## [2.33.0] - 2026-12-09

Phase 4 (the backend without privileges), first block: the system's own network and MADMIN's restart.

### Changed
- Netplan: MADMIN's files (`/etc/netplan/99-madmin-<interface>.yaml`) are written by madmind from typed values (`netplan_set`, `netplan_delete`), checked with `netplan generate` and put back when netplan refuses them; `netplan apply` too goes through madmind. The other netplan files are read through it as well: one that holds credentials (Wi-Fi, 802.1X, tunnels) is not given to the backend, so its interfaces show no configuration on the Network page.
- IP pools: the /32 addresses for the ARP replies are added and removed by madmind (`pool_addresses`). One it could not remove is still remembered as MADMIN's and tried again at the next apply.
- The panel's restart of MADMIN goes through madmind (`madmin_restart`).
- `MIN_UPGRADE_FROM` is 2.11.0: an instance on an earlier 2.x installs a release from 2.11 to 2.32 first.

### Removed
- `POST /api/services/{name}/start` and `/stop` (nothing used them: stopping MADMIN from its own panel leaves no way to start it again), and `nginx-revproxy` from the services that can be restarted there.
- The removal of MADMIN's iptables chains and ipsets left by a version before 2.11.0. At every start it also set iptables' INPUT and FORWARD policies to ACCEPT, whoever had closed them: on a machine where Docker runs next to MADMIN, Docker's `FORWARD DROP` now stays in force and blocks forwarded traffic until it is opened there.

### Fixed
- Traffic log: a connection opened right after the first rule that logs traffic was loaded could be missed.

### Tests
- madmind: netplan files written, refused and put back, files with credentials withheld, pool addresses one by one. Unit: the network service, the pools' state after a partial failure, the restart. e2e: a netplan file through the API, one refused because of another broken file, the addresses of a pool on a real interface, the restart from the panel.

## [2.32.0] - 2026-12-09

### Added
- WireGuard (1.13.0) and OpenVPN (1.12.0) servers: **NAT towards the LANs**, a switch per instance (create form and instance page, `nat_lan` in the API). Off, which is the default of new instances, devices on the internal networks see the VPN client's own address and only traffic leaving from the WAN is masqueraded. On, they see MADMIN's address, also for routes without an interface (before, those got NAT only when they left from the WAN). The change reaches the firewall at once, for new connections. Without NAT the LAN needs a way back to the VPN subnet when MADMIN is not its gateway: the info icon next to the switch says so.

### Changed
- Existing instances keep the NAT they had: the switch is on after the update (and after restoring an older archive) for a split tunnel with NAT towards private routes, and for a WireGuard instance with clients that have overrides or remote LANs. In this last case the NAT now covers every client of the instance, not just those. Schema steps `wireguard/0001` and `openvpn/0003`.

### Fixed
- WireGuard: the API left out `direction`, `site_to_site`, `site_to_site_lans` and the upstream fields of an instance. A client instance was shown as a server and the site-to-site switch always looked off.

### Tests
- Unit: NAT rules of full and split tunnels with the switch on and off, what an older instance keeps, the fields of the WireGuard API. e2e: a WireGuard client in a namespace reaches a LAN server with its own address, with MADMIN's when the switch is on, and an instance from before the column keeps its NAT after the update.

## [2.31.0] - 2026-12-09

Phase 3 closed: the modules write no system file and run no privileged command (the reverse proxy's unit, certificates and preflight are phase 4).

### Changed
- Activating and deactivating WireGuard (1.12.0), OpenVPN (1.11.0), IPsec (1.9.0), DNS (1.6.0) and DHCP (1.4.0) goes through madmind: new call `module_task` (`module`, `action` = `setup`, `migrate` or `purge`), never a path, a unit or a command from outside. madmind's sandbox is not widened: the work runs in a transient unit (`systemd-run`) that starts the same binary as `madmind module-task`. What a deactivation removes is unchanged (everything of the service, MADMIN's or not). One that could not finish says so in the deactivation's warnings.
- The one-time takeovers from older releases (wg-quick, swanctl files, old OpenVPN files, isc-dhcp-server) go through `module_task` too, and are tried again at the next start when madmind could not do them.

### Removed
- IPsec: the "Logs & Diagnostics" card of a tunnel and `GET /api/modules/strongswan/tunnels/{id}/logs` (they read the whole journal as root). Why an initiation failed is still in its answer, and SAs going up and down in Logs > Events.
- The modules' own `net.ipv4.ip_forward` files under `/etc/sysctl.d` (MADMIN's `99-madmin.conf` sets it) and `modprobe wireguard` (the kernel loads it with the first interface). Files written by earlier versions go when the module is deactivated.

### Tests
- madmind: each task on a directory of its own with fake commands (package files kept, a symbolic link removed but not its target, only named interfaces taken over, a serving Kea not stopped). Unit: every hook goes through madmind, takeovers once and again after a failure, no command left in the modules but `qrencode` and `dig`. e2e: five modules deactivated with leftovers planted, then activated again.

## [2.30.1] - 2026-12-09

### Fixed
- Commit-confirm: a firewall change that cut the panel off could still be confirmed. The browser's connection was already open and the ESTABLISHED rule keeps accepting it, so **Confirm** went through, the locking ruleset became the boot copy and the access was lost as soon as that connection closed. Confirming now asks madmind to judge the client's own connections to the panel as new ones under the ruleset on trial: when they would be dropped, or that cannot be known (a rate limit, an unknown interface), `POST /api/firewall/commit/confirm` answers 409, the change stays on trial and the banner explains why, with an explicit **Confirm anyway** (`{"force": true}`). Not checked: a client on loopback (always accepted) and IPv6 (not filtered by MADMIN).
- The banner no longer says "confirmed" when the change had already been rolled back by the time Confirm arrived.

### Changed
- madmind `sessions_list` takes `src`: only the connections that address opened.

### Tests
- Unit: the verdict on the panel's connections (other services ignored, port forward undone, several addresses), refusal, `force`, clients not checked. madmind: sessions of one address. e2e: a client in the lan namespace on one kept-alive connection is refused after its rule is turned off, the change stays on trial and rolls back; `force` confirms it.

## [2.30.0] - 2026-12-08

### Added
- Traffic log, FortiGate style: one row per connection, written when it ends. A **Log traffic** switch on ACCEPT policies, INPUT/FORWARD rules of the Advanced editor and port forwards (`log_traffic`). The rule gets a traffic id (1-65535, given once at apply, `traffic_id`) and a rule before it writes the id into ct mark bits `0x0000ffff` on the connection's first packet (policy NAT keeps `0x00ff0000`); a port forward marks through its FORWARD companion.
- madmind listens to conntrack DESTROY events (ctnetlink multicast, `ctlog.rs`, its own thread, subscribed again after an error) and records the marked connections: start and end, duration, protocol, addresses and ports, source NAT and destination NAT applied (from the reply tuple), packets and bytes each way, answered or not, fast path. Records go into a ring buffer (50000) read by the backend with a cursor (`traffic_read`); losses are counted and the reply says whether accounting and timestamps are on. madmind subscribes only while the loaded ruleset marks connections for the log (woken at once by the load: the kernel gives a connection its event slot only if someone listens when it is created, `nf_conntrack_events` = 2) and stays 10 min after the last logging rule went, so the marked connections still open are recorded; with no logging rule the kernel prepares no DESTROY message for it. The socket is read in batches (non-blocking, a pause of 100 ms between drains). A connection through the fast path is forgotten by the kernel ~30-40 s after its last packet (flowtable idle timeout, then CLOSE): its row arrives then and its end time and duration include that wait.
- madmind's unit turns on `nf_conntrack_acct` and `nf_conntrack_timestamp` (and loads `nf_conntrack`) before madmind starts, outside the sandbox (`ExecStartPre=+-`).
- The backend stores the records every 3 s in `fw_traffic_log`, partitioned by hour (`fw_traffic_log_YYYYMMDDHH`, shared `core/partitions.py`), with the rule found back from its traffic id; retention default 7 days. Rows are written with one COPY per batch (no ORM objects), the blocked packets too. Traffic ids go forward (the last given is kept, `last_traffic_id`; 65535 then the lowest free), so a late connection of a deleted rule is not counted for a new one. The blocked packets move to hour partitions too (the day partitions of 2.29.0 are read and dropped as before; an hour they cover gets none).
- Size cap of the traffic and blocked packets logs together, default 3 GB (`max_size_gb` in the traffic settings, 0.1-1000): every 5 min (with the retention) the oldest hours are dropped, whichever table and however recent, the current hour included, until they fit; logging never stops.
- The editors warn when traffic logging is turned on for a policy with neither port nor destination (one row for every connection it lets through), and offer to turn it off by itself after 1, 4, 8 or 24 hours (proposed: 24 h for such a policy). The end is kept in `log_traffic_until` (`log_traffic_hours` in the rule API, 1-24); every minute the rules past their end lose the log, the firewall is loaded again and an event `firewall.traffic_log_expired` is written. The backup carries the end time.
- Turning a traffic log on or off for an INPUT rule or a port forward no longer asks for a commit confirmation: like a log rule, its ct mark never decides a packet.
- Dashboard: the services status card is replaced by a **Firewall activity** chart (1h/6h/24h): active sessions (connections tracked by the kernel, with the table's maximum), connections logged and blocked packets logged per minute. One row a minute in `firewall_stats_history`, kept 24 h, `GET /api/system/firewall/history` (`firewall.view`). A saved dashboard layout keeps the card's place.
- New **Traffic** tab in the Logs page: range, filters (source, destination before or after NAT, port, protocol, rule), totals and top sources, destinations and ports by bytes, CSV export, retention and reader status.
- API: `GET /api/logs/traffic` (pages without a total), `/api/logs/traffic/stats`, `/api/logs/traffic/export`, `GET/PATCH /api/logs/traffic/settings`.

### Changed
- The sidebar logo and name are centred and no longer underlined.
- Core step `0005` adds `machine_firewall_rule.log_traffic` (off), `traffic_id` and `log_traffic_until`; the rules export and the backup carry `log_traffic` (the id is given again after a restore).

### Tests
- madmind: DESTROY event of a masqueraded connection read (tuples, NAT, counters both ways, start/stop), unmarked connection skipped, ring cursor, mark ids. Unit: when a rule is marked, mark rule keeping the match and the NAT bits, lowest free traffic ids, rows checked, ingest once with the cursor. e2e: a logging policy with NAT and a real connection from the lan namespace logged after it ends with source NAT, bytes both ways, start and duration, stats and export, accounting on; an unlogged policy's connection not recorded; traffic logging refused on a DROP. Unit: size cap dropping the oldest hours first, the current one included; hour partition names and spans, an hour inside a 2.29.0 day partition gets none; madmind subscribes only with traffic marks loaded; traffic log end from the hours, rules past their end turned off with a firewall load and an event; a traffic mark needs no commit confirmation, another mark does.

### Fixed
- The traffic ingest task is cancelled at shutdown (its variable was reused by the per-rule traffic sampling task).

## [2.29.0] - 2026-12-08

### Added
- Blocked packets log. A DROP or REJECT rule (filter INPUT, FORWARD policies, gateway exceptions) can log what it blocks: a new **Log** switch in the policy editor and in the Advanced editor (`log_blocked`). The implicit drops of INPUT and FORWARD can be logged too (settings of the new tab). Before each logged drop the firewall gets an NFLOG copy of its match, `log prefix "MB <rule> " group 1`, with its own rate limit (default 10/s, burst 20, per rule): over the limit packets are still dropped, only not logged. A log rule never needs a commit-confirm.
- madmind reads NFLOG group 1 over netlink (`nflog.rs`, its own thread, bound again after an error): time, rule, interfaces in/out, IPv4/IPv6 addresses, protocol, ports, TCP flags, ICMP type/code, length. Packets are kept in a ring buffer (20000) read by the backend with a cursor (`blocked_read`), as the events are; packets lost by the ring or the kernel are counted, a reader that cannot bind is reported (`firewall.blocked_log_failed` event).
- The backend stores them every 3 s in `fw_blocked_log`, a PostgreSQL table partitioned by day (`fw_blocked_log_YYYYMMDD`, made as packets arrive); retention (default 7 days) drops whole days, daily.
- New **Blocked** tab in the Logs page: range (1 h, 24 h, 7 days), filters (source and destination address or /8-/16-/24 network, port, protocol, rule), most blocked sources, ports and rules, CSV export, settings (implicit drops, limit, burst, retention; `firewall.manage`).
- API: `GET /api/logs/blocked` (pages without a total), `/api/logs/blocked/stats`, `/api/logs/blocked/export`, `GET/PATCH /api/logs/blocked/settings`.

### Changed
- Firewall IR: the `log` action takes an NFLOG `group` (a level or a group, not both). Core step `0004` adds `machine_firewall_rule.log_blocked` (off); the rules export and the backup carry it.

### Tests
- madmind: NFLOG packets read (IPv4 TCP, IPv6 ICMPv6 and extension headers, fragments, prefixes of others skipped), bind messages and acks, ring cursor; golden `log ... group 1`. Unit: log rule before a drop and its limit, rows checked and clipped, ingest once into the day partition, a log rule needs no confirmation. e2e: a logged DROP on INPUT with a real packet from the lan namespace stored with rule, interface and flags, the tracer passing over the log rule, stats and export, the day partition; the implicit FORWARD drop logged with both interfaces and turned off again.

## [2.28.0] - 2026-12-08

### Added
- Events: a log of what happened, beside the audit log of API calls, in three categories (users, system, modules) with info/warning/error levels. New **Events** tab, first in the Logs page, with filters (category, level, module, text), CSV export and settings.
- madmind records what it does on its own and what it sees change, in a ring buffer read by the backend with a cursor (`events_read`): its start, the firewall table changed from outside and loaded again (or not), an unconfirmed change rolled back on timeout or restart, charon restarted, Kea brought back in line; and, from a monitor every 10 s, interfaces up/down, WireGuard peers with or without a recent handshake, OpenVPN clients connected/disconnected and client instances up/down, IPsec SAs established/closed/renewed, DHCP leases new/renewed/ended. Stored with the cursor in one transaction: a restart of either side neither loses nor repeats them; events dropped from the ring are counted.
- The backend records logins, refused logins, lockouts, 2FA failures and changes, users and permissions, firewall versions, trial/confirm/rollback, sessions closed, captures started, modules activated/deactivated, backups and restores (manual and scheduled), MADMIN started/stopping/updated/rolled back, manager connection and support accesses, disk/RAM over 90% and back under 85%, and certificates or CRLs within 30 days of their end (OpenVPN CA, server and client certificates, CRL; reverse proxy certificates), checked daily.
- Modules name what an event is about (`hooks/describe_event.py`: WireGuard client from its key, OpenVPN instance, IPsec tunnel) and list what expires (`hooks/expiring.py`).
- Retention per category (default 365 days for users, 180 for system, 30 for modules) and the categories forwarded to syslog (RFC 5424, MSGID `EVENT`, same collector as the audit log): `GET/PATCH /api/logs/events/settings`.
- API: `GET /api/logs/events` (filters, pages), `/api/logs/events/facets`, `/api/logs/events/export`.
- Modules: WireGuard 1.11.0, strongSwan 1.8.0, OpenVPN 1.10.0, reverse proxy 1.6.0 (event hooks).

### Tests
- madmind: ring cursor and loss, monitor changes (links, WireGuard, OpenVPN, IPsec, leases, first picture quiet), interfaces from sysfs, request checks. Unit: event rows built and clipped, emit never raising, ingest exactly once with the cursor, lost events, disk/RAM thresholds, syslog frame, version order. e2e: madmind and MADMIN start recorded, refused login, interface down seen by madmind, firewall changed from outside and repaired, filters and settings.

## [2.27.0] - 2026-12-08

### Security
- The OpenVPN PKI is kept by madmind. madmind creates the CA (ECDSA P-256), signs server and client certificates, signs the CRL and generates the tls-crypt-v2 server key (`pki_create_ca`, `pki_issue`, `pki_crl`, `pki_tls_server`). The database keeps certificates and CRL as PEM and every private key only sealed (`ovpn_ca_key`, `ovpn_server_key`, `ovpn_client_key`, `ovpn_tls_server`); the CA key never leaves madmind open. No easy-rsa, no openssl and no key file in the backend any more.
- A client's `.ovpn` profile is composed by madmind (`ovpn_profile`), with a tls-crypt-v2 client key generated for it: the only place a key leaves open, and only the client's own (a server key cannot be rendered into a profile).
- madmind writes the server's PKI files from the spec (`ovpn_apply`): keys 0600, certificates and CRL 0644, folder 0755. A new CRL (revoked client) is read by OpenVPN at the next connection, without a restart; a renewed server certificate restarts the server.

### Changed
- New server keys are ECDSA P-256; CAs taken over from easy-rsa (RSA) keep signing, and their CRL carries the CA's own key identifier.
- Instances from before this version are taken over once at startup and after a restore (`pki.migrate_from_files`): CA, server certificate and key, the clients' certificates and keys, revoked serials from `index.txt` and the tls-crypt-v2 key go into the database, keys sealed. The easy-rsa folders stay on disk for a rollback (removed in a later version) and archives from before this version still restore them (manifest `config_export.legacy_files`).
- OpenVPN module 1.9.0: step `0002` adds the PKI columns (`ca_cert`, `ca_key`, `server_cert`, `server_key`, `server_serial`, `tls_server_key`, `crl`, `crl_next_update`, `crl_number`, `revoked_serials`; clients `cert`, `key`, `cert_serial`); the `easy-rsa` package is no longer a dependency; new archives carry the PKI in the module's rows and no files.
- madmind: `rcgen` and `x509-parser` for X.509; the ISC license is allowed (`ring`, `untrusted`).

### Tests
- madmind: new CA, server and client certificates verified with `openssl verify`, CRL with revoked serials (`-crl_check`), an easy-rsa style RSA CA signing and listing in its CRL, refused requests, scratch folder private and removed, PKI file modes, CRL change without restart. Unit: PKI flow through the mock (create, issue, revoke, CRL number, renewal, profile), a server key refused in a profile, easy-rsa parsing (text dump, `index.txt`), specs with a sealed PKI and refusing a missing or plain one. e2e: PKI sealed in the database, file modes, `openssl verify` of the server certificate against the CRL, a real client connected with the madmind profile, revoked client in the CRL and refused without a restart.

## [2.26.0] - 2026-12-08

### Security
- VPN secrets are no longer stored in the clear. WireGuard private and pre-shared keys, IPsec pre-shared keys, and the private key, TLS key and password of imported OpenVPN profiles are kept in the database only as blobs sealed by madmind with a key that only madmind holds (`/var/lib/madmind/secrets.key`, 0600, created at first start; ChaCha20-Poly1305 with the key id and the kind of secret authenticated). The backend cannot open them: madmind opens them in `wg_apply`, `ipsec_apply` and `ovpn_apply`, and refuses a value that is not sealed, is of another kind or under another key.
- WireGuard keys are generated by madmind (`secret_generate`); a typed PSK or an imported profile is sealed by madmind (`secret_seal`). Imported WireGuard profiles are stored without `PrivateKey`/`PresharedKey`; imported OpenVPN profiles with their `<key>` and `<tls-*>` blocks sealed.
- A WireGuard client's profile (download, QR code, email link) is composed by madmind (`wg_client_config`) with the client's sealed keys; a blob of an interface's own key can never be rendered into a profile.
- madmind's state files with secrets (`wireguard.json`, `ipsec.json`, `openvpn.json`, `revproxy.json`) are sealed with the same key; files written before are still read.
- Existing plain values (rows from before this version, or restored from an older archive) are sealed at startup and after a restore.

### Changed
- Backup: an archive encrypted with a passphrase (configured passphrase, manager backups) carries madmind's key (`core/madmind_secrets.json`), so a restore on another instance seals the secrets again under the local key (`secret_reseal`). Without a passphrase, sealed secrets restore only on the same machine; elsewhere they are emptied with a warning and the VPNs concerned have to be set up again.
- Modules: WireGuard 1.10.0, strongSwan 1.7.0, OpenVPN 1.8.0 (step `0001`: the profile password column becomes `TEXT`, a sealed value is longer than 255 characters).
- The OpenVPN PKI (easy-rsa CA and keys) stays in the backend; it moves to madmind in a later version.

### Tests
- madmind: sealing and opening (kinds, foreign key, tampering), WireGuard keys (RFC 7748 vector), key file, reseal, sealed state files, request fields opened or refused, client profile rendering. Unit: backend helpers, mock sealing as madmind does it, specs refusing plain, mis-kinded or foreign secrets, sealed OpenVPN profiles, client profile, backup reseal (archive key, no key, secrets inside a profile). e2e: keys and PSK sealed in the database, state files sealed, `secrets.key` mode, WireGuard profile still usable by a real peer, OpenVPN client connected with its sealed profile.

## [2.25.0] - 2026-12-08

### Changed
- Reverse proxy (module 1.5.0): the configuration of the dedicated nginx instance is written by madmind. madmind gets the desired set (`proxy_apply`: proxy hosts with domains, upstream, options, access list, certificate yes/no and custom directives; access lists with bcrypt users and allow/deny rules) and writes `nginx.conf`, the ACME catch-all, one vhost per host, one snippet and one htpasswd file per access list under `/etc/nginx-revproxy`. The backend no longer renders nginx files nor runs `nginx -t` or reload.
- Before the files nginx reads are replaced, the same set is checked with `nginx -t` on a copy, run in a transient unit (`systemd-run`) with the network nginx needs to resolve upstream names; then the instance is started, reloaded or stopped, and the previous files are put back when nginx does not take the new ones.
- A host change nginx would refuse (unknown directive, upstream name that does not resolve) is refused before it is saved, with the file and line of the error; before, the row was rolled back only after rendering on disk.
- Certificate paths are derived by madmind (certbot's `madmin-<id>` lineage): a host whose certificate files are missing (e.g. after a restore on another machine) is served over HTTP only instead of making nginx refuse every host.
- Restored or older rows are checked again in Python and in madmind: a bad domain, user or rule is left out and logged; a host whose access list cannot be used is not served (never without the protection it was given).
- Custom nginx configuration: the same check in Python and in madmind; whitespace nginx does not split on and control characters are refused, and a directive name must be ASCII before it is compared.
- IPv6 upstream addresses are written in brackets (`proxy_pass http://[fd00::5]:8080`); HTTP/2 uses the `http2 on` directive.
- The instance comes back at boot from madmind's own copy (`/var/lib/madmind/revproxy.json`). Unit, logrotate, renewal hook and certbot stay in the backend.
- madmind unit: `ReadWritePaths=-/etc/nginx-revproxy`.

### Tests
- madmind: values, custom directive check (same cases as the backend's), whole-set check, rendering (TLS, redirect, IPv6 upstream, access list snippet, htpasswd), nginx errors, the instance following the set (start, no-op, reload, refused by `nginx -t` with nothing installed, missing certificate, reload refused with the files restored, files removed, stop). Unit: values as madmind checks them, access lists and hosts built from the rows, bad rows left out or refused, mock round trip, more refused snippets. e2e: a host behind an access list (401, 200 with credentials), files and modes, changes refused by `nginx -t` before the commit, a custom header served after the reload, the instance started again by madmind, files removed with host and list.

## [2.24.0] - 2026-12-07

### Changed
- DHCP (module 1.3.0) runs on Kea DHCPv4 through madmind; isc-dhcp-server, deprecated in Ubuntu 26.04, is no longer used. madmind gets the desired configuration (`dhcp_apply`: subnets with pool, gateway, DNS, domain, lease times, options and reservations; global options), writes `/etc/kea/kea-dhcp4.conf` as serialized JSON, has the running Kea test it on its control socket before replacing the file, then reloads it, or starts or stops `kea-dhcp4-server`. When Kea refuses it the previous file is put back. The backend no longer writes DHCP files nor runs dhcpd or systemctl for it.
- Every change to subnets, reservations and options is applied at once: a running Kea reloads without dropping leases (before, changes waited for "Apply configuration", which restarted the server). `/status` reports why Kea refused the last configuration (`error`).
- DHCP options use Kea's names, and each value is checked against the type Kea gives the option (an address option takes addresses only): one bad value can no longer stop the whole configuration. Values in the dhcpd form (quoted text, space-separated lists) are converted; options Kea does not know are left out and logged.
- A max lease time below the lease time is raised to it (Kea requires it).
- Interfaces not present (a VLAN not up yet) are left out of Kea's configuration and added as soon as they appear; madmind checks every 15 s and starts Kea again if it stopped.
- A started server comes back at boot from madmind's own copy (`/var/lib/madmind/dhcp.json`), without the backend; Kea's own start at boot is disabled.
- Leases and state come from Kea's control socket through madmind (`dhcp_leases`, `dhcp_status`); `/config/preview` shows Kea's configuration.
- Restore: the restored rows are the desired state (checked again in Python and in madmind); the module now has a `post_restore` hook.
- First start after the upgrade: isc-dhcp-server is stopped and disabled, Kea takes over; clients renewing keep their address when it is free in the pool. Kea is installed by the update (`kea-dhcp4-server`); the pip package `jinja2` is no longer needed by the module.
- madmind unit: `ReadWritePaths=-/etc/kea` and `CAP_DAC_OVERRIDE` (`/etc/kea` and `/run/kea` belong to `_kea`).

### Tests
- madmind: Kea's configuration, interfaces not present left out, Kea following the configuration (start stopping isc-dhcp-server, no-op, test + reload, refused by Kea with the file kept, restart, stop, refused at start), leases, the watcher reloading when an interface appears and starting a stopped Kea. Unit: option values against Kea's types and their conversion, stable subnet ids, subnets and reservations built from the rows, bad rows refused or left out, leases, mock round trip. e2e: a client in a namespace gets an address of the pool and its lease is listed, a reservation served after the reload, a bad option refused, Kea started again by madmind, stop.

## [2.23.1] - 2026-12-07

### Fixed
- IPsec: starting a tunnel whose peer is unreachable showed charon's last log line ("establishing IKE_SA '...' failed") when charon gave up before logging a retransmit; it now says the peer does not answer, as for a silent peer.

### Tests
- Unit: the cause of a failed start read from charon's log.

## [2.23.0] - 2026-12-07

### Changed
- DNS (module 1.5.0) runs through madmind: the backend no longer writes BIND files nor runs systemctl. madmind gets the desired configuration (`dns_apply`: options, master zones with their records, forward and stub zones), writes `named.conf.options`, `named.conf.local` and the zone files from typed values, checks them with `named-checkconf` / `named-checkzone` before they replace the files named reads, and starts, reloads or stops `named.service`. When named does not take the new files the previous ones are put back.
- A zone's SOA serial goes up only when its content changes; a no-op apply leaves files and named alone.
- A record is checked by madmind before it is committed (`dns_check`, the same checks, nothing changed): one named-checkzone refuses (a CNAME next to other data, for instance) is refused with the reason.
- A started server comes back at boot from madmind's own copy (`/var/lib/madmind/dns.json`), without the backend; a stopped one stays stopped.
- Restore: the restored rows are the desired state (checked again in Python and in madmind, a bad zone or record left out and logged); the module now has a `post_restore` hook.
- First start after the upgrade: madmind rewrites the BIND files; the serial of each zone becomes the current time (still higher than before).
- Disabling the module sends an empty configuration first (MADMIN's zones gone from named.conf.local).
- madmind unit: `ReadWritePaths=-/etc/bind`. The pip package `jinja2` is no longer needed by the module.
- madmind: file writes and command runs shared by OpenVPN and DNS (`sysutil.rs`).

### Tests
- madmind: configuration and zone files, TXT chunks and escapes, serial moving only on change, named following the configuration (start, no-op, reload, restart, stop, bad zone refused with the old files kept). Unit: options, allow-query and forwarders filtered, zones and records built from the rows, bad rows refused or left out, replies, mock round trip. e2e: a zone and its records served by named, files 0644 with madmind's header, serial unchanged on a no-op and moved by a change, a CNAME next to an A refused before commit, named started again by madmind, stop, zone file removed on delete.

## [2.22.0] - 2026-12-07

### Changed
- OpenVPN (module 1.7.0) runs through madmind: the backend no longer writes OpenVPN configurations nor runs systemctl. madmind gets the desired instances (`ovpn_apply`), writes each server configuration and its client-config-dir, or each imported client profile and its files, from typed values (nothing the caller sends becomes a directive of its own), and starts, restarts or stops the `openvpn-server@` / `openvpn-client@` units. A file is rewritten only when its content changes; a CCD file alone (a client added or revoked) does not restart the server.
- A running server whose configuration changed (routing, DNS, site-to-site, a client's remote LANs) or whose certificate was renewed is restarted; its clients reconnect on their own. Before, the new routes waited for a manual restart.
- Started instances come back at boot from madmind's own copy (`/var/lib/madmind/openvpn.json`, 0600), without the backend. An imported client profile is started and kept enabled.
- Connected clients, upstream state and traffic come from each instance's management socket through madmind (`ovpn_status`), no longer from status files.
- A revoked client is disconnected through madmind (`ovpn_kill` on the management socket).
- A renewed CRL no longer restarts the server: OpenVPN reloads the file when it changes.
- Restore: the restored rows are the desired state (checked again in Python and in madmind).
- First start after the upgrade: instances whose unit runs are marked enabled (an import did not record it), stale files the backend wrote are removed, and a running instance restarts once on the configuration madmind writes.
- madmind unit: `ReadWritePaths=-/etc/openvpn`.

### Fixed
- The CCD file of a client carried a fixed /24 mask instead of the instance subnet's.
- Changing the routing of a server dropped the `route` lines of the clients' remote LANs; a client with remote LANs wrote the server configuration to a path OpenVPN never reads.

### Tests
- madmind: server and client configurations, CCD files, units following the set (start, no-op, CCD only, restart on a route or a revision, stop, removal; key 0600, CCD directory 0755), management answers and socket. Unit: instances built from the rows, bad rows refused, bad clients left out, directives of an imported profile ignored, status shapes, kill. e2e: a client in a namespace connects with its profile from the API and gets its CCD address, a second client does not drop it, a revoked one is disconnected, the unit started again by madmind, stop and delete; an imported profile connected to an upstream server in a namespace.

## [2.21.0] - 2026-12-07

### Changed
- IPsec (module 1.6.0) runs through madmind, without swanctl files and without the swanctl command: madmind gets the desired connections (`ipsec_apply`) and loads them, with their pre-shared keys, into charon over its VICI socket. A connection unchanged is not reloaded (its SAs stay up); the connections and keys of MADMIN's no longer wanted are terminated and unloaded, charon's other connections are left alone. Start, stop and status also go through madmind (`ipsec_initiate` with charon's negotiation log for the error shown, `ipsec_terminate`, `ipsec_status`).
- Started tunnels come back on their own after a restart of strongSwan or of the machine: madmind keeps the last set (`/var/lib/madmind/ipsec.json`, 0600) and loads it again whenever charon starts, without the backend.
- A tunnel without an enabled Child SA is no longer loaded (it carried no traffic).
- Restore: the restored rows are the desired state, every value checked again in Python and in madmind; nothing is written to disk.
- First start after the upgrade: the `madmin_*.conf` files under `/etc/swanctl/conf.d` are removed (connections and keys now live in charon through madmind). Certificates under `/etc/swanctl/x509*` stay, loaded by strongswan.service.
- The pip package `vici` is no longer needed.

### Fixed
- IPsec logs: the tunnel's lines were searched under a wrong connection name (only the peer address matched).
- Child SAs of different tunnels with the same name were shown as up together.

### Tests
- madmind: VICI encoding and decoding (cut or nested messages are errors), a streamed command against a fake charon, the load-conn message, SAs of madmind's connections only, state file 0600, a set deferred while charon is down. Unit: connections built from the rows, bad rows refused, status shapes, initiate outcomes. e2e: a tunnel loaded into the real charon with no file written, start, stop, loaded again after strongSwan restarts, unloaded on delete.

## [2.20.0] - 2026-12-07

### Changed
- WireGuard (module 1.9.0) runs through madmind, without wg-quick and without configuration files: madmind gets the desired interfaces (`wg_apply`) and creates links, keys, peers, addresses, routes, policy-routing rules for a tunnel taking the default route, and DNS servers (systemd-resolved) over netlink. Changes are applied by difference: adding or removing a client does not drop the other clients' sessions (no more `wg syncconf` on a rewritten file).
- Started instances come back at boot from madmind's own copy (`/var/lib/madmind/wireguard.json`, 0600), before the backend.
- Keys are made in process (X25519, `cryptography`), no `wg genkey`; live status (handshakes, traffic) comes from madmind (`wg_status`).
- Restore: the restored rows are the desired state (checked again in Python and in madmind), nothing is written to disk.
- An imported client profile is started and kept enabled, so it comes back after a restart.
- First start after the upgrade: the interfaces brought up by wg-quick are taken down by it once and recreated by madmind; the old `.conf` files stay for a rollback.
- madmind unit: `ReadWritePaths` for `net.ipv4.conf.all.src_valid_mark` only (wg-quick's setting for a tunnel taking the default route).

### Tests
- madmind: set-device messages (diff, chunking of large peer sets, a peer split across dump messages), routes, rules, links, addresses, state file. Unit: interfaces built from the rows, bad rows left out, keys (RFC 7748 vector), status shapes. e2e: a handshake from a namespace with a profile from the API, a second client without dropping the first, the interface back after madmind restarts, stop; an imported client profile with its route and DNS.

## [2.19.0] - 2026-12-07

### Changed
- Rules that never decide anything (badges *Mai raggiunta*, *Duplicata*, *Già coperta*, port forwards blocked by a policy, *NAT sostituito*) are found by madmind on the ruleset of the current configuration (`firewall_shadow`), as the kernel evaluates it: across Forward groups (a rule of *eth1 → any* covering one of *eth1 → eth0* below it), from the gateway exceptions to Input, through module chains (a module rule after a conditional `return` covers nothing). Interface patterns (`eth+`), literal networks and ranges are compared exactly; address objects by name; a rate-limited rule never covers another. The NAT of a policy is matched to its forward rule through its connection mark, so an Advanced NAT rule overriding it is found as before.
- `core/firewall/shadow.py` is gone: no firewall semantics left in Python.

### Tests
- madmind: catch-all drop, sets and limits, forward groups and returns, policy NAT and port forwards, interface patterns. Unit: the findings on the rows. e2e: a narrower accept under a wider one and a port forward blocked by a forward DROP, on the real IR.

## [2.18.3] - 2026-12-07

### Fixed
- Frontend test of 2.18.2: it moved on before the SPA had started the dashboard; it now waits for the dashboard's widgets request, holds it, opens the firewall page and only then lets the widgets arrive.

## [2.18.2] - 2026-12-07

### Fixed
- A page could be covered by the dashboard: a dashboard still waiting for its widgets when the user moved on wrote itself over the next page (seen as a firewall page replaced by the dashboard a moment after opening it). Each route now renders into an element of its own, and a view that is no longer current is dropped.
- Frontend tests: an API answer 401 fails the test (the SPA would go back to the login).

## [2.18.1] - 2026-12-07

### Fixed
- Frontend tests: one login for the whole run (the token placed in localStorage), one test for the login form. A login per test went past nginx's limit on `/api/auth/token` (10 a minute, burst 10) once the tracer test was added.

## [2.18.0] - 2026-12-07

### Changed
- Simulate packet runs in madmind (`firewall_trace`) on the ruleset of the current configuration, with the same evaluation the Active sessions use: the port forward of prerouting, the routing decision, input or forward, then the source NAT of postrouting. Module chains (WireGuard, OpenVPN, IPsec, DNS) are now simulated too and shown as "module chain" steps; a decision taken by a module, by gateway protection or by a REDIRECT companion is named. A rule whose match cannot be known (a rate limit) is passed over and noted; when one decides, the result is uncertain (yellow).
- `core/firewall/flowmatch.py` (the Python evaluator) is gone: no firewall semantics left outside madmind's compiler and evaluator.

### Tests
- Unit: the tracer's mapping (rule ids, module steps, automatic decisions, policy NAT). e2e: the tracer agrees with real traffic (INPUT implicit drop then the rule, policy NAT leaving with the WAN address, port forward and its companion). Frontend: the panel on a loopback packet.

## [2.17.1] - 2026-12-07

### Fixed
- e2e: the boot copy check expects the ruleset without the fast path; the throughput benchmark is written to the job log (its own step) instead of a print pytest swallowed.

## [2.17.0] - 2026-12-07

### Added
- Forwarding fast path (nftables flowtable): forwarded TCP and UDP connections, once established, are moved to `flowtable fastpath` and their packets skip the chains (the decision was taken on their first packets). Devices: physical NICs, VLANs, bonds, veth; left out: VPN devices (WireGuard, OpenVPN), tunnels, bridges, loopback; connections IPsec encrypts or decrypts stay on the normal path. NAT is kept. `FIREWALL_FLOWTABLE=false` turns it off. A new interface joins within a minute (the IR carries the device list).
- madmind: the flowtable in the IR (`flowtable.devices`, concrete names, a forward base chain required), only devices present at load (one missing would fail the whole transaction, also on drift repair); the boot copy is compiled without it, since at boot a VLAN or renamed device may not exist yet. Sessions report `offloaded`; the Active sessions panel shows a **fast path** badge.
- e2e: two lan clients behind an ACCEPT for one and a DROP for the range placed below it: closing the DROP's sessions closes only the other client's (chain order respected); an iperf3 flow offloaded and still masqueraded; throughput lan→wan with and without the fast path printed in the log.

### Changed
- Forward rule counters count only the first packets of each fast-path connection; total bytes are in Active sessions.

## [2.16.0] - 2026-12-07

### Added
- Active sessions: the rule behind a verdict is a link. It closes the panel and highlights the rule's row (its chain tab opened, Advanced shown when the current view does not have it); port forward companions, REDIRECT accepts and the implicit drops lead to their rows. Engine built-ins and module rules have no row and stay plain text.

## [2.15.3] - 2026-12-07

### Changed
- Active sessions: local traffic (127.0.0.1 → 127.0.0.1) is hidden by default, with a switch to show it. Every API call is a new nginx → backend connection on 127.0.0.1:8000 that stays in TIME_WAIT for about two minutes, so the panel's own polling filled the list.

## [2.15.2] - 2026-12-07

### Fixed
- madmind: on an instance updated to 2.15, the confirmed ruleset's IR (`firewall.json`, what sessions are judged by) was written only at the next real change; a restart of madmind before it left the sessions without a judge. An unchanged apply now saves it when missing.

## [2.15.1] - 2026-12-07

### Fixed
- e2e: the DROP of the session flush test matched a literal source address, which rules refuse (address objects only); it matches the interface now.

## [2.15.0] - 2026-12-07

### Added
- Sessions through madmind (ctnetlink, no `conntrack` CLI): madmind reads the IPv4 connection table and judges each connection against the ruleset it loaded, as if it started now: prerouting DNAT/redirect, the routing decision (main table), then input or forward, jumps followed, **module chains included** (VPN, DNS). A rate limit, an interface without a route or an unknown set make the verdict uncertain, never closed. Calls `sessions_list`, `sessions_select` (preview or close, by decision and by rule, client addresses protected), `sessions_close`. The confirmed IR is kept next to the boot copy (`/var/lib/madmind/firewall.json`), so the judge is right after a restart or a rollback.
- Firewall ⋮ menu → **Active sessions**: the open connections with state, traffic and verdict (allowed with its rule, not allowed, uncertain, outbound), filter by address/port and verdict; with `firewall.manage`, close one or every one not allowed (preview first). The client's own connections cannot be closed.
- After **Confirm** of a change on trial, the banner offers to close the connections the new rules no longer allow.
- API: `GET /api/firewall/sessions`, `POST /api/firewall/sessions/close`.
- Tests: Rust unit tests (netlink encoding/parsing, evaluator, selection), e2e with real held TCP connections in netns (verdict and rule, closed by hand, closed after the rule goes, flush of a DROP placed above the ACCEPT), frontend panel test.

### Changed
- `POST /rules/{id}/flush-conntrack` and `POST /sessions/revoked` use madmind instead of the Python chain simulation (`flowmatch.py`, now only the packet tracer): module chains count, and the DNAT target is known from the entry. `/sessions/revoked` no longer needs the rule as it was: it closes every connection the loaded rules deny (the old fields are accepted and ignored).
- madmind: the boot copy's temporary file is named per file.

## [2.14.0] - 2026-12-07

### Changed
- Firewall UI: fewer buttons. The hub toolbar keeps the Standard/Advanced switch and Objects; packet tracer, traffic capture, ruleset preview and versions are in a ⋮ menu. Advanced: New rule stays, gateway access, export and import go to a ⋮ menu; each rule keeps Edit, the rest (terminate sessions, capture, duplicate, delete) is in its ⋮ menu, as in Standard.
- Configuration versions kept: 100 instead of 500, configurable with `CONFIG_VERSIONS_KEEP` (10..1000). Pruning never removes a version on trial or the last confirmed one (the rollback base). The archive keeps the same number. Measured on the test VM: about 1 kB per version with a few rules (PostgreSQL compresses the state), a few tens of kB with hundreds.
- Versions panel: a version whose previous one was pruned says so instead of failing.

## [2.13.0] - 2026-12-07

### Changed
- Firewall versions panel: **Changes** shows a GitHub-style unified diff against the parent version (hunks with `@@` ranges and the section they are in, line numbers, red/green lines) instead of JSON items. Each rule is one line in nft syntax, the same as the rule editor's preview (`views/firewall/nft-text.js`, shared with the editor), grouped by table/chain in evaluation order, then forward groups, address objects, groups and IP pools.

### Added
- Frontend test: the versions diff shows the nft line of an added rule.

## [2.12.2] - 2026-12-07

### Security
- madmind: serde_json 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, RawValue from a Map skips validation; RUSTSEC-2026-0650, stack overflow past the nesting limit with crafted RawValue input), minimum raised in the crates' `Cargo.toml`. madmind does not use `RawValue`; `cargo deny` in CI refused the lock.

## [2.12.1] - 2026-12-07

### Fixed
- Installer: the default firewall rules and the managed LAN, applied with the admin's token, were left on trial and undone at the next restart of MADMIN (or after 2 minutes), back to the configuration before them. The installer now confirms them.
- madmind test formatting (rustfmt).

### Changed
- e2e: a restart of the MADMIN service while a change is on trial (madmind is `PartOf=madmin`, an update restarts it too) is checked to end it with the confirmed configuration, in the table and in the database; documented in the user manual.

## [2.12.0] - 2026-12-07

Commit-confirm for the firewall: a change that can cut off access to the machine is loaded on trial and undone by madmind unless it is confirmed in time.

### Added
- madmind: `firewall_apply_pending` (ruleset + `confirm_timeout`, 10..3600 s), `firewall_confirm`, `firewall_rollback`; `firewall_status` reports `pending_until` and `last_commit` (outcome confirmed / rolled_back, reason request / timeout / restart). While a ruleset is pending the boot copy stays the last confirmed one; madmind loads it again at the deadline (own timer, checked every second), on rollback, or when it starts with a ruleset still pending (marker `/var/lib/madmind/firewall.pending`).
- Backend (`core/firewall/commit.py`): a change made by a user (not the system, a backup restore or a manager command) that changes the input, gateway or prerouting chains or any address set is applied pending (`FIREWALL_CONFIRM_TIMEOUT`, default 120 s). Its configuration versions are `pending` until madmind confirms or rolls back; after a rollback the firewall configuration of the last confirmed version is written back to the database and recorded as a `rollback` version. No ruleset is loaded while madmind has rolled back and the database is not settled yet. Settled at startup before the first apply, and by a watcher.
- API: `GET /api/firewall/commit`, `POST /api/firewall/commit/confirm`, `POST /api/firewall/commit/rollback`; `POST /api/config/versions/{n}/restore` (rollback N: the firewall configuration of version n applied as a new version; 409 while a change is pending).
- UI: banner on every page with the countdown, Confirm and Cancel (`commit-banner.js`); **Versions** panel in the firewall hub (status, changes against the parent, restore).
- Tests: unit (`test_firewall_commit.py`, madmind pending/confirm/rollback/restart), e2e `test_commit.py` (confirm, rollback, timeout, backend restart while pending, restore), frontend banner. The other e2e and frontend tests confirm a trial left by a test (`conftest.py`).

### Changed
- `apply_rules()` takes `message` and decides confirm from the version kind and the actor; the backup import functions for firewall rules, objects, pools and sections also take the data directly (used by the restore).

## [2.11.1] - 2026-12-07

### Fixed
- e2e `test_input_builtins`: the input chain starts with the IPv6 accept (`MADMIN_IPV6_UNMANAGED`) before the built-ins; the test now skips it like the jumps.

## [2.11.0] - 2026-12-06

nftables is the only firewall engine. iptables, ipset and iptables-persistent are gone from MADMIN, modules included.

### Changed
- The ruleset (core and modules) is always built as typed IR and loaded by madmind as table `inet madmin`; `FIREWALL_ENGINE` no longer exists (a line left in `madmin.env` is ignored).
- Modules never call the firewall. Their chains come only from `hooks/firewall_ir.py`; a committed transaction that writes a module table, `module_chain` or `installed_module` asks for the ruleset to be rebuilt (loaded within about a second when it changed; `core/firewall/triggers.py`). The rebuild every minute stays, for state outside the database (interface addresses).
- WireGuard 1.8.0, OpenVPN 1.6.0, strongSwan 1.5.0, DNS 1.4.0, reverse proxy 1.4.0: their iptables code removed (instance, group, client and Child SA chains, NAT exemptions, the reverse proxy's chain at import). Their chains were checked identical to the `firewall_ir` hooks in e2e before the removal (same chains, rules and jumps; WireGuard, OpenVPN, strongSwan). `on_disable` no longer touches iptables: the module's chains leave the ruleset with the module.
- Address objects and groups are nft sets of the table: no ipset, no background fill; a change reloads the table, the daily FQDN/geo refresh too.
- Module chain priorities: the new order is loaded after the commit (no iptables jump rebuild).
- `madmin-firewall-boot`: madmind's boot copy, or the fail-closed table loaded with `nft` when madmind is missing or fails; no iptables guard.
- Installer: `nftables`, `conntrack`, `tcpdump`; no `iptables`, `iptables-persistent`, `ipset`. Uninstall removes the table and its boot copy and leaves other rules alone (it used to flush every iptables rule).
- Firewall UI: the ruleset preview shows the nftables script only; the rule editor previews the rule in nft syntax. The dashboard shows madmind instead of iptables.

### Removed
- `core/firewall/iptables.py`, `run_safe`, the iptables builder (`build_ruleset`) and `GET /api/firewall/preview` (iptables-restore text); `GET /api/firewall/preview/nft` stays.
- e2e: the engine switch steps (`test_engine_back.py`).

### Upgrade
- An instance on the iptables engine (2.10.0 default) is moved at the first load after the update: MADMIN's iptables chains and jumps and its ipsets are removed, the INPUT/FORWARD policies opened, `/etc/iptables/rules.v4` written again without them and `ipsets.conf` removed. Rules of other tools stay. The packages are not removed.

## [2.10.0] - 2026-12-06

madmind loads the firewall with nftables when `FIREWALL_ENGINE=nftables` (in `/opt/madmin/etc/madmin.env`). iptables stays the default until 2.11.0 removes it.

### Added
- madmind `firewall_apply`: the IR (core and modules) checked, compiled and loaded with `nft -f` as table `inet madmin` in one transaction. Nothing changes when the same ruleset is already loaded and intact; a refused one leaves the previous ruleset in place. The loaded script is kept as the boot copy `/var/lib/madmind/firewall.nft` (0600).
- madmind repairs the table: every 30 s it compares the table with what it loaded, and loads it again when someone changed or deleted it (`firewall_status` counts the repairs).
- `madmind fw-boot`: `madmin-firewall-boot` loads the boot copy before the network comes up, or a fail-closed table (loopback and established flows only) when there is none or it does not load. Without a boot copy the iptables guard runs as before.
- madmind `firewall_counters`, `firewall_clear`, `firewall_status`; `GET /api/firewall/engine`.
- Under nftables the modules' iptables and ipset calls run nothing and ask for the ruleset to be built again (loaded when it changed, within about a second; also every minute, for state changed without a firewall call, such as a service stopped). Address object refreshes reload it too.
- Switching engine: to nftables, MADMIN's iptables chains, jumps and ipsets are removed and the iptables INPUT/FORWARD policies opened (other tools' rules stay); back to iptables, the table and its boot copy are removed.
- e2e: real traffic in network namespaces (LAN, WAN): INPUT closed then opened, FORWARD denied then allowed with policy NAT, port forward, LAN isolation, counters; run on iptables, on nftables and again on iptables after switching back. On nftables also: iptables released, boot copy equal to the compiled ruleset, a module change reaching the table, repair, restart, `fw-boot` in a namespace (boot copy, missing, broken).

### Changed
- `madmind.service`: `CAP_NET_ADMIN`, `AF_NETLINK`, state directory `/var/lib/madmind`.
- The `nftables` package is installed (installer and updater) and the distribution's `nftables.service` masked: its `/etc/nftables.conf` starts with `flush ruleset`.

### Fixed
- `madmin-firewall-boot.service`: documentation URL systemd refused.

## [2.9.0] - 2026-12-06

The modules' firewall is part of the nftables ruleset. The rules are still loaded with iptables (each module's own code, as before); the switch is 2.10.0.

### Added
- Modules declare `firewall_ir_hook` in the manifest: `async def run(session)` returns their chains as typed IR, built from their own tables with no side effect. The core jumps to them where iptables does today (INPUT after the LAN isolation, FORWARD and the nat hooks before MADMIN's rules, by priority). A module whose part is not self-contained (a name of the core or of another module, a jump outside its chains, an address set) is left out whole, with an error.
- WireGuard (1.7.0) and OpenVPN (1.5.0): instances that are running, server and client mode: port and tunnel input, groups and their rules, clients with overrides (WireGuard: filter and NAT chains), remote LANs, site-to-site (accept and NAT exemption), split tunnel routes or the default policy, NAT of the subnet. Shared parts in `core/firewall/ir_vpn.py`.
- strongSwan (1.4.0): IKE, NAT-T and ESP once a tunnel exists; for every enabled Child SA, the jumps for each pair of traffic selector subnets, its rules in and out with their policy, the NAT exemptions both ways.
- DNS (1.3.0): port 53 while bind9 is meant to run. Reverse proxy (1.3.0): ports 80 and 443.
- madmind: interface negation (`iif_not`, `oif_not`, the `! -o wg0` of the WireGuard client NAT).
- e2e: with a WireGuard instance (client with override, group with a rule) and an IPsec tunnel (Child SA with a rule), every module chain has the same rules and jumps in iptables and in the nft script, and `nft -c` accepts it.

### Changed
- madmind refuses a chain that no hook reaches: its rules could not be checked against the hook they run in. The core loads only the module chains its jumps reach.

### Differences from the iptables code, on purpose
- OpenVPN: a client's remote LAN accept is there whenever the instance runs; iptables adds it when the client is created and loses it at the next start of the instance.
- DNS: port 53 closes when bind9 is stopped; iptables leaves it open.

## [2.8.0] - 2026-12-06

Phase 2 of MADMIN 2 starts: the firewall ruleset compiles to nftables. The rules are still loaded with iptables; nftables is shown in the preview and checked in the tests, so the switch (2.10.0) and the removal of iptables (2.11.0) come as soon as possible.

### Added
- Typed ruleset (`madmind-api::firewall`, in the JSON Schema of `madmind schema`): sets, chains, rules, actions. madmind checks every value before compiling: names, IPv4 addresses, networks and ranges, interface names (`+` wildcard), ports, comments and log prefixes (no quotes or braces), jumps to existing chains without loops, actions allowed only in their hook (DNAT/REDIRECT in prerouting, SNAT/MASQUERADE in postrouting).
- `madmind-nft`: the compiler from the typed ruleset to an nft script, `table inet madmin` replaced in one transaction. Base chains at the iptables priorities (filter, dstnat, srcnat), IPv6 accepted as today. Golden tests in CI, and `nft -c` on the golden scripts.
- madmind method `firewall_compile` (changes nothing) and `madmind fw-compile [FILE]`.
- `core/firewall/ir.py`: the ruleset of the current configuration as the typed IR, with the same meaning as the iptables builder: engine rules (established, loopback, implicit denies), LAN isolation and IP pool guard, FORWARD groups in section order, policy NAT by conntrack mark, IP pools (SNAT range persistent, NETMAP as `snat ip prefix`), port forward companions (FORWARD and INPUT accept, hairpin), address objects and groups as nft sets with their entries. A rule that cannot be expressed is skipped with its companions, as in the iptables builder.
- `GET /api/firewall/preview/nft` (`firewall.view`, `include_ir=true` adds the IR) and an nftables tab in the ruleset preview.
- `FIREWALL_ENGINE` setting (`iptables`, the default, or `nftables`); until 2.10.0 it does not change what is loaded.
- e2e: the real ruleset of the installed instance (objects, policy NAT, port forward with hairpin, REDIRECT, REJECT with limit) compiles, every rule tagged in the iptables ruleset is in the nft script, and `nft -c` accepts it.

### Fixed
- A port forward to a port range (`ip:9000-9010`) had no FORWARD accept (nor its INPUT or hairpin companion): the range reached iptables as `--dport 9000-9010` and the companion was skipped.

### Changed
- Request and reply lines up to 32 MiB (large address sets such as countries), in madmind and in its client; only root may connect.

## [2.7.0] - 2026-12-06

The firewall manages fewer chains, and no rule can cut the application off from itself.

### Changed
- Managed chains: filter INPUT and FORWARD, nat PREROUTING and POSTROUTING. filter OUTPUT, nat OUTPUT, mangle and raw are gone from the Advanced view and from the API (400). Their MADMIN chains and jumps are removed at startup.
- INPUT keeps its structure (the admin opens UI, SSH, ping and the rest), between rules of the engine: ESTABLISHED,RELATED and loopback (`-i lo`, hidden, not editable) first, an implicit DROP last (listed as a read-only row, like the FORWARD one). The application talks to itself over localhost (nginx → backend, PostgreSQL, resolver, bind, OpenVPN management), so it keeps working whatever the INPUT rules are. Locking the admin out is still possible.
- New installs no longer create the loopback rule and the final DROP as rules.
- Tracer: a connection from the machine to itself is accepted by the loopback rule; an INPUT connection no rule decides ends in the implicit deny. Session revocation leaves INPUT connections no rule decides alone (a module chain may accept them).

### Migration
- Core schema step 0003: rules in the retired chains are disabled (they do not move to nftables). INPUT: the loopback accept and the final DROP that matches everything are removed (the engine does the same); an INPUT that did not end with a DROP gets an explicit ACCEPT at the bottom, so it stays open as it was, with a warning.
- Backup archives from before 2.7.0 are normalized the same way on import, with warnings.

## [2.6.0] - 2026-12-06

Phase 1 of MADMIN 2 is complete: configuration versions are in the database.

### Added
- Configuration versions (`core/versions`, table `config_version`): every firewall apply that changes the configuration records a numbered, immutable version with the typed state document (rules with object references by name, objects, groups, forward sections, IP pools), its sha256, the author (the logged-in user, `manager:<operator>` for manager commands, `system` at boot) and a summary of the diff against the previous one. An apply that changes nothing records nothing. The newest 500 versions are kept.
- `GET /api/config/versions` (list, paged with `before`), `GET /api/config/versions/{n}` (with the state), `GET /api/config/versions/{n}/diff?against=m` (default: the parent), all `firewall.view`.
- Backups carry the history (`core/config_versions.json`). A restore records the restored state as a version of its own; the archive's history is imported only into an instance nobody has configured yet (all its versions by `system`), every field checked, hash and summary recomputed.
- Columns for the phase 2 commit-confirm (`status`, `confirm_mode`, `confirm_deadline`, `confirmed_at`): versions recorded now are `confirmed`.

## [2.5.0] - 2026-12-06

Phase 1 of MADMIN 2: madmind, the privileged reconciler, is installed and running. It does nothing privileged yet: the firewall moves to it in phase 2.

### Added
- `madmind/`: Rust workspace (rustc 1.93 of Ubuntu 26.04). `madmind-api` is the wire protocol (one JSON line per request, `hello` with the protocol version, `health`; unknown methods or fields are refused; `madmind schema` prints its JSON Schema). `madmind` is the daemon: unix socket `/run/madmind/madmind.sock` (0660 in a 0750 directory), peer credentials checked (root only for now), 1 MiB line limit, 64 connections at most, idle timeout. No `unsafe`.
- `madmind.service`: no capabilities, `AF_UNIX` only, `@system-service` system calls, read-only system. Started and stopped with `madmin.service` for now.
- Releases carry `native/madmind`, built by `build-release.sh`; a first install builds it from the checkout (the installer adds `cargo` and `rustc`). The update health gate also asks madmind.
- Backend: `core/madmind` client (`MOCK_MADMIND` for tests), madmind's version logged at startup, `GET /api/system/madmind`.
- CI: fmt, clippy, tests and `cargo deny` (advisories, licenses, sources) for madmind on ubuntu-26.04; unit tests of the Python client; e2e checks the unit, the socket and that other users are refused.

## [2.4.0] - 2026-12-06

### Changed
- Firewall: source and destination of a rule are address objects or groups, in the backend too. `POST`/`PATCH /api/firewall/rules` refuse a written address (422) and ask for `source_refs` / `destination_refs`. Exempt: the LAN isolation matrix (`GW_EXCEPTIONS`), whose addresses MADMIN writes from the topology.
- Core schema step 0002 turns every stored written address into a reference to an address object with the same value: an enabled object is reused, otherwise one is created and named after the address. The ruleset matches the same packets. Rule exports (`/api/firewall/import`) and backup archives from older versions are converted the same way on import, with a warning.
- The advanced editor no longer has the IP / CIDR mode; the policy editor no longer handles written addresses.

## [2.3.1] - 2026-12-06

### Added
- `e2e.yml`: every push to `feat/madmin-2` and every 2.x tag installs MADMIN with `setup-madmin.sh` on a clean Ubuntu 26.04 runner and tests the running system: units, auth, every GET route without parameters, firewall apply with an object-based policy, every module activated and loaded after a restart, firewall kept across restarts (`tests/e2e`). Then Playwright drives the SPA: login logo, icon fonts, every menu route without errors or CSP violations, object creation from the policy editor, FQDN hint, code block preview (`tests/frontend`). Logs and screenshots are uploaded on failure.

## [2.3.0] - 2026-12-06

### Changed
- Firewall, FortiGate style: Source and Destination of policies, port forwards and advanced rules take address objects and groups only. A "+" beside each field creates a missing object in a modal stacked on the editor: the rule being edited is kept and the new object is selected at once (and listed in the other direction too). The "Select entries" side panel is gone; the policy editor is narrower.
- A rule written with an address (older versions, the API) keeps it: the editor shows it apart, with a shortcut to make it an object, and saving from the policy editor turns it into one (reusing an object with the same value). The advanced editor offers the IP / CIDR mode only for such rules. The backend still accepts written addresses (API, backups, manager); madmind's schema will decide in Phase 2.
- Address picker: an FQDN shows the addresses it resolves to, a group its members.
- iptables previews (advanced editor, full ruleset) use the Tabler 1.8 code block, with a copy button.

## [2.2.0] - 2026-12-06

### Added
- Firewall: address objects are picked with the Tabler 1.8 Combobox. The picker of group members and of the Source/Destination references in the advanced editor has search, tags and objects and groups in two sections, with the address (or the number of members) beside each name. The DNAT target object is a searchable combobox; typing a literal IP clears the object instead of the field being disabled.
- Login page with the sidebar logo (white) above the card.

### Fixed
- Icons shown as empty boxes: Tabler Icons 3.55 splits its font into subsets by code range and only one was shipped. `update-frontend-vendor.sh` now copies every subset the stylesheet names.

## [2.1.1] - 2026-12-06

### Fixed
- From 1.5.5: deactivating WireGuard (module 1.6.3) or OpenVPN (module 1.4.2) removes everything about them again, as if the module had never been activated (by design; 1.5.3 had limited it to MADMIN's own instances). Complete cleanup: interfaces, units, `/etc/wireguard`, `/etc/openvpn/{server,client}` with the PKI (kept in the export made before deactivating), `/etc/openvpn/*.conf`, logs, status files, sockets, sysctl files.

## [2.1.0] - 2026-12-06

Phase 0 of MADMIN 2: dependencies at their newest versions, Tabler 1.8.1, first deploy and in-place update tested on the Ubuntu 26.04 staging VM.

### Changed
- Python packages: lock resolved on Ubuntu 26.04 (Python 3.14.4) at the newest versions: SQLAlchemy 2.1, sqlmodel 0.0.50, FastAPI 0.165, Starlette 1.10, bcrypt 5.1, cryptography 51, paramiko 5.1, pillow 13, websockets 17.4. The `sqlmodel<0.0.45` cap and the `bcrypt==4.0.1` pin are gone.
- Time is aware UTC everywhere (`core.timeutil`). Core schema step 0001 turns every `timestamp` column into `timestamptz`, reading stored values as UTC: no instant changes. Archives from 1.x are imported as UTC. The API now sends timestamps with their offset (`Z`): the browser no longer shows UTC times as local time, an hour off in Italy.
- bcrypt 5 refuses passwords over 72 bytes: MADMIN cuts them as bcrypt 4 did, so existing hashes still match.
- Frontend: Tabler 1.8.1, Tabler Icons 3.55.0, Vanilla Calendar Pro 3.4.0 (the one Tabler 1.8.1 ships). ApexCharts stays on 4.7.0, the last MIT release. `scripts/update-frontend-vendor.sh` checks every npm tarball against the registry's sha512 integrity.
- CI: unit tests on Python 3.14 with the lock and on 3.15 with the newest packages.

### Fixed
- WireGuard could not start on Ubuntu 26.04: its AppArmor profile for wg-quick changes profile for `ip` and `wg`, which the kernel refuses under `NoNewPrivileges`. Removed from `madmin.service`. wg-quick errors are now logged (module wireguard 1.6.2).
- DNS module (1.2.1) depends on `bind9-dnsutils`: `dnsutils` is virtual on 26.04, so every update reinstalled it.
- Login lockouts stored in the database were read back as local time.

## [2.0.1] - 2026-12-06

### Fixed
- From 1.5.4: a non-string interface name (`null` in a stored LAN list) was turned into `None` instead of being skipped. Found by the first CI run.

## [2.0.0] - 2026-12-06

First version of MADMIN 2: Ubuntu 26.04, a privileged reconciler (`madmind`, Rust) under an unprivileged backend, versioned commits with confirm and rollback. Design in `docs/madmin2/architettura.md` (the starting-point analysis, `docs/madmin2/preanalisi.md`, was removed in 2.53.2: see git history). Same code as 1.5.3 otherwise.

### Changed
- `MIN_UPGRADE_FROM = "2.0.0"`: a 1.x instance does not update in place to 2.x. It is replaced by a 26.04 VM (install, restore of the 1.5.x archive, re-enroll with the manager).

### Added
- `tests/` (unit, api, frontend, e2e, fuzz) and the `ci` workflow in GitHub Actions: lint, compile, shell syntax, unit tests on Python 3.12 with the lock and on 3.14 with the newest packages. Regression tests for the 1.5.3 fixes.

## [1.5.3] - 2026-12-06

### Security
- Restore of a crafted archive could run commands as root: the `post_restore` hooks of WireGuard (module 1.6.1) and OpenVPN (module 1.4.1) wrote the configuration files from the restored rows without the checks of the API, and wg-quick/openvpn run those files as root. Every value that reaches a file is now checked again (interface, keys, addresses, ports, allowed IPs, ids, client names, credentials); a row that fails is skipped and logged. WireGuard peers are no longer appended to the file: it is rewritten atomically (0600).
- Interface names in VPN routes and client LAN interfaces are validated (`[A-Za-z0-9_.-]{1,15}`, no `+`: iptables reads a trailing `+` as a wildcard). Stored values that fail are skipped when the rules are built.
- Reverse proxy (module 1.2.1): the custom nginx snippet is parsed like nginx does (quotes, escapes, comments only at the start of a word, braces). A `#` inside quotes used to hide the rest of the line from the check, and a `}` could close the server block. Braces must balance, directive names must be plain words, and logs, `*_file`, `*_path`, certificates, stores and scripting directives are refused. The snippet is checked again when the vhost is rendered (restored rows).

### Fixed
- Deactivating WireGuard or OpenVPN removed every `/etc/wireguard/*.conf`, brought down every WireGuard interface and deleted every `/etc/openvpn/*.conf`, MADMIN's or not. The hooks now receive the database session and touch only the interfaces, units and files of the module's instances.
- `madmin-update rebuild-venv` removed the venv before checking that the release still had its wheels (removed after install): the release was left unable to start. The check comes first, and the lock is released on error.

## [1.5.2] - 2026-12-05

### Fixed
- The footer showed `v1.2.0`, written by hand in `index.html`, whatever version was running. It now shows the version the backend runs (`version` in `GET /api/settings/system`). README badge brought to the current version.

## [1.5.1] - 2026-12-05

### Fixed
- IPsec (module strongswan 1.3.2): `madmin_secrets.conf` is rewritten from the database at every start. It was rewritten only when a PSK tunnel was saved, so after an update a file from an older version (raw quoted PSKs) stayed in place, and with it the configuration that loads no tunnel.

## [1.5.0] - 2026-12-05

### Fixed
- IPsec (module strongswan 1.3.1): PSKs are written in hex (`secret = 0x...`). A key with a quote or backslash written as a raw string broke the syntax of the whole swanctl configuration: swanctl reads `swanctl.conf` and `conf.d/*.conf` as one, so no tunnel loaded. Quotes and backslashes are accepted in the PSK again; keys skipped by older versions are written again.
- IPsec: `swanctl --load-all` may exit 0 on a file it cannot parse. Its output is now checked: parse errors (file:line) are logged, and starting a tunnel reports them instead of `IKE_SA config 'madmin_x' not found`.

## [1.4.4] - 2026-11-19

### Fixed
- The refresh of the package lists (`apt-daily.timer`, twice a day) depended on Ubuntu's default `APT::Periodic::Update-Package-Lists "1"`. With it turned off (image, other `apt.conf.d` file), the security updates and the manager's list of updates never saw a new fix. `99madmin-unattended-upgrades` now sets it, and `APT::Periodic::Unattended-Upgrade "1"`, explicitly; the file is read last.
- Facts: `os_status.unattended_upgrades` read the apt files with a regex (a later file turning it off still read as on). It now comes from the configuration apt applies (`apt-config dump`) and requires `apt-daily-upgrade.timer` to be active. New `os_status.apt_lists_refresh`: `Update-Package-Lists` on and `apt-daily.timer` active.

## [1.4.3] - 2026-11-15

### Fixed
- Ubuntu's phased updates looked installable by "Aggiorna tutto" on the manager, which then installed nothing: the agent simulated the upgrade inside madmin.service, whose private mount namespace (PrivateTmp) makes apt ignore phasing. The simulation now runs in a transient unit, as the upgrade does, and those packages show as held back by the gradual release.

## [1.4.2] - 2026-11-13

### Changed
- Automatic updates explicitly limited to the security updates of the installed Ubuntu release (`Allowed-Origins`: release, `-security`, ESM security; Ubuntu's default made explicit, so that no other configuration widens it to `-updates` or another release).

## [1.4.1] - 2026-11-13

### Fixed
- The apt policy (never reboot) was not installed by an update run by an older updater: the agent puts the release's `/etc` files in place at start.
- `os_status.autoupdate.next_run` was always empty.

## [1.4.0] - 2026-11-13

### Added
- The router never reboots by itself: `Unattended-Upgrade::Automatic-Reboot "false"` (`scripts/etc/apt/apt.conf.d/99madmin-unattended-upgrades`). Files under `scripts/etc/` are installed by the installer and by every update (kept for rollback like the units).
- `os.autoupdate.set`: the daily time (and time zone, random delay) of the automatic security updates, set by the manager (`apt-daily-upgrade.timer` drop-in).
- `os.services.restart`: restarts the services needrestart lists (MADMIN last, in a transient unit).
- Facts: `os_status.restart_services`, `kernel_outdated`, `microcode_outdated`, `autoupdate`.

## [1.3.0] - 2026-11-13

First tracked version after 1.2.0. Builds `1.2.0+<commit>` made between 1.2.0 and this version were development builds of this work.

### Added
- Signed releases (`build-release.sh`, `sign-release.sh`, `release-key.sh`), releases layout (`/opt/madmin/releases/<id>`, `current`/`previous`) and `madmin-update`: verify, install with snapshot and health gate, automatic rollback, recover at boot.
- Numbered schema steps (`backend/core/migrations/`, `modules/<id>/upgrades/`).
- `madmin.update` from the manager; `madmin-rescue` reports to the manager when MADMIN is down and runs one action (restart, rollback, install).
- systemd units shipped in the release (`scripts/systemd/`), installed by every update and restored on rollback.
- Agent: OS state in the facts (kernels, reboot required, pending updates, unattended-upgrades), package inventory by digest (`packages`, `python`, `upgrades`), `inventory.get`.
- Agent: OS actions `os.refresh`, `os.upgrade` (security | all), `os.reboot` (a newer kernel boots on trial, `madmin-boot-check.timer` falls back after 15 minutes), `os.reboot.cancel`.
- `upgrades` section: what each OS action would install (security pocket as unattended-upgrade picks it, phased/held/kept back packages).
- Release build checks the wheels against OSV; a critical advisory stops it unless waived in `scripts/osv-waivers.txt`.
- Installer: `GRUB_DEFAULT=saved`, `panic=10`.

### Fixed
- Rollback restored an empty database (dump not readable by postgres) and reported success.
- Boot recovery waited for MADMIN, which waited for it.
- A full disk during the snapshot left the update journal at "running" (16 MB reserve, partial snapshot removed).
- `os.reboot` re-sent after the boot rebooted a second time.
- The venv got the OS's pip (with known advisories) instead of the release's.

### Security
- certifi 2026.10.23, dnspython 2.9.2, pillow 13.0.0, pip 26.3 (OSV advisories).

## [1.2.0] - 2026-11-11

Start of version tracking (tag `agent-v1-baseline`): manager agent with protocol v1 frozen. Instances installed before it are reinstalled, not updated.
