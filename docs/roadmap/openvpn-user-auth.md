# OpenVPN: user authentication with local credentials

## Goal

OpenVPN clients authenticate with a **username and password defined in MADMIN**, on top of their
certificate. A stolen `.ovpn` profile alone is then not enough to connect, and access can be taken away
by disabling the user without revoking the certificate. TOTP is a second step.

Not in scope: LDAP/RADIUS/SSO (a later plan can add them as other "authenticators" behind the same
mechanism), MADMIN panel users as VPN users (the two populations differ: a VPN user must not get a
panel account).

## Today

- Server instances authenticate clients only with the certificate signed by the instance's CA
  (`pki.rs`), checked against the CRL; the CN is the client's name.
- `ovpn.rs` writes the server configuration from typed values and refuses anything that would run a
  command: no `script-security`, no `auth-user-pass-verify` script (header of `ovpn.rs`: OpenVPN reads
  the file as root).
- madmind talks to each instance on its management socket, one command per connection (`mgmt()`:
  `status 3`, `state`, `load-stats`, `kill`).
- The client side already supports credentials for *imported* profiles (`OvpnCredentials`,
  `auth-user-pass <dir>/auth.txt`, `auth_user_pass_required` in `OvpnInstance`).

## Design

### How OpenVPN asks: the management interface, not a script

`management-client-auth` makes OpenVPN hand every new client (and every renegotiation) to the
management client: `>CLIENT:CONNECT,<cid>,<kid>` followed by `>CLIENT:ENV,username=…`,
`password=…`, `common_name=…`, `untrusted_ip=…`. The management client answers
`client-auth-nt <cid> <kid>` or `client-deny <cid> <kid> "reason" "client reason"`.

madmind is that management client. This keeps the rule of `ovpn.rs`: no script, no file of hashes
readable by `nobody`, and the decision is made where the secrets already live.

Consequence to handle: **OpenVPN accepts one management client at a time**. Today madmind opens a
connection per command. With client auth on, madmind keeps **one long-lived connection per instance**
(a task in `ovpn.rs`) that:

- reads the asynchronous `>CLIENT:` notifications and answers them;
- carries the status and kill commands that today open their own connection (they go through a
  channel to the task);
- reconnects with backoff when the instance restarts.

This multiplexing is the main piece of work and the main risk; it is worth doing even for instances
without user auth, so there is one code path.

If madmind is down, new connections wait (`hand-window`, default 60 s) and are then refused: VPN
logins depend on madmind. Existing sessions are not affected: with `auth-gen-token <lifetime>` the
server gives the client a token after the first login and renegotiations use the token, so no
`CLIENT:REAUTH` reaches madmind every hour (`reneg-sec`).

### Modes per server instance

| `auth_mode` | Server directives | Use |
|---|---|---|
| `cert` (default, today) | as today | Devices, site to site |
| `cert_password` | `management-client-auth`, `auth-gen-token` with `external-auth` (exact arguments to check against OpenVPN 2.7), `auth-nocache` in the profile | Road warriors: certificate + password |
| `password` (later, opt-in) | the above + `verify-client-cert none`, `username-as-common-name` | Only if asked: a profile without a per-client certificate is shareable |

In `cert_password` the username **must belong to the certificate's client** (CN ↔ user binding),
otherwise one person's password could be used with another person's profile. Default: one user per
client (the client *is* the user); an option allows a user to own several clients (laptop + phone).

### Data model (module `openvpn`)

- `ovpn_instance.auth_mode` (`cert` | `cert_password`).
- `ovpn_client`: `username` (unique per instance), `password_hash` (bcrypt, cost 12, as panel users),
  `password_changed_at`, `auth_enabled`, `failed_logins`, `locked_until`.
- Schema step in `modules/openvpn/upgrades/` (existing tables change).
- Password rules: the same as the panel (`validate_password_strength` in `core/auth/service.py`), so
  one policy for the whole product.

### madmind API (`madmind-api::openvpn`)

- `OvpnServer` gets `auth: Option<OvpnUserAuth>` with the list of `{common_name, username,
  password_hash, enabled}`. The hashes travel in `ovpn_apply` like the rest of the set; the state file
  `openvpn.json` is already sealed whole (`mms1-state`).
- New call `ovpn_auth_events` (cursor, like `events_read`): accepted/refused logins with CN, user,
  source address, reason. The backend stores them as events (category `module`, `hooks/describe_event.py`).
- Verification in madmind: `bcrypt` crate, constant-time compare, in a blocking thread (bcrypt cost 12
  is ~250 ms: never on the async loop; a bounded pool so a flood of attempts cannot starve madmind).
- **Throttling in madmind**: per username and per source address (same idea as the panel's login
  limits), counters in memory, lockout reported back to the backend so the UI shows it and an admin
  can unlock.

### Profiles and UI

- `.ovpn` profile of a `cert_password` instance: `auth-user-pass` (prompt) and `auth-nocache`; the
  public download link and the email keep working.
- Client form: username (default: client name), password + confirmation, "generate" button, user
  enabled; list badge for locked users, "unlock" action.
- Self-service password change: phase 2, through a magic link like the profile download (the user
  never gets a panel account).
- Permissions: setting a password needs `openvpn.clients`; changing `auth_mode` needs
  `openvpn.manage` (it changes who can connect).

### Backup / restore

Hashes are part of the module's tables, so they go in the archive; they are not secrets sealed by
madmind (bcrypt is one-way), but an archive with them must stay as protected as the rest
(`backup.restore` already amounts to superuser).

### TOTP (second step)

`static-challenge "OTP" 1` in the profile: the client sends `SCRV1:<base64 password>:<base64 otp>` as
password. madmind checks both; the TOTP secret is a madmind-sealed secret (new `SecretKind`), enrolled
through the magic link (QR). Same throttling.

## Blocks

1. madmind: one management connection per instance, status/kill through it, reconnection; no
   behaviour change (tests: `management_socket`, a real instance in e2e).
2. `cert_password`: schema step, API, sync, `ovpn_apply` with hashes, verification and throttling,
   profiles, UI, events. e2e: connection refused without password, with a wrong one, with another
   user's password; renegotiation without a new prompt.
3. TOTP and self-service link.

## Tests

- Unit (Rust): parsing of `>CLIENT:` blocks, decision table (mode × user state × binding), throttling.
- e2e (CI): `openvpn --config` client with `--auth-user-pass` file against a real server.
- Manual: [test-vpn-two-vms.md](../test-vpn-two-vms.md) gains a step with a user-auth instance and a
  madmind restart during an open session.

## Open decisions

- Allow `password` mode (no client certificate) at all? Recommendation: no in v1.
- One user per client or users owning several clients? Recommendation: one per client in v1, with the
  data model ready for more.
- Lockout policy defaults (e.g. 5 failures → 15 minutes) and whether a locked user also kills its open
  sessions.
