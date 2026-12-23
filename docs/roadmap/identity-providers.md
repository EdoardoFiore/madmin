# Identity: Active Directory

> **State (2.58.0)**: OpenVPN and the panel work with Active Directory. What is different from the design below:
>
> - People are picked one by one by searching the directory, or follow its groups with an **access profile**
>   (2.58.0). Profiles give OpenVPN servers and their firewall groups, **not panel permissions**: those are
>   given by hand in the user editor, after giving panel access to a person.
> - Who leaves a group has the client suspended, not revoked: coming back needs no new profile file.
> - Local VPN accounts are verified by the backend too, so they do not work while it is stopped.
> - The hooks are `identity_hook` (sessions to close) and `identity_access_hook` (what profiles give).
> - The library is `ldap3`.
> - A password reset in the directory does not end an open VPN session; disabling the account does.
>
> Still to do: panel permissions by group, reverse proxy (block 5), self-service page (block 6),
> [a domain controller at a remote site](#later-a-domain-controller-at-a-remote-site), and the manual test on a
> real Windows domain: CI uses Samba AD.

## Goal

People sign in to what MADMIN protects with their company account:

- **OpenVPN**: an account disabled in the directory has no VPN any more, open sessions included;
- **panel**: directory groups give MADMIN permissions;
- **reverse proxy**: an AD login in front of an internal application.

The generic part is in the **core** and shown in the **Users** section; modules only use it. A module
never speaks LDAP, and the core never names a module.

**Scope: Active Directory only.** Microsoft Entra ID (Azure) is postponed, not dropped: its design is in
[entra-id.md](entra-id.md) and nothing of it is built now. The provider interface below leaves
room for it, so accounts, profiles and grants will not have to be redone.

Not in scope:

- Entra ID and any browser login through an external service (OIDC).
- **WireGuard**: the protocol has no user login. It stays on keys.
- Joining the machine to the domain, Kerberos/NTLM single sign-on, SAML, RADIUS.
- Firewall rules per user outside the VPN (it would need the DC's logon events).
- MADMIN writing to the directory: access is read only.

## Today

- Panel accounts are the `user` table (`core/auth/models.py`): a local bcrypt password is mandatory,
  usernames allow only letters, digits, `.`, `_`, `-` (no `@`, so a UPN is not a valid username).
- Sessions are JWTs that last 12 hours; `revoke_sessions()` invalidates a user's tokens at once.
- Sensitive actions ask for the password again (`core/auth/reauth.py`): an external user has none.
- The reverse proxy protects a host with access lists only: `auth_basic` and IP rules (`revproxy.rs`).
- OpenVPN checks only the certificate; its groups are filled by hand (`OvpnGroupMember`).
- The backend may open network connections; madmind has no IP socket.
- `httpx` and `PyJWT` are already dependencies. There is no LDAP library.
- A public site separate from the panel exists for VPN profile downloads (`public_download_url`).

## Architecture

```
                     core/identity (backend)
 AD ──LDAPS──┐   ┌──────────────────────────────┐   ┌── panel login     (core/auth)
             └──>│ providers → accounts → access │──>├── OpenVPN          (module, through madmind)
 local ─────────>│ groups, sign-in, live checks │   └── reverse proxy    (module, auth_request)
                 └──────────────────────────────┘
```

### What is in the core

| Part | Role |
|---|---|
| **Providers** | `local` and `ldap` (Active Directory). One interface: verify a password, read groups, check that an account is still valid. A provider declares its capabilities, so one that signs in through the browser can be added later |
| **Accounts** | One row per person known to MADMIN, whatever the provider. An account alone opens nothing |
| **Access profiles** | Named sets such as "VPN - Accounting" or "Panel - Operators": which directory groups enter it, and what it gives |
| **Sign-in page** | A username and password page on the public site, for uses that have no login form of their own (reverse proxy, self-service). Built in block 5 |
| **Live checks** | Periodic check of accounts with something open, and the notice to whoever must close it |

### Contract with the modules

A module declares in its manifest that it uses identity, and implements one hook:

```json
"identity": {
  "resources": "hooks/identity_resources.py",
  "on_change": "hooks/identity_changed.py"
}
```

- `resources`: what the module can grant (OpenVPN: instances and firewall groups; reverse proxy:
  hosts). The access profile editor shows them without knowing what they are.
- `on_change(session, accounts)`: these accounts were disabled or changed groups; close or realign.
- Module → core calls, in `core/identity/api.py`: `verify_password`, `access_of(account)`. They
  return an account and its access, never a token or a directory entry.

A module that is off simply contributes nothing. A failing hook is isolated and reported, like the
other hooks, but a failed *closure* is retried until it succeeds.

### Data model

- `identity_provider`: type, name, enabled, settings, encrypted credentials (`core/secrets.py`).
- `identity_account`: provider, **stable subject** (`objectGUID` in AD: never the name or the
  email, which can be reassigned), login name, display name, email, enabled, groups,
  last check; `password_hash` only for local accounts; optional link to a panel `user`.
- `identity_access_profile`, its group mappings and its grants (`resource type`, `resource id`).
- `identity_session`: open sessions per account and use.

Existing panel users stay as they are. An external account **never links by itself** to a local user
with the same name or email: that would be an account takeover. A superuser links them explicitly.

## Providers

### Active Directory

- LDAPS or StartTLS only, server certificate always verified (company CA uploaded in the wizard).
- A read-only service account searches the user; the password is verified by a bind as that user.
- An **empty password is refused before the bind**: LDAP servers may accept it as anonymous.
- User input is escaped in every filter; referrals are not followed.
- Nested groups included; the primary group (usually *Domain Users*) is not in `memberOf` and is read
  separately.
- Several domain controllers, tried in order with short timeouts.
- MADMIN's own login limits apply before AD is asked, so that an attack on the VPN does not lock
  accounts in the domain.

**Setup wizard**: type the domain; MADMIN finds the controllers from DNS SRV records; upload or confirm
the CA; enter the service account; *Test* shows a user's groups before anything is saved.

### Which addresses are used

| Use | Where the password is typed | Exposed to |
|---|---|---|
| OpenVPN | in the VPN client, inside its TLS channel | the VPN port, as today |
| Panel | panel login page | management networks, as today |
| Reverse proxy, self-service | sign-in page on the public site | internet |

The first two need no new address. The sign-in page extends the existing public site with its own paths
only: **the panel is not opened to the internet for this**. It needs a certificate the browsers trust.

### Later: a domain controller at a remote site

A company whose only domain controller is in another office, reached through an IPsec tunnel (strongSwan).
Postponed: what follows comes from reading the code, not from a test.

IPsec here has no interface: a packet enters the tunnel only if its **source and destination** are inside a
Child SA. MADMIN's own connections leave with the address of the interface the route points at, usually the
WAN's, which is in no Child SA: the packet goes out in clear to the internet, or nowhere. So today it can work
only when the machine happens to use an address inside the Child SA's local network.

To build:

- a **source address** field in the directory (LDAP and DNS connections), offered from the machine's
  addresses inside a local network of an active Child SA; where the machine has none, a dedicated `/32`
  added to the Child SA on both sides;
- the user's explicit consent, since it opens the gateway itself, not only its LAN, towards the other site;
- a **test in steps** that says which one fails: tunnel up, address covered by a Child SA, DNS, TCP port,
  certificate, service account;
- a warning when no Child SA covers the path, and when a change to the tunnel takes it away;
- the other site must admit that address on its firewall (53, 389 or 636);
- an e2e test with the domain controller behind a real IPsec tunnel.

A tunnel that is down is the case "the directory does not answer": 4 hours of grace, then sessions close, and
a local superuser is the way in. The VPN people use must not depend on a tunnel that depends on them.

## Uses

### Panel

- The login page lets the user choose the directory. The local login is always there.
- First login creates the panel user if an access profile gives panel access; otherwise it is refused.
  The username is derived to fit the current rules, the original login name is shown next to it.
- Permissions come from the profile, are recalculated at every login and check, and are read only in the
  user editor. They go through the existing permission model.
- **Superuser is never granted by a group**: whoever manages the directory would become root on the
  gateway. A superuser can promote one external user explicitly.
- **At least one active local superuser** must exist: the last one cannot be disabled while a provider
  is on. With the directory behind a VPN that is down, it is the only way in.
- 2FA: AD users use MADMIN's TOTP.
- `reauth.py` for AD users asks for the directory password.

### OpenVPN

Extends the [OpenVPN user authentication](openvpn-user-auth.md) plan, which provides the management
channel. The client certificate stays: directory login is a second factor, and the certificate's
client must belong to the account that signs in.

The user types username and password in the client: any client with `auth-user-pass` works, on every
platform. The backend decides, through LDAPS.

**Flow.** madmind has no network, so for external accounts it hands the request to the backend: the
backend waits on a long call (`ovpn_auth_wait`) and answers with `ovpn_auth_decide`. Passwords pass
only through memory and the unix socket: never logged, stored or put in an event.

**Firewall groups.** An access profile can fill an `OvpnGroup`: "Accounting" in the directory gets the
rules of the group "Accounting" of the VPN. Members that come from a profile are marked and cannot be
edited by hand.

**Profiles for many users.** v1: *Create clients from an access profile*, with the usual email link. Then
a **self-service page** on the public site: sign in, download your own profile.

**If the backend is down**, new external logins are refused and open sessions stay. Local accounts keep
working, because madmind verifies them by itself.

### Reverse proxy

An access list gets a new kind of rule, **Sign-in required**, with the access profiles admitted. It can
be combined with the existing IP rules (`satisfy`).

- madmind renders nginx's `auth_request` from a typed field (check that Ubuntu's nginx has the module).
  The check goes to a **dedicated socket** that answers only this question: the public proxy never gets
  a path to the panel's API.
- Without a session the browser goes to the sign-in page on the public site and comes back with a
  one-time code valid for that host only, turned into a cookie (`Secure`, `HttpOnly`, one per host).
- The sign-in page takes domain passwords from the internet: MADMIN's login limits apply per account and
  per address, and the answer never says whether the account exists. See the open decision on TOTP.
- Cookie signed with its own key: it can never be used as a panel token.
- The application receives the user in `X-Auth-User`, `X-Auth-Email`, `X-Auth-Groups`. The same headers
  sent by the client are always removed, and MADMIN's cookie is not passed on. The application must
  accept connections only from MADMIN, or anybody could forge them: the page says so.
- nginx keeps the answer for a few seconds per session, so a page with 100 files does not ask the single
  backend worker 100 times.
- **Fail closed**: backend down means 503, never open access.
- HTTPS is mandatory on these hosts. API clients and mobile apps cannot follow a browser login: paths
  can be excluded one by one, with a warning.
- WebSockets are checked when they open, not afterwards; closing them needs a proxy reload (documented).

## Disabled in the directory = out

For every account with something open, the service account reads its state, expiry and groups **every 5
minutes**.

When the answer is "no longer valid": panel tokens revoked, VPN sessions closed, proxy sessions ended,
one event. *Check now* does it on demand for one person.

An unreachable directory is **not** a "no": open sessions stay for a grace period (default 4 hours, then
they close), new logins are refused, a banner and an event appear.

## The Users section

Today: *My profile* and the panel users. It becomes:

| Tab | Content |
|---|---|
| **Panel users** | as today, with an origin badge (Local, AD) |
| **People** | every account: origin, state, access (icons: panel, VPN, applications), last login, open sessions; local accounts are created here |
| **Access profiles** | directory groups → what they give: panel permissions, plus what the active modules offer |
| **Identity providers** | providers, connection state, last check, setup wizard |

A person's page answers the helpdesk question "why can't they connect?": groups received, profiles that
follow, resulting access, last refusals with their reason, and the buttons *Check now*, *Close every
session*, *Block here* (blocks in MADMIN whatever the directory says).

With no provider and no local people, the section looks as it does today.

**Permissions.** *Providers* and *Access profiles*: superuser only, since they decide who gets in and with
what. *People*: `users.view` and `users.manage`, with the existing rule that nobody acts on an account
with more permissions than theirs.

## Other effects

- **Backup**: providers, profiles and accounts are exported; sessions are not. The bind password is
  tied to the installation, as the SMTP password is: on another machine it is entered again.
- **Manager support accounts** stay outside all this.
- **Events and audit**: login accepted or refused with provider and reason, access changed, sessions
  closed, provider unreachable.
- **HA**: providers and accounts follow the configuration sync; proxy sessions are lost at a failover.

## Blocks

The [OpenVPN plan](openvpn-user-auth.md#blocks) fits in here: its block 1 any time, its block 2 after block 1
below and before block 3.

1. **Core**: providers interface, accounts, access profiles, module contract, *People* and *Access
   profiles* tabs, with the `local` provider only.
2. **AD**: provider, wizard, live checks.
3. **OpenVPN + AD**: backend decision, firewall groups, session closure. *First version customers can
   use.*
4. **Panel + AD**: login, permissions, `reauth`, local superuser guard.
5. **Reverse proxy + AD**: sign-in page on the public site, sign-in rule, dedicated socket, sessions per
   host.
6. **Self-service page** for VPN profiles.

Size: L-XL in all (6 blocks); useful from block 3. [Entra ID](entra-id.md) would add its own blocks later.

## Tests

- Unit: filter escaping, empty password, group
  mapping, account linking refused, header removal in the proxy.
- e2e in CI: a Samba AD domain controller in a container. Disable the account
  with a VPN session open: closed within the interval. Directory off: grace period, local superuser
  gets in.
- Manual (`docs/test-identity.md`): a real Windows domain, and the common VPN clients on
  Windows, macOS, Linux, iOS and Android.
- A security review before block 5 is released: it puts a login page on the internet.

## Open decisions

- **LDAP library**: `ldap3` (pure Python, little maintained) or `python-ldap` (C, needs system
  libraries). To decide in block 2.
- Is TOTP mandatory on the public sign-in page? Recommendation: yes by default, since a domain password
  alone would open an application from the internet.
- Free or licensed feature? The contract works either way.
