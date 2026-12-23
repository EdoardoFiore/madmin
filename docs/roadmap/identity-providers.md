# Identity: Active Directory and Microsoft Entra ID

## Goal

People sign in to what MADMIN protects with their company account:

- **OpenVPN**: an account disabled in the directory has no VPN any more, open sessions included;
- **panel**: directory groups or Entra roles give MADMIN permissions, with Entra's MFA;
- **reverse proxy**: a Microsoft (or AD) login in front of an internal application.

The generic part is in the **core** and shown in the **Users** section; modules only use it. A module
never speaks LDAP or OIDC, and the core never names a module.

Not in scope:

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
             ├──>│ providers → accounts → access │──>├── OpenVPN          (module, through madmind)
 Entra ─OIDC─┘   │ groups, sign-in, live checks │   └── reverse proxy    (module, auth_request)
 local ─────────>└──────────────────────────────┘
```

### What is in the core

| Part | Role |
|---|---|
| **Providers** | `local`, `ldap` (Active Directory), `oidc` (Entra ID; the generic protocol leaves room for others). One interface: verify a password *or* start a browser sign-in, read groups, check that an account is still valid |
| **Accounts** | One row per person known to MADMIN, whatever the provider. An account alone opens nothing |
| **Access profiles** | Named sets such as "VPN - Accounting" or "Panel - Operators": which directory groups or Entra roles enter it, and what it gives |
| **Sign-in broker** | The browser flow (state, nonce, PKCE, callback) and the login page for password providers, shared by every user of the core |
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
- Module → core calls, in `core/identity/api.py`: `verify_password`, `start_browser_login`,
  `access_of(account)`. They return an account and its access, never a token or a directory entry.

A module that is off simply contributes nothing. A failing hook is isolated and reported, like the
other hooks, but a failed *closure* is retried until it succeeds.

### Data model

- `identity_provider`: type, name, enabled, settings, encrypted credentials (`core/secrets.py`).
- `identity_account`: provider, **stable subject** (`objectGUID` in AD, `tid` + `oid` in Entra: never
  the name or the email, which can be reassigned), login name, display name, email, enabled, groups,
  last check; `password_hash` only for local accounts; optional link to a panel `user`.
- `identity_access_profile`, its group mappings and its grants (`resource type`, `resource id`).
- `identity_session`: open sessions per account and use, with an encrypted refresh token for Entra.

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

### Microsoft Entra ID

OpenID Connect, authorization code with PKCE. MADMIN never sees the Microsoft password; MFA and
Conditional Access are Entra's.

- Tokens: signature, issuer, audience, expiry, nonce and the expected tenant are checked. Accounts of
  other tenants are refused.
- Access comes from **app roles**, not from the groups claim, which is left out of the token when a
  user has too many groups.
- MADMIN authenticates to Entra with a **certificate** whose key is generated on the instance and never
  leaves it: no client secret to copy, store or lose.
- No permission to read the directory: only `openid profile email offline_access`.

#### Making the Azure side easy

By hand this is a dozen steps across four pages of the portal. The goal is **three steps**:

1. In *Users → Identity providers → Add → Microsoft Entra ID*, press **Prepare**. MADMIN creates the
   key and shows a ready script with everything filled in: name, redirect addresses, public
   certificate, one app role per access profile.
2. Open Azure Cloud Shell (link in the page), paste the script, press Enter. It creates or updates the
   app registration and its service principal, uploads the certificate, creates the roles, requires
   assignment, grants the consent, and prints **one line** to copy.
3. Paste that line in MADMIN and press **Test sign-in**: a Microsoft login that shows the name and roles
   received. Only a successful test enables the provider.

Rules for the script: it is readable, contains no secret, lists what it will do before doing it, and can
be run again (new access profile, new address, renewed certificate) without creating duplicates.
It needs an Entra administrator (*Cloud Application Administrator* at least; the consent may need a
higher role, to verify).

A step-by-step page for the portal, with copy buttons and the same values, stays for those who cannot
use Cloud Shell. Each likely error (`redirect mismatch`, `not assigned`, `consent required`, expired
certificate, clock skew) is translated into what to do.

Then people are assigned to the roles in *Enterprise applications → MADMIN → Users and groups*.
**Assigning a group needs Entra ID P1**; on the free edition users are assigned one by one. The wizard
says so.

**Later, one-click setup through the Manager**: a single multi-tenant app, with the Manager as the only
redirect address, would remove the script. It also makes the Manager a critical point for every
customer's login, so it is a separate decision.

### Which addresses are used

Entra needs fixed HTTPS redirect addresses. MADMIN registers **two only**, however many VPNs and
applications there are:

| Address | Used by | Exposed to |
|---|---|---|
| Panel | panel login | management networks, as today |
| Public site | VPN and reverse proxy login | internet |

VPN users must sign in *before* the tunnel exists, so that page must be reachable from outside. It is
the existing public site, extended with the sign-in paths only: **the panel is not opened to the
internet for this**. Both names need a certificate the browsers trust.

## Uses

### Panel

- The login page shows *Sign in with Microsoft* and, for AD, a choice of the directory. The local form
  is always there.
- First login creates the panel user if an access profile gives panel access; otherwise it is refused.
  The username is derived to fit the current rules, the original login name is shown next to it.
- Permissions come from the profile, are recalculated at every login and check, and are read only in the
  user editor. They go through the existing permission model.
- The session reaches the page through a one-time code exchanged by `POST`, never a token in the URL.
- **Superuser is never granted by a group**: whoever manages the directory would become root on the
  gateway. A superuser can promote one external user explicitly.
- **At least one active local superuser** must exist: the last one cannot be disabled while a provider
  is on. With the directory behind a VPN that is down, it is the only way in.
- 2FA: AD users use MADMIN's TOTP. For Entra an explicit setting says that MFA is enforced there;
  without it, MADMIN asks for its own.
- `reauth.py` for external users: AD asks the directory password; Entra asks for a fresh login and
  checks its time.

### OpenVPN

Extends the [OpenVPN user authentication](openvpn-user-auth.md) plan, which provides the management
channel. The client certificate stays: directory login is a second factor, and the certificate's
client must belong to the account that signs in.

| | AD | Entra |
|---|---|---|
| What the user does | types username and password in the client | the client opens the browser on the Microsoft login |
| Who decides | backend, through LDAPS | backend, through the sign-in broker |
| Client needed | any with `auth-user-pass` | one with WebAuth support |

**Flow.** madmind has no network, so for external accounts it hands the request to the backend: the
backend waits on a long call (`ovpn_auth_wait`) and answers with `ovpn_auth_decide`. AD passwords pass
only through memory and the unix socket: never logged, stored or put in an event.

With Entra, madmind answers OpenVPN with `client-pending-auth` and a short, random, single-use address
on the public site; the page redirects to Microsoft, and the decision goes back when the login ends. The
account must match the certificate, so a link sent to somebody else is useless.

**Client support for the browser login** (from the documentation of existing projects, **to verify one
by one** in block 6 before publishing it in the manual):

| Client | Reported state |
|---|---|
| Tunnelblick 4 (macOS), Viscosity (Windows, macOS) | works |
| OpenVPN community client 2.6 (Windows) | works in older test notes |
| OpenVPN Connect 3, OpenVPN 3 (Linux) | partial: problems reported at re-authentication |
| NetworkManager (Linux) | not supported |
| OpenVPN Connect on iOS and Android, routers | unknown |

A client that does not announce WebAuth (`IV_SSO`) is refused with a clear reason in the log and in the
events. The instance's page lists the clients seen and whether they can use this mode.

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
- Without a session the browser goes to the public site, signs in, and comes back with a one-time code
  valid for that host only, turned into a cookie (`Secure`, `HttpOnly`, one per host). No new redirect
  address in Entra per application.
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

| | How | When |
|---|---|---|
| AD | the service account reads state, expiry and groups of accounts with open sessions | every 5 minutes |
| Entra | the session's refresh token is used: refused if the account is disabled, roles updated otherwise | every 10 minutes |

When the answer is "no longer valid": panel tokens revoked, VPN sessions closed, proxy sessions ended,
one event. *Check now* does it on demand for one person.

An unreachable directory is **not** a "no": open sessions stay for a grace period (default 4 hours, then
they close), new logins are refused, a banner and an event appear.

## The Users section

Today: *My profile* and the panel users. It becomes:

| Tab | Content |
|---|---|
| **Panel users** | as today, with an origin badge (Local, AD, Entra) |
| **People** | every account: origin, state, access (icons: panel, VPN, applications), last login, open sessions; local accounts are created here |
| **Access profiles** | directory groups / Entra roles → what they give: panel permissions, plus what the active modules offer |
| **Identity providers** | providers, connection state, last check, certificate expiry, wizards |

A person's page answers the helpdesk question "why can't they connect?": groups received, profiles that
follow, resulting access, last refusals with their reason, and the buttons *Check now*, *Close every
session*, *Block here* (blocks in MADMIN whatever the directory says).

With no provider and no local people, the section looks as it does today.

**Permissions.** *Providers* and *Access profiles*: superuser only, since they decide who gets in and with
what. *People*: `users.view` and `users.manage`, with the existing rule that nobody acts on an account
with more permissions than theirs.

## Other effects

- **Backup**: providers, profiles and accounts are exported; refresh tokens and sessions are not. Bind
  password and Entra key are tied to the installation, as the SMTP password is: on another machine
  they are entered or created again, and the wizard's script updates the existing app.
- **Manager support accounts** stay outside all this.
- **Events and audit**: login accepted or refused with provider and reason, access changed, sessions
  closed, provider unreachable, certificate expiring.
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
5. **Entra**: broker, wizard and script, panel login.
6. **OpenVPN + Entra**: browser login, client-by-client check, published support table.
7. **Reverse proxy**: sign-in rule, dedicated socket, sessions per host.
8. **Self-service page** for VPN profiles.

Size: XL in all (8 blocks); useful from block 3.

## Tests

- Unit: token validation (each check failing on its own), filter escaping, empty password, group
  mapping, account linking refused, header removal in the proxy.
- e2e in CI: a Samba AD domain controller and a test OIDC server, in containers. Disable the account
  with a VPN session open: closed within the interval. Directory off: grace period, local superuser
  gets in.
- Manual (`docs/test-identity.md`): a real Windows domain, a real Entra tenant (the script from zero and
  run again), every VPN client of the table.
- A security review before blocks 5 and 7 are released: both put a login page on the internet.

## Open decisions

- **LDAP library**: `ldap3` (pure Python, little maintained) or `python-ldap` (C, needs system
  libraries). To decide in block 2.
- Is Entra or AD first? The order above assumes AD, which gives the VPN use with any client. If most
  customers have only Microsoft 365, block 5 and 6 come before 2-4.
- Free or licensed feature? The contract works either way.
- Generic OIDC providers (Google, Keycloak, Okta) visible in v1, or only Entra? Recommendation: only
  Entra, the others when somebody asks.
