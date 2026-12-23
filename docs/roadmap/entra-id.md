# Identity: Microsoft Entra ID (postponed)

> **Status: postponed.** Current work covers Active Directory only
> ([identity-providers.md](identity-providers.md)). This page keeps the design for when Entra ID is
> taken up again; nothing here is scheduled.

## Goal

The same uses as Active Directory (OpenVPN, panel, reverse proxy) with Microsoft 365 / Entra ID
accounts, and Entra's own MFA. It is a new `oidc` provider in the core: accounts, access profiles,
and the *Users* section stay the same; the module contract gains one call, and OpenVPN needs the
browser login described below.

## Provider

OpenID Connect, authorization code with PKCE. MADMIN never sees the Microsoft password; MFA and
Conditional Access are Entra's.

- Tokens: signature, issuer, audience, expiry, nonce and the expected tenant are checked. Accounts of
  other tenants are refused.
- Access comes from **app roles**, not from the groups claim, which is left out of the token when a
  user has too many groups.
- MADMIN authenticates to Entra with a **certificate** whose key is generated on the instance and never
  leaves it: no client secret to copy, store or lose.
- No permission to read the directory: only `openid profile email offline_access`.

## Making the Azure side easy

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

## Which addresses are used

Entra needs fixed HTTPS redirect addresses. MADMIN registers **two only**, however many VPNs and
applications there are:

| Address | Used by | Exposed to |
|---|---|---|
| Panel | panel login | management networks, as today |
| Public site | VPN and reverse proxy login | internet |

VPN users must sign in *before* the tunnel exists, so that page must be reachable from outside. It is
the existing public site, extended with the sign-in paths only: **the panel is not opened to the
internet for this**. Both names need a certificate the browsers trust.

## What changes in the core

- **Sign-in broker**: the browser flow (state, nonce, PKCE, callback), next to the password page.
  Modules get one more call, `start_browser_login`.
- **Account subject**: `tid` + `oid`, never the name or the email.
- **Sessions** keep an encrypted refresh token. It is used every 10 minutes: refused if the account is
  disabled, roles updated otherwise. Refresh tokens are not in the backup.
- **Backup**: the certificate's key is tied to the installation; on another machine it is created
  again, and the script updates the existing app.
- **Events**: certificate expiring.

## Uses

### Panel

- The login page shows *Sign in with Microsoft*. The session reaches the page through a one-time code
  exchanged by `POST`, never a token in the URL.
- 2FA: an explicit setting says that MFA is enforced in Entra; without it, MADMIN asks for its own.
- `reauth.py` asks for a fresh login and checks its time.

### OpenVPN

The client opens the browser on the Microsoft login, so it needs WebAuth support.

With Entra, madmind answers OpenVPN with `client-pending-auth` and a short, random, single-use address
on the public site; the page redirects to Microsoft, and the decision goes back when the login ends. The
account must match the certificate, so a link sent to somebody else is useless.

**Client support for the browser login** (from the documentation of existing projects, **to verify one
by one** in block 2 before publishing it in the manual):

| Client | Reported state |
|---|---|
| Tunnelblick 4 (macOS), Viscosity (Windows, macOS) | works |
| OpenVPN community client 2.6 (Windows) | works in older test notes |
| OpenVPN Connect 3, OpenVPN 3 (Linux) | partial: problems reported at re-authentication |
| NetworkManager (Linux) | not supported |
| OpenVPN Connect on iOS and Android, routers | unknown |

A client that does not announce WebAuth (`IV_SSO`) is refused with a clear reason in the log and in the
events. The instance's page lists the clients seen and whether they can use this mode.

### Reverse proxy

Same rule and sessions as with AD; the sign-in page sends the browser to Microsoft. No new redirect
address in Entra per application.

## Blocks

After blocks 1-5 of [identity providers](identity-providers.md#blocks):

1. Broker, wizard and script, panel login.
2. OpenVPN: browser login, client-by-client check, published support table.
3. Reverse proxy.

## Tests

- Unit: token validation, each check failing on its own.
- e2e in CI: a test OIDC server in a container.
- Manual: a real Entra tenant (the script from zero and run again), every VPN client of the table.
- A security review before block 1 is released.

## Open decisions

- Generic OIDC providers (Google, Keycloak, Okta) visible from the start, or only Entra?
  Recommendation: only Entra, the others when somebody asks.
- One-click setup through the Manager (above).
