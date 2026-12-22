# DNS Server Module

MADMIN module for the complete management of a DNS server based on **BIND9**, modelled on the DNS
Server of FortiGate.

## Features

### Zone management
- **Master zones** — full management of DNS records from the GUI
- **Forward zones** — forward every query for a domain to remote DNS servers
- **Stub zones** — delegate resolution to remote DNS servers

### Supported record types
| Type | Description |
|------|-------------|
| A | Maps a hostname to IPv4 |
| AAAA | Maps a hostname to IPv6 |
| CNAME | Alias to another hostname |
| MX | Mail Exchange (with priority) |
| TXT | Free text (SPF, DKIM, etc.) |
| SRV | Service record (with priority, weight, port) |
| NS | Delegated name server |
| PTR | Reverse DNS |

### Operating modes (FortiGate style)

| Mode | Behaviour |
|----------|---------------|
| **Recursive** | Local zones, then full resolution (root servers). With system forwarders it tries them first (`forward first`) and, if they do not answer, resolves by itself |
| **Forward Only** | Local zones, then only the system forwarders (`forward only`): if they do not answer the query fails |
| **Non-Recursive** | Local zones only (`recursion no`) |

### Conditional forwarders
A **Forward** zone routes the queries for a domain to dedicated servers (e.g. `corp.internal` to the
company DNS), keeping public resolution for everything else.

### Built-in DNS test
Checks DNS resolution straight from the GUI with `dig @localhost`.

### Who queries, where it listens, firewall

Three separate settings, each with its own effect (2.38.1, 2.40.0):

| Setting | API field | Effect in BIND / nftables |
|---|---|---|
| Who can query | `allow_query`: `localnets`, `any` or a list of addresses and networks (`192.0.2.0/24; !192.0.2.9`) | `allow-query { ... };` |
| Listening interfaces | `listen_interfaces`: `[]` = all, or the names (`["eth1", "wg0"]`, WireGuard interfaces and tunnels included) | `listen-on { 127.0.0.1; <IPv4 of the interfaces>; };`, `[]` → `listen-on { any; };` |
| Port 53 in the firewall | (derived) | `MOD_DNS_INPUT`: UDP/TCP 53 accepted only inbound from the chosen interfaces, on all with `[]`; closed when the service is stopped |

- Interfaces go to madmind by name: madmind reads their IPv4 addresses at every apply and every 15 s,
  and rewrites `named.conf.options` when they change (a tunnel that comes up after named, a DHCP
  renewal). A chosen interface without an address (missing, down) never widens listening: without
  addresses named stays on 127.0.0.1.
- `localnets` includes the WAN's network if named listens there too. A resolver reachable from the
  internet must be chosen explicitly: `any` plus a listening WAN interface.
- IPv6: named does not listen (`listen-on-v6 { none; }`).
- The settings are checked with `named-checkconf` before saving: a refused value leaves both the saved
  and the active configuration unchanged.

### DNSSEC

`dnssec_validation` turns on validation of the answers received (`dnssec-validation auto`): an answer
with an invalid signature is dropped. It does not encrypt DNS traffic and does not sign the local
zones.

### Authoritative servers and reverse zones (2.40.0)

A master zone can have `soa_mname`, `soa_rname` (saved as a name, `hostmaster.example.test`; the API
also accepts `hostmaster@example.test`) and `nameservers` (JSON
`[{"name": "ns1.example.test", "ipv4": "192.0.2.53", "ipv6": "2001:db8::53"}]`, at most 13):

- one NS record per server; addresses (glue) only for names inside the zone, refused for those
  outside;
- a name inside the zone must have an address (here or in an A/AAAA record), otherwise the zone is
  refused;
- empty MNAME: the first name server.

Without these fields a zone stays as it was: `ns1.<zone>` with `ns1 A 127.0.0.1`. A reverse zone
(`*.in-addr.arpa`, `*.ip6.arpa`) gets instead `SOA localhost. root.localhost.` and `NS localhost.`, no A
record. When creating a zone, "Reverse zone from subnet" fills in the name from an IPv4 /8, /16 or /24
network (no RFC 2317 and no IPv6 zones from a subnet).

## How it works (2.23.0)

The backend writes no BIND file and runs no systemctl. `sync.py` builds the desired configuration
from the DB (settings, enabled zones and their records, `running` = `service_enabled`) and sends it to
madmind (`dns_apply`). madmind writes `named.conf.options`, `named.conf.local` and the zone files in
`/etc/bind/zones/` from typed values, checks them with `named-checkconf` / `named-checkzone` before
replacing those named reads, and starts, reloads or stops `named.service`; if named does not accept
the new files it puts the previous ones back. A zone's SOA serial rises only when its content changes.
The last configuration is in `/var/lib/madmind/dns.json` and madmind applies it again at its own start
(named comes back up at boot even without the backend).

A record, a zone and the settings are checked before the commit (`dns_check`, the same checks without
touching anything): a value named-checkzone / named-checkconf would refuse (e.g. a CNAME next to other
data) returns 400 and is not saved. Every value is checked again in `sync.py` too (a row may come from
a restored archive): an invalid zone stays out, an invalid record stays out of its zone, both in the
log.

## Layout

```
modules/dns/
├── manifest.json              # Module manifest
├── models.py                  # DB models (SQLModel) + Pydantic schemas
├── service.py                 # Settings, validation, dig test, statistics
├── sync.py                    # Desired configuration → madmind (dns_apply/dns_check/dns_status)
├── router.py                  # FastAPI endpoints
├── hooks/
│   ├── post_install.py        # Post-installation setup
│   ├── on_startup.py          # Configuration to madmind at start
│   ├── post_restore.py        # Configuration to madmind after a restore
│   ├── firewall_ir.py         # Port 53 in the nftables ruleset (only on listening interfaces)
│   └── on_disable.py          # Empty configuration to madmind, named stopped
├── migrations/
│   └── 001_initial.py         # DB tables
└── static/
    └── views/
        └── main.js            # Frontend (4 tabs)
```

## Database tables

| Table | Description |
|---------|-------------|
| `dns_settings` | Global configuration (mode, forwarders, interfaces, service active) |
| `dns_zone` | DNS zones with SOA parameters, SOA names and name servers (master) or servers (forward, stub); columns `soa_mname`, `soa_rname`, `nameservers` from step `upgrades/0001_soa_ns.py` |
| `dns_record` | DNS records of every zone |

## API endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/modules/dns/status` | Service state + statistics |
| POST | `/api/modules/dns/apply` | Configuration to madmind + named restart |
| POST | `/api/modules/dns/start` | Start named |
| POST | `/api/modules/dns/stop` | Stop named |
| POST | `/api/modules/dns/restart` | Restart named |
| GET/PUT | `/api/modules/dns/settings` | Global settings |
| GET/POST | `/api/modules/dns/zones` | List/create zones |
| GET/PATCH/DELETE | `/api/modules/dns/zones/{id}` | Zone detail/edit/delete |
| GET/POST | `/api/modules/dns/zones/{id}/records` | Records of a zone |
| PATCH/DELETE | `/api/modules/dns/records/{id}` | Edit/delete a record |
| POST | `/api/modules/dns/test` | DNS test query |

## System dependencies

- `bind9` — DNS server
- `bind9-utils` — `named-checkconf`, `named-checkzone` (used by madmind)
- `bind9-dnsutils` — `dig`

## Core integration

- **madmind**: BIND files, checks and `named.service` (see above)
- **Firewall**: `hooks/firewall_ir.py` opens UDP/TCP port 53 in the core's nftables ruleset, only on
  the listening interfaces
- **Permissions**: `dns.view` (view), `dns.manage` (service/settings), `dns.zones` (zone CRUD),
  `dns.records` (record CRUD)

## Workflow

1. Install the module from the Modules page
2. Configure the global settings (mode, forwarders)
3. Create the DNS zones (master, or forward for conditional forwarders)
4. Add records to the master zones: every change is applied at once
5. Start the service (or "Apply configuration" to rewrite everything and restart named)
