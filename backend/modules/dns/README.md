# DNS Server Module

Modulo MADMIN per la gestione completa di un server DNS basato su **BIND9**, ispirato alle funzionalità del DNS Server di FortiGate.

## Funzionalità

### Gestione Zone
- **Zone Master** — gestione completa dei record DNS tramite GUI
- **Zone Forward** — inoltra tutte le query per un dominio a DNS remoti
- **Zone Stub** — delega la risoluzione a server DNS remoti

### Tipi di Record Supportati
| Tipo | Descrizione |
|------|-------------|
| A | Mappa hostname a IPv4 |
| AAAA | Mappa hostname a IPv6 |
| CNAME | Alias verso altro hostname |
| MX | Mail Exchange (con priorità) |
| TXT | Testo libero (SPF, DKIM, etc.) |
| SRV | Service record (con priorità, peso, porta) |
| NS | Name Server delegato |
| PTR | Reverse DNS |

### Modalità Operative (stile FortiGate)

| Modalità | Comportamento |
|----------|---------------|
| **Ricorsivo** | Zone locali, poi risoluzione completa (root server). Con forwarder di sistema li prova prima (`forward first`) e, se non rispondono, risolve da sé |
| **Solo Forwarding** | Zone locali, poi solo i forwarder di sistema (`forward only`): se non rispondono la query fallisce |
| **Non Ricorsivo** | Solo le zone locali (`recursion no`) |

### Forwarder Condizionali
Una zona **Forward** instrada le query per un dominio verso server dedicati (es. `corp.internal` verso il DNS aziendale), mantenendo la risoluzione pubblica per tutto il resto.

### Test DNS Integrato
Verifica la risoluzione DNS direttamente dalla GUI tramite `dig @localhost`.

### Chi interroga, dove ascolta, firewall

Tre impostazioni separate, ognuna con il suo effetto (2.38.1, 2.40.0):

| Impostazione | Campo API | Effetto in BIND / nftables |
|---|---|---|
| Chi può interrogare | `allow_query`: `localnets`, `any` o una lista di indirizzi e reti (`192.0.2.0/24; !192.0.2.9`) | `allow-query { ... };` |
| Interfacce in ascolto | `listen_interfaces`: `[]` = tutte, oppure i nomi (`["eth1", "wg0"]`, interfacce WireGuard e tunnel comprese) | `listen-on { 127.0.0.1; <IPv4 delle interfacce>; };`, `[]` → `listen-on { any; };` |
| Porta 53 nel firewall | (derivata) | `MOD_DNS_INPUT`: UDP/TCP 53 accettate solo in ingresso dalle interfacce scelte, su tutte con `[]`; chiusa a servizio fermo |

- Le interfacce vanno a madmind per nome: madmind legge i loro IPv4 a ogni applicazione e ogni 15 s, e riscrive `named.conf.options` quando cambiano (un tunnel che si accende dopo named, un rinnovo DHCP). Un'interfaccia scelta senza indirizzo (assente, spenta) non allarga mai l'ascolto: senza indirizzi named resta su 127.0.0.1.
- `localnets` comprende la rete della WAN se named ascolta anche lì. Un resolver raggiungibile da Internet va scelto in modo esplicito: `any` più un'interfaccia WAN in ascolto.
- IPv6: named non ascolta (`listen-on-v6 { none; }`).
- Le impostazioni sono controllate con `named-checkconf` prima del salvataggio: un valore rifiutato lascia invariate la configurazione salvata e quella attiva.

### DNSSEC

`dnssec_validation` attiva la validazione delle risposte ricevute (`dnssec-validation auto`): una risposta con firma non valida viene scartata. Non cifra il traffico DNS e non firma le zone locali.

### Server autoritativi e zone inverse (2.40.0)

Una zona master può avere `soa_mname`, `soa_rname` (salvato come nome, `hostmaster.example.test`; l'API accetta anche `hostmaster@example.test`) e `nameservers` (JSON `[{"name": "ns1.example.test", "ipv4": "192.0.2.53", "ipv6": "2001:db8::53"}]`, al massimo 13):

- un record NS per ogni server; gli indirizzi (glue) solo per i nomi dentro la zona, rifiutati per quelli fuori;
- un nome dentro la zona deve avere un indirizzo (qui o in un record A/AAAA), altrimenti la zona viene rifiutata;
- MNAME vuoto: il primo name server.

Senza questi campi una zona resta com'era: `ns1.<zona>` con `ns1 A 127.0.0.1`. Una zona inversa (`*.in-addr.arpa`, `*.ip6.arpa`) riceve invece `SOA localhost. root.localhost.` e `NS localhost.`, nessun record A. Nella creazione di una zona, "Zona inversa da subnet" compila il nome da una rete IPv4 /8, /16 o /24 (niente RFC 2317 né zone IPv6 da subnet).

## Come funziona (2.23.0)

Il backend non scrive file di BIND e non esegue systemctl. `sync.py` costruisce dal DB la configurazione voluta (impostazioni, zone abilitate e loro record, `running` = `service_enabled`) e la invia a madmind (`dns_apply`). madmind scrive `named.conf.options`, `named.conf.local` e i file di zona in `/etc/bind/zones/` da valori tipizzati, li controlla con `named-checkconf` / `named-checkzone` prima di sostituire quelli letti da named, e avvia, ricarica o ferma `named.service`; se named non accetta i nuovi file rimette i precedenti. Il serial SOA di una zona sale solo quando il suo contenuto cambia. L'ultima configurazione è in `/var/lib/madmind/dns.json` e madmind la riapplica al proprio avvio (named torna su al boot anche senza il backend).

Un record, una zona e le impostazioni vengono controllati prima del commit (`dns_check`, stessi controlli senza toccare nulla): un valore che named-checkzone / named-checkconf rifiuterebbe (es. CNAME accanto ad altri dati) torna 400 e non viene salvato. Ogni valore viene ricontrollato anche in `sync.py` (una riga può arrivare da un archivio ripristinato): una zona non valida resta fuori, un record non valido resta fuori dalla sua zona, entrambi nel log.

## Struttura

```
modules/dns/
├── manifest.json              # Manifest del modulo
├── models.py                  # Modelli DB (SQLModel) + Pydantic schemas
├── service.py                 # Impostazioni, validazione, test con dig, statistiche
├── sync.py                    # Configurazione voluta → madmind (dns_apply/dns_check/dns_status)
├── router.py                  # API endpoints FastAPI
├── hooks/
│   ├── post_install.py        # Setup post-installazione
│   ├── on_startup.py          # Configurazione a madmind all'avvio
│   ├── post_restore.py        # Configurazione a madmind dopo un restore
│   ├── firewall_ir.py         # Porte 53 nel ruleset nftables (solo sulle interfacce in ascolto)
│   └── on_disable.py          # Configurazione vuota a madmind, named fermato
├── migrations/
│   └── 001_initial.py         # Migrazione tabelle DB
└── static/
    └── views/
        └── main.js            # Frontend (4 tab)
```

## Tabelle Database

| Tabella | Descrizione |
|---------|-------------|
| `dns_settings` | Configurazione globale (modalità, forwarder, interfacce, servizio attivo) |
| `dns_zone` | Zone DNS con parametri SOA, nomi SOA e name server (master) o server (forward, stub); colonne `soa_mname`, `soa_rname`, `nameservers` dal passo `upgrades/0001_soa_ns.py` |
| `dns_record` | Record DNS di ogni zona |

## API Endpoints

| Metodo | Path | Descrizione |
|--------|------|-------------|
| GET | `/api/modules/dns/status` | Stato servizio + statistiche |
| POST | `/api/modules/dns/apply` | Configurazione a madmind + riavvio named |
| POST | `/api/modules/dns/start` | Avvia named |
| POST | `/api/modules/dns/stop` | Ferma named |
| POST | `/api/modules/dns/restart` | Riavvia named |
| GET/PUT | `/api/modules/dns/settings` | Impostazioni globali |
| GET/POST | `/api/modules/dns/zones` | Lista/crea zone |
| GET/PATCH/DELETE | `/api/modules/dns/zones/{id}` | Dettaglio/modifica/elimina zona |
| GET/POST | `/api/modules/dns/zones/{id}/records` | Record di una zona |
| PATCH/DELETE | `/api/modules/dns/records/{id}` | Modifica/elimina record |
| POST | `/api/modules/dns/test` | Test query DNS |

## Dipendenze di Sistema

- `bind9` — server DNS
- `bind9-utils` — `named-checkconf`, `named-checkzone` (usati da madmind)
- `bind9-dnsutils` — `dig`

## Integrazione Core

- **madmind**: file di BIND, controlli e `named.service` (vedi sopra)
- **Firewall**: `hooks/firewall_ir.py` apre le porte 53 UDP/TCP nel ruleset nftables del core, solo sulle interfacce in ascolto
- **Permessi**: `dns.view` (visualizzazione), `dns.manage` (servizio/settings), `dns.zones` (CRUD zone), `dns.records` (CRUD record)

## Workflow

1. Installa il modulo dalla pagina Moduli
2. Configura le impostazioni globali (modalità, forwarder)
3. Crea le zone DNS (master, o forward per i forwarder condizionali)
4. Aggiungi i record nelle zone master: ogni modifica è applicata subito
5. Avvia il servizio (o "Applica Config" per riscrivere tutto e riavviare named)
