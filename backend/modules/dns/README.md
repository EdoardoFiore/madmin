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
| **Ricorsivo** | Controlla le zone locali, poi inoltra ai forwarder upstream |
| **Solo Forwarding** | Inoltra tutte le query ai forwarder di sistema |
| **Non Ricorsivo** | Risponde solo dalle zone locali, non inoltra |

### Forwarder Condizionali
Una zona **Forward** instrada le query per un dominio verso server dedicati (es. `corp.internal` verso il DNS aziendale), mantenendo la risoluzione pubblica per tutto il resto.

### Test DNS Integrato
Verifica la risoluzione DNS direttamente dalla GUI tramite `dig @localhost`.

## Come funziona (2.23.0)

Il backend non scrive file di BIND e non esegue systemctl. `sync.py` costruisce dal DB la configurazione voluta (impostazioni, zone abilitate e loro record, `running` = `service_enabled`) e la invia a madmind (`dns_apply`). madmind scrive `named.conf.options`, `named.conf.local` e i file di zona in `/etc/bind/zones/` da valori tipizzati, li controlla con `named-checkconf` / `named-checkzone` prima di sostituire quelli letti da named, e avvia, ricarica o ferma `named.service`; se named non accetta i nuovi file rimette i precedenti. Il serial SOA di una zona sale solo quando il suo contenuto cambia. L'ultima configurazione è in `/var/lib/madmind/dns.json` e madmind la riapplica al proprio avvio (named torna su al boot anche senza il backend).

Un record viene controllato prima del commit (`dns_check`, stessi controlli senza toccare nulla): un record che named-checkzone rifiuterebbe (es. CNAME accanto ad altri dati) torna 400 e non viene salvato. Ogni valore viene ricontrollato anche in `sync.py` (una riga può arrivare da un archivio ripristinato): una zona non valida resta fuori, un record non valido resta fuori dalla sua zona, entrambi nel log.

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
│   ├── firewall_ir.py         # Porte 53 nel ruleset nftables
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
| `dns_zone` | Zone DNS con parametri SOA (master) o server (forward, stub) |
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
- **Firewall**: `hooks/firewall_ir.py` apre le porte 53 UDP/TCP nel ruleset nftables del core
- **Permessi**: `dns.view` (visualizzazione), `dns.manage` (servizio/settings), `dns.zones` (CRUD zone), `dns.records` (CRUD record)

## Workflow

1. Installa il modulo dalla pagina Moduli
2. Configura le impostazioni globali (modalità, forwarder)
3. Crea le zone DNS (master, o forward per i forwarder condizionali)
4. Aggiungi i record nelle zone master: ogni modifica è applicata subito
5. Avvia il servizio (o "Applica Config" per riscrivere tutto e riavviare named)
