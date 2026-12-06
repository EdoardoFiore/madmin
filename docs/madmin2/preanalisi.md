# MADMIN 2 — preanalisi

Stato di partenza: MADMIN 1.5.3 (`feat/manager-agent`, Ubuntu 24.04). Questa analisi dice cosa va spostato in madmind, in che ordine e con quale rischio.

## Inventario dei punti privilegiati

Conteggio statico delle chiamate a `subprocess`/`run_safe` (exec) e delle scritture su file (write) per pacchetto:

| Pacchetto | exec | write | Destinazione in MADMIN 2 |
|---|---:|---:|---|
| modules/wireguard | 77 | 6 | Fase 3: netlink, peer e chiavi in madmind |
| modules/openvpn | 75 | 16 | Fase 3: renderer, management socket, PKI in madmind |
| modules/strongswan | 43 | 5 | Fase 3: VICI, PSK in madmind |
| core/firewall | 33 | 4 | Fase 2: compilatore nft, sessioni ctnetlink |
| modules/reverseproxy | 11 | 7 | Fase 3: renderer nginx-revproxy |
| modules/dns | 10 | 10 | Fase 3: renderer bind |
| core/manager | 9 | 9 | Fase 4: apt, reboot, update, sshd via madmind |
| modules/dhcp | 7 | 6 | Fase 3: Kea (isc-dhcp-server è deprecato in 26.04) |
| core/settings | 7 | 4 | Fase 4: nginx gestione, hostname, tempo |
| core/backup | 0 | 8 | Fase 4: i file irrecuperabili da allowlist |
| core/network, core/services, core/system, core/cron, core/audit, core/files | 13 | 2 | Fase 4 |

API: 307 endpoint. Oggi sono coperti da zero test.

## Comportamenti che il progetto deve correggere

- **Il backend gira come root.** `scripts/systemd/madmin.service` ha `User=root`. Non esistono un utente `madmin` di sistema né regole sudo: il confine di privilegio va costruito da zero (madmind).
- **Ogni CRUD applica subito.** Non esistono candidate e commit: una modifica a metà lascia il sistema in uno stato intermedio. Rollback e commit-confirm non esistono.
- **Il firewall si applica in più passi.** Oggi l'apply è:
  1. `iptables-restore --noflush`;
  2. ipset separati;
  3. `rebuild_chain_jumps()` (`core/firewall/orchestrator.py`).

  Inoltre i moduli scrivono iptables a pezzi con `run_safe`, che ingoia gli errori. Le chain dei moduli vengono persistite solo se l'orchestratore salva dopo di loro, le chain orfane non vengono mai ripulite e i moduli non usano lock.
- **`dhcpd.conf` ha due scrittori**: il modulo DHCP e la sincronizzazione delle interfacce.
- **La semantica è duplicata.** Tracer, `shadow.py` e `flowmatch.py` simulano iptables sul modello DB, e il compilatore produce un'altra rappresentazione. In MADMIN 2 analisi e compilazione lavorano sullo stesso modello compilato.

## Vulnerabilità chiuse in 1.5.3 (da riportare a main 1.2.x)

| Problema | Correzione |
|---|---|
| Restore manipolato → root: `post_restore` di WireGuard e OpenVPN scriveva i file dalle righe del DB senza i controlli dell'API | Ogni valore viene ricontrollato; la riga non valida viene saltata |
| `custom_nginx_config`: un `#` tra virgolette nascondeva il resto della riga, e una `}` chiudeva il blocco server | Tokenizer come quello di nginx, ricontrollo al render |
| Nomi interfaccia non validati in rotte e LAN client (un `+` è un jolly per iptables) | Validatore `iface_name` |
| `madmin-update rebuild-venv` cancellava il venv prima di verificare le wheel | Verifica prima di cancellare |

Restano aperti, e li chiude MADMIN 2:
- i segreti VPN in chiaro nel DB;
- il backend root.

## Piattaforma Ubuntu 26.04

Componenti: kernel 7.0, Python 3.14, Rust 1.93.1, systemd 259, sudo-rs, rust-coreutils, PostgreSQL 18, apt 3.1, OpenSSH 10.2.

| Rischio | Azione |
|---|---|
| `requirements.lock` risolto per Python 3.12 | Risolverlo di nuovo per 3.14 e testarlo in CI |
| `sqlmodel<0.0.45` (datetime naive) | Datetime aware più uno step di migrazione `timestamptz` |
| `bcrypt==4.0.1` | Aggiornare e verificare gli hash esistenti in CI |
| Python 3.13+ attiva `VERIFY_X509_STRICT` | Verificare il mTLS col manager: i certificati devono avere le estensioni richieste |
| `sudo -u postgres` nell'installer con sudo-rs | Usare `runuser -u postgres` |
| rust-coreutils | Verificare gli script di installazione e update in e2e |
| Output di apt 3.1, needrestart, `systemctl list-timers` | Parser coperti da test con output reali di 26.04 |
| isc-dhcp-server deprecato | Kea (Fase 3) |
| I programmi eBPF di aya richiedono nightly | Toolchain separata, solo dopo il GA |

## Comportamenti voluti da mantenere

- Disattivare un modulo VPN rimuove tutto ciò che riguarda quella VPN sulla macchina (interfacce, unit, `/etc/wireguard`, `/etc/openvpn/{server,client}` con la PKI, log, sysctl), come se il modulo non fosse mai stato attivato. La via di ritorno è l'export fatto prima della disattivazione. In MADMIN 2 lo farà madmind, con lo stesso perimetro.

## Ordine e sforzo

1. **Fase T e Fase 0 (2.0.x–2.1.x).** Test e CI prima di toccare il comportamento, poi la base 26.04. Rischio basso, sforzo medio.
2. **Fase 1.** madmind senza responsabilità (hello/health) dentro la release e l'updater. Rischio basso.
3. **Fase 2.** Firewall in nft con commit-confirm. Rischio alto: i golden test sui casi attuali devono passare prima di togliere iptables.
4. **Fase 3.** Un modulo alla volta, ognuno con un minor. Rischio medio.
5. **Fase 4.** `User=madmin`. Rischio medio: ogni accesso residuo a `/etc` emerge nell'e2e con la sandbox attiva.
