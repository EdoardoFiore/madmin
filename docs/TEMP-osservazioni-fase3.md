# Osservazioni sulla chiusura della Fase 3 (documento temporaneo)

Scritto il 2026-12-09 su `feat/madmin-2` @ `9f3a5c0` (2.30.0, CI ed e2e verdi).
Sono deduzioni da una lettura del codice, non verifiche: niente è stato
modificato. Da cancellare quando la Fase 3 è chiusa.

## Dove sta il piano

Il piano è la tabella "Fasi" di `docs/madmin2/architettura.md`; l'analisi di
partenza è in `docs/madmin2/preanalisi.md`. Fasi T, F, 0, 1 e 2 sono fatte, e
anche la coda Log (eventi 2.28, bloccati 2.29, traffico 2.30). La Fase 3
(WireGuard 2.20, IPsec 2.21, OpenVPN 2.22, DNS 2.23, Kea 2.24, reverse proxy
2.25, segreti 2.26, PKI 2.27) è quasi chiusa. Il suo criterio di uscita,
"nessun file né comando di sistema nei moduli", **non è ancora soddisfatto**.

## 1. Hook di ciclo di vita che toccano ancora il sistema

Le operazioni a regime passano da madmind (`*_apply`). Gli hook di attivazione
e disattivazione invece agiscono ancora direttamente sul sistema:

| File | Cosa fa ancora |
|---|---|
| `modules/wireguard/hooks/post_install.py` | `modprobe wireguard`, crea `/etc/wireguard` 0700, scrive `/etc/sysctl.d/99-wireguard.conf` e lancia `sysctl -p` |
| `modules/wireguard/hooks/on_disable.py` | `systemctl disable --now wg-quick@*`, `wg show interfaces`, `wg-quick down`, `ip link delete`, svuota `/etc/wireguard`, rimuove il file sysctl |
| `modules/openvpn/hooks/post_install.py` | crea `/etc/openvpn/server` e `/var/log/openvpn`, scrive `/proc/sys/net/ipv4/ip_forward` e `99-openvpn.conf` |
| `modules/openvpn/hooks/on_disable.py` | `systemctl disable --now openvpn-server@* openvpn-client@* openvpn@*`, svuota `/etc/openvpn/{server,client}` e `/var/log/openvpn`, toglie socket e status in `/run` |
| `modules/strongswan/hooks/post_install.py` | sysctl, `logging_conf`, diversi `subprocess.run` (righe 57-162) |
| `modules/strongswan/hooks/on_disable.py` | `subprocess.run` (riga 53) |
| `modules/dns/hooks/post_install.py` | `mkdir /etc/bind/zones`, `systemctl stop/disable named bind9`, scrive `named.conf.local` |
| `modules/dns/hooks/on_disable.py` | dopo `dns_apply` vuoto fa anche `systemctl stop/disable named bind9` |
| `modules/dhcp/hooks/on_disable.py` | dopo `dhcp_apply` vuoto fa `systemctl disable --now kea-dhcp4-server isc-dhcp-server` |
| `modules/dhcp/sync.py:62` | `systemctl` (`migrate_units`) |
| `modules/openvpn/sync.py:414` | `systemctl is-active` |

Note:
- **ip_forward è già del core**: l'installer scrive `/etc/sysctl.d/99-madmin.conf`
  (`scripts/setup-madmin.sh:532`). Gli hook dei moduli che lo impostano sono
  ridondanti e si possono togliere senza sostituirli.
- **`modprobe wireguard`**: secondo il commento in `scripts/systemd/madmind.service`
  il kernel carica il modulo da solo alla creazione del link via netlink.
  Probabilmente si toglie senza sostituto (da verificare in e2e).
- **Teardown in madmind**: un'ipotesi naturale è un'operazione tipizzata
  (es. `module_purge` con enum del modulo) in cui madmind sa cosa rimuovere.
  Richiede però di allargare il sandbox di `madmind.service`: oggi
  `ReadWritePaths` copre `/etc/openvpn`, `/etc/bind`, `/etc/kea`,
  `/etc/nginx-revproxy`, ma non `/etc/wireguard`, `/etc/swanctl`,
  `/etc/sysctl.d`, `/var/log/openvpn`, né i file in `/run/openvpn*`.
- **Possibile semplificazione per DNS e DHCP**: verificare se
  `dns_apply`/`dhcp_apply` con `running: false` fanno già anche il `disable`
  della unit (`madmind/src/dns.rs`, `dhcp.rs`). Se sì, lo `systemctl` negli
  hook è solo una ridondanza.

## 2. Reverse proxy

`modules/reverseproxy/service.py` contiene ancora:
- `install_instance` e `uninstall_instance` (unit `nginx-revproxy`, logrotate, hook di rinnovo);
- certbot: `issue_certificate` e `revoke_certificate` (righe 536-610, `subprocess.run` a 564, 594, 601);
- preflight con `nginx -t` del sistema e i processi in ascolto (righe 284-377);
- `migrate_legacy_layout`;
- `atomic_write` alla riga 427.

`modules/reverseproxy/router.py:99` esegue `ip -j addr show`.

`architettura.md` assegna esplicitamente unit, logrotate, hook e certbot alla
Fase 4. Va deciso se restano lì o se la Fase 3 li assorbe.

## 3. Comandi non privilegiati rimasti nei moduli

Questi strumenti non scrivono sul sistema. Funzionerebbero anche con
`User=madmin`, tranne `journalctl`:
- `modules/wireguard/service.py:213`: `qrencode`;
- `modules/dns/service.py:77`: `dig @127.0.0.1` (test query);
- `modules/strongswan/service.py:112`: `journalctl -u strongswan`
  (`get_tunnel_logs`, esposto da `router.py:343`). Serve root o il gruppo
  `systemd-journal`, quindi diventa un problema in Fase 4. Inoltre
  `ipsec_initiate` restituisce già il log della negoziazione: verificare se
  questo endpoint serve ancora.

Va deciso se il criterio "nessun comando" si applica anche a questi o solo ai
privilegiati. La preanalisi conta i punti privilegiati.

## 4. Codice di migrazione legacy

Esiste solo perché `MIN_UPGRADE_FROM = "2.0.0"` (`backend/config.py:18`):
- `modules/wireguard/sync.py:327` `migrate_from_wg_quick` (fa `wg-quick down` delle interfacce di prima della 2.20);
- rimozione dei `madmin_*.conf` da `/etc/swanctl/conf.d` (strongswan, prima della 2.21);
- `pki.migrate_from_files` di OpenVPN (easy-rsa → DB, prima della 2.27) e `legacy_files` nel manifest;
- `modules/dhcp/sync.py` `migrate_units` (isc-dhcp-server → Kea).

`architettura.md` dice che le cartelle easy-rsa "spariranno in un blocco
successivo". Alzare `MIN_UPGRADE_FROM` (es. a 2.27.0) permette di togliere
tutto questo. È una decisione di prodotto: dipende da quali istanze 2.x
esistono.

## 5. `spec_provider` non esiste

`architettura.md`, sezione "Moduli", descrive un manifest con `spec_provider`
e `async def spec(session) -> ModuleSpec`. Nel codice non c'è. Ogni modulo ha
un suo `modules/<id>/sync.py`, chiamato dai propri hook (`on_startup`,
`post_restore`) e da altri punti del core (es. `core/provisioning/service.py:443`
per DHCP).

Due strade:
- aggiornare il documento perché il pattern `sync.py` diventi quello ufficiale;
- implementare l'interfaccia generica nel loader.

## 6. Incongruenze di documentazione da sapere

`CLAUDE.md` nella radice descrive in larga parte MADMIN 1.x. Su questo branch
non è più vero, e chi si fida del file sbaglia:
- parla di iptables, `MOCK_IPTABLES` e isc-dhcp-server, mentre qui ci sono nftables via madmind e Kea;
- dice "niente test né CI nel repo", ma qui ci sono `tests/`, `.github/workflows/ci.yml` e `e2e.yml` (Fase T);
- dice "nessuna migrazione", ma esistono `backend/core/migrations/` e `modules/<id>/upgrades/` (vedi `docs/RELEASING.md`).

Fanno fede `docs/madmin2/architettura.md`, `docs/RELEASING.md`, `CHANGELOG.md`
e `tests/README.md`.

## 7. Vincoli pratici osservati

- I test girano **solo in GitHub Actions** (`tests/README.md`); su questa workstation non c'è Rust e WSL non parte.
- Convenzione di versione: ogni blocco pushato porta bump di `MADMIN_VERSION`, una voce in `CHANGELOG.md` e un tag `vX.Y.Z` (pushato su `github`). Un cambio a un modulo alza anche la versione del modulo.
- Push solo sul remote `github` (EdoardoFiore/madmin), mai `origin` né `opiquad-noc`.

## 8. Dopo la Fase 3 (Fase 4, per contesto)

Il core usa ancora `subprocess` in modo diffuso. Conteggio grezzo delle
chiamate per directory:

| Directory di `core/` | Chiamate |
|---|---|
| settings | 23 |
| manager | 18 |
| firewall | 18 |
| system | 6 |
| network | 5 |
| audit | 4 |
| cron | 4 |
| services | 4 |

La sezione "Sistema" di `architettura.md` elenca cosa deve passare a madmind
(crontab, cattura pacchetti, apt/reboot/update, CA e principals di sshd,
allowlist di `irrecoverable_files`) prima di `User=madmin`.

## 9. Bug aperto: il commit-confirm si può confermare anche dopo essersi tagliati fuori

Riguarda la Fase 2, non la 3. A differenza del resto del documento è **successo
davvero** (2026-12-09): cancellata la regola INPUT che apre il pannello e
premuto "Conferma", la conferma è passata e l'accesso a MADMIN è andato perso.
La causa qui sotto è dedotta dal codice, non riprodotta. Se questo file viene
cancellato prima della correzione, il bug va annotato altrove.

**Causa.**
- La catena `input` accetta `ESTABLISHED,RELATED` prima delle regole
  dell'utente (`backend/core/firewall/ir.py:504`, `MADMIN_BUILTIN_ESTABLISHED`).
  Senza la regola le connessioni nuove sono bloccate, ma quella keep-alive già
  aperta dal browser continua a passare.
- `POST /api/firewall/commit/confirm` viaggia su quella connessione.
  `commit.confirm()` (`backend/core/firewall/commit.py`) chiama subito
  `firewall_confirm`, senza controllare che il pannello accetti ancora una
  connessione nuova.
- Non serve confermare in fretta: il banner interroga `/firewall/commit` ogni
  4 s (`PENDING_POLL` in `frontend/assets/js/commit-banner.js`) e può tenere
  viva la connessione per tutta la prova (120 s di default).

**Effetto.** Il ruleset che blocca il pannello diventa la copia di boot, quindi
resta anche dopo un riavvio. Il rollback automatico protegge solo chi non
conferma. Quando la connessione aperta si chiude, si rientra solo da un accesso
che il firewall consente ancora o dalla console della VM.

**Non coperto dai test.** `tests/e2e/test_commit.py` prova conferma, rollback,
scadenza e riavvio, ma mai la conferma di una modifica che toglie l'accesso al
pannello.
