# MADMIN 2 — architettura

MADMIN 2 gira su Ubuntu 26.04. Il passaggio da 1.x (Ubuntu 24.04) avviene sostituendo la VM: installazione pulita, restore dell'archivio di configurazione, nuova registrazione presso il manager. Non esiste un aggiornamento in place da 1.x (`MIN_UPGRADE_FROM = "2.0.0"`).

Obiettivi, in ordine:
- sicurezza del codice;
- robustezza;
- affidabilità dell'applicazione delle regole, con controllo completo sulle sessioni;
- velocità del traffico.

## Processi

| Processo | Linguaggio | Utente | Ruolo |
|---|---|---|---|
| `madmin` | Python (FastAPI) | `madmin`, sandbox systemd | UI/API, DB, configurazione candidate, utenti/RBAC, audit applicativo, agente del manager. Non accede a `/etc` e non esegue comandi di sistema. Legge gli input non fidati (archivi, `.ovpn`, certificati). |
| `madmind` | Rust | root, `ProtectSystem=strict` con `ReadWritePaths` dichiarati, nessuna porta di rete | È l'unico a riconciliare lo stato privilegiato. Ascolta su `/run/madmind/madmind.sock` (0660 root:madmin) e identifica il chiamante con SO_PEERCRED. `unsafe` è vietato, salvo nei crate FFI. |
| `madmind-boot` | Rust (oneshot) | root | Gira prima di `network-pre.target`. Applica l'ultima versione confermata oppure un ruleset fail-closed. |

Il confine di privilegio è l'API tipizzata del socket (crate `madmind-api`, JSON Schema). Il backend chiede uno stato e madmind decide come raggiungerlo.

## Modello di configurazione

1. La candidate vive nel DB.
2. "Applica" mostra il diff (regole, NAT, VPN, servizi) e crea un **commit**: una versione numerata e immutabile dello stato tipizzato.
3. madmind esegue questi passi:
   - controlla schema e semantica, ricontrollando ogni valore, anche quelli di un restore;
   - compila;
   - fa un dry-run;
   - applica in ordine: interfacce, VPN, firewall, servizi. Se un passo fallisce, ripristina a ritroso.
4. **Commit-confirm**:
   - `manual` se il commit tocca la raggiungibilità della gestione o la rete;
   - `auto` (safe mode) negli altri casi.
   
   Allo scadere senza conferma torna alla versione precedente.

   Stato (2.12.0, solo firewall): una modifica fatta da una persona che cambia le catene input, gw_excepts, gw_protect, prerouting o i set viene caricata con `firewall_apply_pending`. madmind tiene la copia di boot (`/var/lib/madmind/firewall.nft`) come ultimo ruleset confermato, segna la prova con `firewall.pending` accanto e ricarica la copia di boot alla scadenza (timer suo, controllato ogni secondo), su `firewall_rollback` o al proprio riavvio. `firewall_confirm` rende il ruleset caricato la nuova copia di boot. Il database segue madmind (`core/firewall/commit.py`): le versioni in prova diventano `confirmed` o `rolled_back`, e in caso di ritorno lo stato del firewall dell'ultima versione confermata viene riscritto nel database e registrato come versione `rollback`. Finché il database non è allineato nessun ruleset costruito da esso viene caricato. Il `rollback N` è `POST /api/config/versions/{n}/restore`.
5. Riconciliazione continua: la deriva viene corretta oppure segnalata.
6. È possibile tornare a una qualunque versione precedente (`rollback N`). Lo storico delle versioni, con i diff, fa da audit della configurazione.
7. L'anti-lockout appartiene a madmind (`/etc/madmin/madmind.toml`). Il backend non può disattivarlo.

Un restore di backup è un commit dello stato importato. Passa per la stessa validazione, quindi un archivio manipolato non può iniettare nulla nei file di sistema.

Gli aggiornamenti automatici dei dati (set FQDN/geo) sono operazioni sui dati. Non richiedono conferma e restano fuori dal versionamento delle regole.

## Sottosistemi di madmind

- **Firewall**:
  - il core Python produce un IR tipizzato del ruleset (`core/firewall/ir.py`, schema in `madmind-api::firewall`); madmind ricontrolla ogni valore (nomi, indirizzi, interfacce, commenti, salti tra catene) e lo compila (`madmind-nft`) in uno script nft;
  - i moduli danno la loro parte con un hook `firewall_ir` (catene costruite dalle loro tabelle, nessun effetto collaterale); il core le aggancia dove le agganciava iptables, e lascia fuori intero un modulo la cui parte non è autonoma;
  - `table inet madmin` caricata in una sola transazione (crea, cancella, ridefinisce): il vecchio ruleset resta finché il nuovo non è caricato tutto;
  - madmind la carica con `nft -f` (dalla 2.11.0 l'unico motore; 2.10.0 con `FIREWALL_ENGINE=nftables`) (`firewall_apply`, `CAP_NET_ADMIN` e `AF_NETLINK` nella unit), la tiene come copia di boot (`/var/lib/madmind/firewall.nft`, 0600) e ogni 30 s la confronta con quanto ha caricato: cambiata o sparita, la ricarica e conta la riparazione; al boot `madmind fw-boot` carica la copia, o una tabella fail-closed se manca o non si carica;
  - i moduli non chiamano il firewall: un commit che scrive le tabelle di un modulo, `module_chain` o `installed_module` (listener SQLAlchemy, `core/firewall/triggers.py`) chiede al core di ricostruire l'IR e ricaricarlo se è cambiato (dopo 1 s, e comunque ogni minuto per lo stato fuori dal DB: indirizzi delle interfacce, servizi fermati); le modifiche del core passano da `apply_rules`, che carica subito e riporta gli errori;
  - dalla 2.11.0 non ci sono iptables, ipset né iptables-persistent: un'istanza aggiornata da un motore iptables perde al primo caricamento le catene MADMIN e i set di ipset (`nft_engine.release_iptables`), così due motori non filtrano gli stessi pacchetti; la parità delle catene dei moduli tra il vecchio codice iptables e gli hook `firewall_ir` è stata verificata in e2e prima della rimozione;
  - IPv6 lasciato passare come oggi finché non c'è una policy IPv6 (`meta nfproto ipv6 accept` in testa agli hook);
  - solo quattro hook gestiti (dalla 2.7.0): input (raggiungibilità della macchina), forward (policy), prerouting dnat (port forward), postrouting snat; niente output, mangle o raw;
  - input: established/related e loopback del motore in cima, drop implicito in fondo, così l'applicazione raggiunge sempre sé stessa;
  - set e verdict map, contatori nominati persistenti;
  - priorità equivalenti a quelle di iptables (raw −300 … srcnat 100), così la semantica attuale resta invariata;
  - policy IPv6 esplicita (ICMPv6 ND/RA);
  - esenzione NAT per IPsec;
  - flowtable sul forwarding (2.17.0): `flowtable fastpath` sui device fisici, VLAN, bond e veth (`core/firewall/fastpath.py`), regola `flow add` per TCP/UDP established senza IPsec in testa a forward; VPN, bridge e tunnel esclusi; la copia di boot è compilata senza flowtable (un device può mancare al boot), madmind tiene solo i device presenti a ogni load; `FIREWALL_FLOWTABLE=false` lo spegne.
- **Analisi**: tracer, regole oscurate o mai usate, anteprima nft, tutte calcolate sul modello compilato (una sola semantica). Il tracer è in madmind dalla 2.18.0 (`firewall_trace`, stessa valutazione di `eval.rs` usata per le sessioni, catene dei moduli comprese); dalla 2.19.0 anche l'analisi delle regole oscurate (`firewall_shadow`, `shadow.rs`): nessuna semantica del firewall resta in Python.
- **Conferma sicura** (2.30.1): una richiesta di conferma che arriva non prova che il pannello sia ancora raggiungibile, perché viaggia su una connessione già aperta e accettata da ESTABLISHED. Prima di confermare, madmind giudica come nuove le connessioni del client verso la porta del pannello (`sessions_list` con `src`): se sarebbero bloccate, o se non si può sapere, l'API risponde 409, la modifica resta in prova e solo `force` la conferma. Loopback e IPv6 non si controllano.
- **Sessioni** (2.15.0): ctnetlink (elenco, cancellazione; eventi più avanti). madmind giudica ogni sessione IPv4 contro l'IR caricato (catene dei moduli incluse) come se iniziasse ora: prerouting (DNAT/redirect), decisione di instradamento dalla tabella main, poi input o forward; ciò che non si può sapere (limiti, interfacce senza rotta, set sconosciuti) rende il verdetto incerto e la sessione non viene chiusa. Chiamate `sessions_list`, `sessions_select` (anteprima o chiusura delle negate, anche per regola), `sessions_close`. L'IR confermato è salvato accanto alla copia di boot (`firewall.json`). Dopo una conferma l'interfaccia propone di chiudere le sessioni non più consentite.
- **Rete**: indirizzi, rotte e /32 dei pool NAT via rtnetlink. Netplan resta per la base di sistema.
- **VPN native**:
  - WireGuard via netlink, senza wg-quick e senza `.conf` (2.20.0): `wg_apply` riceve l'insieme voluto delle interfacce (chiavi, porta, peer, indirizzi, rotte, DNS) e lo applica per differenza (`wg.rs`: rtnetlink per link, indirizzi, rotte e regole, famiglia generic netlink `wireguard` per chiavi e peer; un peer invariato non perde la sessione); una rotta di default passa per una tabella e un fwmark propri con le regole di wg-quick, a priorità fisse; DNS con `resolvectl`. L'ultimo insieme è in `/var/lib/madmind/wireguard.json` (0600) e madmind lo riapplica all'avvio. Il modulo Python costruisce l'insieme dal DB (`modules/wireguard/sync.py`; chiavi generate e sigillate da madmind dalla 2.26.0); al primo avvio dopo l'aggiornamento porta giù con wg-quick le interfacce che aveva alzato (i `.conf` restano per un rollback);
  - strongSwan via VICI, senza file swanctl (2.21.0): `ipsec_apply` riceve l'insieme voluto delle connessioni (indirizzi, proposte, identità, Child SA, PSK) e madmind lo carica in charon sul socket VICI (`vici.rs`, `ipsec.rs`: `load-shared` prima di `load-conn`, una connessione invariata non viene ricaricata; le connessioni `madmin_*` e le chiavi `ike-madmin_*` non più volute vengono terminate e scaricate, il resto di charon non si tocca). Avvio, arresto e stato via `ipsec_initiate` (log della negoziazione), `ipsec_terminate`, `ipsec_status`. L'ultimo insieme è in `/var/lib/madmind/ipsec.json` (0600); ogni 10 s madmind confronta l'avvio di charon (`stats`) e ricarica tutto quando charon è ripartito. Il modulo Python costruisce l'insieme dal DB (`modules/strongswan/sync.py`); al primo avvio dopo l'aggiornamento rimuove i file `madmin_*.conf` di `/etc/swanctl/conf.d`;
  - OpenVPN con la configurazione scritta da madmind (2.22.0): `ovpn_apply` riceve l'insieme voluto delle istanze (server: porta, protocollo, subnet, algoritmi, DNS, rotte inviate e del kernel, un file CCD per client con indirizzo e iroute; client: remote, protocollo, blocchi del profilo importato, credenziali) e madmind scrive i file da valori tipizzati (`ovpn.rs`: nessuna direttiva arriva dal chiamante, contenuto riscritto solo se cambia), avvia, riavvia (configurazione o `revision` cambiate; un file CCD da solo no) o ferma le unit `openvpn-server@`/`openvpn-client@` con systemctl, e rimuove le istanze proprie non più volute. Stato e disconnessione via socket di management (`ovpn_status`: `status 3`, `state`, `load-stats`; `ovpn_kill`). L'ultimo insieme è in `/var/lib/madmind/openvpn.json` (0600) e madmind lo riapplica all'avvio. Dalla 2.27.0 la PKI viaggia nell'insieme (certificati e CRL in PEM, chiave del server e tls-crypt-v2 sigillate) e madmind scrive i file in `/etc/openvpn/server/<id>/` (chiavi 0600, CRL 0644, cartella 0755: il server, sceso a nobody, rilegge la CRL a ogni connessione senza riavvio); il modulo Python costruisce l'insieme dal DB (`modules/openvpn/sync.py`).
- **Servizi**: renderer Rust per bind, Kea, nginx-revproxy e OpenVPN. Ogni renderer scrive in modo atomico, passa il file al validatore del servizio e fa rollback se fallisce. I servizi si gestiscono via systemd D-Bus, solo per le unit dichiarate.
  - DNS (2.23.0): `dns_apply` riceve la configurazione voluta di BIND9 (modalità, indirizzi di ascolto, allow-query, forwarder, DNSSEC, zone master con i record, zone forward/stub con i server) e madmind scrive `named.conf.options`, `named.conf.local` e `/etc/bind/zones/db.<zona>` da valori tipizzati (`dns.rs`; serial SOA alzato solo quando la zona cambia), li controlla con `named-checkconf` / `named-checkzone` su una copia, li installa (0644) e avvia, ricarica (`systemctl reload` = rndc), riavvia o ferma `named.service`; se named non li accetta rimette i precedenti. `dns_check` esegue gli stessi controlli senza toccare nulla (record rifiutato prima del commit). L'ultima configurazione è in `/var/lib/madmind/dns.json` e madmind la riapplica all'avvio. Il modulo Python costruisce la configurazione dal DB (`modules/dns/sync.py`).
  - DHCP con Kea DHCPv4 al posto di isc-dhcp-server (2.24.0): `dhcp_apply` riceve la configurazione voluta (subnet con pool, gateway, DNS, dominio, durate, opzioni e prenotazioni; opzioni globali; ogni opzione controllata sul tipo che Kea le dà, così un valore errato non fa rifiutare tutto) e madmind scrive `/etc/kea/kea-dhcp4.conf` come JSON serializzato (`dhcp.rs`), lo fa provare al Kea attivo sul suo socket di controllo (`config-test`), lo installa (0644) e lo fa ricaricare (`config-reload`), oppure avvia o ferma `kea-dhcp4-server.service`; se Kea non lo accetta rimette il precedente. `kea-dhcp4 -t` non si può usare: AppArmor limita Kea a `/etc/kea` e la directory è di `_kea` (madmind ha `CAP_DAC_OVERRIDE` per scriverla e per il socket). Le interfacce non presenti restano fuori (Kea rifiuterebbe tutto) e ogni 15 s madmind riallinea: ricarica quando compaiono, riavvia Kea se si è fermato. Lease e stato via socket (`lease4-get-all` con l'hook `lease_cmds`, `status-get`). L'ultima configurazione è in `/var/lib/madmind/dhcp.json` e madmind la riapplica all'avvio. Il modulo Python costruisce la configurazione dal DB (`modules/dhcp/sync.py`; id di subnet Kea stabili derivati dall'UUID).
  - Reverse proxy, istanza `nginx-revproxy` (2.25.0): `proxy_apply` riceve l'insieme voluto (proxy host con domini, upstream, opzioni, lista di accesso, certificato sì/no e direttive personalizzate; liste di accesso con utenti bcrypt e regole allow/deny) e madmind scrive `nginx.conf`, il catch-all ACME, un vhost per host, uno snippet e un file htpasswd per lista sotto `/etc/nginx-revproxy` (`revproxy.rs`, 0644; `htpasswd/` è `0750 root:www-data`). I percorsi dei certificati li deriva madmind (`/etc/letsencrypt/live/madmin-<id>/`); un host senza i file viene servito in HTTP. Le direttive personalizzate passano lo stesso controllo del backend (tokenizer come nginx, elenco di direttive vietate, nessuna chiusura del blocco `server`). Prima di sostituire i file nginx legge, la stessa configurazione scritta in una cartella di prova accanto è verificata con `nginx -t`, eseguito in un'unità transitoria (`systemd-run`, sandbox propria con AF_INET, `CAP_CHOWN` e `CAP_NET_BIND_SERVICE`: anche con `-t` nginx risolve i nomi degli upstream, apre le porte 80/443 e assegna le cartelle temporanee al suo utente, e madmind non ha rete); poi `systemctl start/reload/stop nginx-revproxy`, con i file precedenti rimessi se nginx non li accetta. `proxy_check` fa la stessa verifica senza installare nulla (un host rifiutato non arriva nel DB). L'ultima configurazione è in `/var/lib/madmind/revproxy.json` e madmind la riapplica all'avvio. Restano in Python unit, logrotate, hook di rinnovo e certbot (Fase 4).
- **Segreti** (2.26.0): le chiavi private e le PSK WireGuard, le PSK IPsec, i blocchi `<key>`/`<tls-*>` e la password dei profili OpenVPN importati sono nel DB solo come blob sigillati con una chiave che ha soltanto madmind (`/var/lib/madmind/secrets.key`, 0600, generata al primo avvio): `mms1.<id chiave>.<tipo>.<base64url>`, ChaCha20-Poly1305 con id e tipo autenticati (un blob si apre solo come il tipo con cui è stato sigillato: la chiave privata di un'istanza non può uscire come profilo di un client).
  - Le chiavi WireGuard le genera madmind (`secret_generate`, con la chiave pubblica); i valori che arrivano da fuori (PSK scritta nel form, profilo importato) li sigilla `secret_seal`. Il backend (`core/vault.py`) non può aprire nulla.
  - madmind apre i campi sigillati delle chiamate che li usano (`wg_apply`, `ipsec_apply`, `ovpn_apply`) prima dell'analisi tipizzata (`vault::open_request`, campi elencati in `madmind-api::secrets::SECRET_FIELDS`): un valore in chiaro, di un altro tipo o di un'altra chiave è rifiutato, e l'errore nomina il campo, mai il valore. Python scarta prima l'istanza con un segreto non utilizzabile, come per gli altri valori.
  - Il profilo `.conf` di un client WireGuard (download, QR, link via email) lo compone madmind (`wg_client_config`) con le chiavi del client: l'unico caso in cui un segreto esce, e solo di tipo `wg_client`/`wg_psk`.
  - I file di stato di madmind con segreti (`wireguard.json`, `ipsec.json`, `openvpn.json`, `revproxy.json`) sono sigillati interi (intestazione `mms1-state`); quelli scritti prima si leggono ancora.
  - Valori in chiaro di prima della 2.26.0 o di un archivio vecchio: sigillati all'avvio e dopo un ripristino (`seal_existing` negli hook `on_startup`/`post_restore`); dai profili WireGuard importati spariscono `PrivateKey`/`PresharedKey`.
  - Backup: con passphrase l'archivio (cifrato) porta la chiave di madmind (`core/madmind_secrets.json`, `secret_export_key`) e un ripristino su un'altra istanza risigilla i blob con la chiave locale (`secret_reseal`); senza passphrase i segreti si ripristinano solo sulla stessa macchina, altrove vengono svuotati con un avviso e le VPN interessate vanno riconfigurate.
  - PKI OpenVPN (2.27.0, `pki.rs`, rcgen): madmind crea la CA (ECDSA P-256, `pki_create_ca`), firma i certificati server e client (`pki_issue`, EKU serverAuth/clientAuth), la CRL (`pki_crl`, numero crescente, AKI = SKI della CA, quindi valida anche per una CA RSA di easy-rsa) e la chiave tls-crypt-v2 del server (`pki_tls_server`, `openvpn --genkey`). Le righe tengono certificati e CRL in PEM e ogni chiave sigillata (`ovpn_ca_key`, `ovpn_server_key`, `ovpn_client_key`, `ovpn_tls_server`): la chiave della CA non esce mai in chiaro. Il profilo `.ovpn` di un client lo compone madmind (`ovpn_profile`, con la chiave tls-crypt-v2 del client generata al momento): l'unico caso in cui esce una chiave, solo quella del client. Nessun easy-rsa né openssl nel backend.
  - Istanze di prima della 2.27.0: all'avvio e dopo un ripristino (`pki.migrate_from_files`) i file easy-rsa (CA, certificato e chiave del server, client, `index.txt` per i revocati, tls-crypt-v2) passano nel DB, chiavi sigillate; le cartelle easy-rsa restano per un rollback (manifest `legacy_files`: un archivio vecchio le ripristina ancora) e spariranno in un blocco successivo.
- **Sistema**:
  - crontab root;
  - capture (tcpdump con argv fisso);
  - apt, needrestart, reboot e update tramite unit transitorie;
  - CA e principals di sshd;
  - file `irrecoverable_files` presi da un'allowlist dei manifest.
- **Eventi** (2.28.0, prima parte della coda Log):
  - madmind registra quello che fa da solo e quello che vede cambiare in un buffer circolare in memoria (`events.rs`, 5000 eventi numerati da 1 a ogni avvio, `boot` = id dell'avvio): avvio, firewall ricaricato perché cambiato da fuori o non ricaricato, modifica non confermata annullata (scadenza, riavvio), charon riavviato, Kea riallineato; e da `monitor.rs` (ogni 10 s, il primo giro fa solo la fotografia) interfacce su/giù, peer WireGuard con o senza handshake recente (180 s), client OpenVPN connessi/disconnessi e istanze client collegate o no, SA IKE stabilite/chiuse/rinnovate, lease DHCP nuovi/rinnovati/terminati (ogni 30 s). Ogni evento va anche nel journal.
  - Il backend li legge con un cursore (`events_read`: `boot` + ultimo `seq`; un altro `boot` riparte dal primo tenuto, `lost` conta quelli persi) ogni 3 s e li salva nella tabella `event_log` insieme al cursore (`event_cursor`) in una sola transazione: un riavvio di una delle due parti non li perde né li ripete. madmind non tocca il DB.
  - Il backend scrive i suoi (`core/events`, coda come l'audit): accessi, accessi rifiutati, blocchi, 2FA, utenti e permessi, versioni del firewall, prova/conferma/annullamento, sessioni chiuse, cattura avviata, moduli attivati/disattivati, backup e ripristini, avvio/arresto e aggiornamento di MADMIN, manager collegato e accessi di supporto, disco/RAM oltre il 90% (e rientro sotto l'85%), certificati e CRL a meno di 30 giorni dalla scadenza (hook `hooks/expiring.py` dei moduli, una volta al giorno).
  - Categorie `user`, `system`, `module`; livelli info/avviso/errore; un hook `hooks/describe_event.py` del modulo aggiunge i nomi (client WireGuard dalla chiave, istanza OpenVPN, tunnel IPsec). Conservazione per categoria (default 365/180/30 giorni) e categorie inoltrate a syslog (`MSGID EVENT`) in `event_settings`.
  - Vista Log: scheda Eventi (filtri per categoria, livello, modulo, testo; export CSV; impostazioni), poi Traffico, Bloccati, Audit e System log.
- **Pacchetti bloccati** (2.29.0, seconda parte della coda Log):
  - Una regola DROP/REJECT di filter con `log_blocked`, e i drop impliciti di INPUT/FORWARD se attivati (`fw_blocked_settings`), ricevono prima di sé una copia del match con `log prefix "MB <chiave> " group 1` e un proprio `limit rate` (default 10/s, burst 20): il limite sta sulla regola di log, il drop resta incondizionato. Chiave = `ID_<id regola>`, `input`, `forward`. Le regole `log` sono escluse dalla vista di gestione del commit-confirm.
  - madmind legge il gruppo NFLOG 1 via netlink (`nflog.rs`, thread dedicato, NETLINK_NETFILTER sottosistema ULOG: bind, copia di 128 byte, rilegato dopo un errore ogni 30 s), tiene solo i prefissi `MB `, decodifica intestazioni IPv4/IPv6 (porte, flag TCP, ICMP) e nomi interfaccia da `/sys/class/net`, e mette i pacchetti in un buffer circolare (20000) letto a cursore (`blocked_read`, stesso schema di `events_read`, più `kernel_lost` ed `error`).
  - Il backend (`core/blocked`) li legge ogni 3 s e li salva in `fw_blocked_log`, tabella PostgreSQL partizionata per giorno su `ts` (`fw_blocked_log_YYYYMMDD`, creata quando arriva il primo pacchetto del giorno), insieme al cursore (`fw_blocked_cursor`). La conservazione (default 7 giorni) elimina le partizioni intere, una volta al giorno.
  - API `/api/logs/blocked` (pagine senza totale, default ultime 24 h), `/stats`, `/export`, `/settings` (PATCH ricarica il firewall); scheda Bloccati nella vista Log, interruttore Log negli editor delle regole.
- **Traffico** (2.30.0, terza parte della coda Log):
  - Una regola ACCEPT di filter o un port forwarding (DNAT) con `log_traffic` riceve una volta, all'applicazione, un `traffic_id` (1-65535); prima della regola (per un port forwarding prima del suo companion FORWARD, per una policy prima del mark NAT) una regola con lo stesso match scrive l'id nei bit `0x0000ffff` del `ct mark` al primo pacchetto. Il NAT delle policy resta su `0x00ff0000`.
  - madmind ascolta gli eventi DESTROY di conntrack (`ctlog.rs`, gruppo multicast ctnetlink, thread dedicato) e registra solo le connessioni con un id nel mark: inizio/fine (`nf_conntrack_timestamp`), byte e pacchetti nei due sensi (`nf_conntrack_acct`, attivati dalla unit con `ExecStartPre=+` prima di madmind), NAT sorgente e destinazione ricavati dalla tupla di risposta, risposta sì/no, fast path. Buffer circolare (50000) letto a cursore (`traffic_read`). madmind si iscrive agli eventi solo mentre il ruleset caricato marca connessioni per il log: senza regole con log traffico il kernel non prepara messaggi DESTROY per madmind (si iscrive subito al caricamento e resta 10 minuti dopo l'ultima regola, per le connessioni ancora aperte). Una connessione nel fast path viene dimenticata dal kernel 30-40 s dopo l'ultimo pacchetto: la sua fine registrata include quell'attesa.
  - Il backend (`core/traffic`) salva ogni 3 s in `fw_traffic_log`, partizionata per ora come i bloccati (`core/partitions.py`; le partizioni giornaliere della 2.29.0 restano lette ed eliminate), con la regola ritrovata dall'id (id assegnati sempre in avanti, un id liberato torna solo dopo 65535), scrivendo ogni lotto con un COPY; conservazione default 7 giorni. Traffico e bloccati insieme stanno sotto un limite di spazio (default 3 GB, `max_size_gb`, controllato ogni 5 minuti insieme alla conservazione): oltre, si eliminano le ore più vecchie di entrambe le tabelle, anche di oggi e anche l'ora corrente; il log non si ferma mai. API `/api/logs/traffic` (`/stats` per byte, `/export`, `/settings`), scheda Traffico, interruttore negli editor.
  - Il log di una regola può spegnersi da solo dopo 1-24 ore (`log_traffic_until`, proposto 24 h per una policy senza porta né destinazione): ogni minuto le regole scadute perdono il log, il firewall viene ricaricato e resta un evento. Il mark del log traffico, come una regola `log`, non chiede la conferma del commit.
  - Dashboard: grafico Attività firewall (sessioni attive da `nf_conntrack_count`, connessioni registrate e pacchetti bloccati al minuto), `firewall_stats_history` una riga al minuto per 24 ore.

## Moduli

I moduli Python diventano produttori di spec. Il manifest dichiara `spec_provider`, che espone `async def spec(session) -> ModuleSpec`. I moduli non scrivono più file e non eseguono più comandi. Router e UI restano dove sono.

## Versioni

- `feat/madmin-2` → 2.x (primo blocco 2.0.0). Ogni blocco pushato porta un bump, una voce in CHANGELOG e un tag.
- La linea 1.5.x (`feat/manager-agent`, 24.04) riceve solo fix. I fix vengono riportati in avanti su 2.x con cherry-pick.
- madmind viaggia dentro la release firmata (`native/<os>/madmind`). Il manifest elenca i pacchetti apt richiesti.

## Fasi

| Fase | Contenuto | Uscita |
|---|---|---|
| T | `tests/` (unit, api, frontend, e2e, fuzz), GitHub Actions dal deploy al funzionamento, dipendenze all'ultima versione | CI verde a ogni push |
| F | Tabler 1.8.1 e vendor aggiornati | Viste verificate da Playwright |
| 0 | Base 26.04: installer, Python 3.14, mTLS stretto, parser OS, Kea, wheels 26.04 | Installazione pulita, restore 1.5.x, re-enroll, update/rollback |
| 1 | Fondamenta madmind: socket, health, client Python, commit/versioni nel DB | madmind nella release, health gate |
| 2 | Firewall core e moduli su nftables insieme (IR tipizzato e compilatore Rust 2.8, moduli 2.9, applicazione con interruttore temporaneo 2.10, passaggio definitivo 2.11, commit-confirm 2.12, sessioni 2.15, flowtable 2.17: fatto) | Via iptables, ipset e iptables-persistent (2.11.0) |
| 3 | Moduli come spec, VPN native, segreti in madmind | Nessun file né comando di sistema nei moduli |
| 4 | Backend senza privilegi | GA |

Dopo il GA:
- metriche conntrack per IP o utente;
- XDP;
- multi-WAN/FRR;
- Suricata;
- HA (keepalived + conntrackd).
