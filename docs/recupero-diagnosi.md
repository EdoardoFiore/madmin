# Recupero e diagnosi

Cosa fare quando il pannello non risponde, un aggiornamento non è andato a buon fine o un servizio
non parte. I comandi vanno eseguiti da root, via SSH (porta 22123) o dalla console della macchina.

## Primo controllo

```bash
systemctl status madmin madmind nginx postgresql
curl -s --unix-socket /run/madmin/uvicorn.sock http://localhost/api/health; echo
journalctl -u madmin -u madmind -b -n 200 --no-pager
python3 /opt/madmin/updater/madmin-update status
```

L'health check risponde `healthy`, oppure 503 se il database non è raggiungibile.

| Sintomo | Da dove cominciare |
|---|---|
| Il pannello non si apre ma `madmin` è attivo | [Accesso perso](#accesso-perso-dopo-una-modifica-al-firewall) |
| Il pannello risponde 502 | `madmin` è fermo: `journalctl -u madmin -e` |
| `madmin` si riavvia di continuo dopo un aggiornamento | [Tornare alla versione precedente](#tornare-alla-versione-precedente) |
| Traffico bloccato dopo un riavvio, pannello compreso | [Firewall chiuso all'avvio](#firewall-chiuso-allavvio) |
| Un servizio (VPN, DNS, DHCP, proxy) non parte | [Un modulo non parte](#un-modulo-non-parte) |

## Accesso perso dopo una modifica al firewall

**Aspettare due minuti.** Una modifica che riguarda l'accesso alla macchina resta in prova per 120
secondi (`FIREWALL_CONFIRM_TIMEOUT`): senza conferma madmind rimette da solo la configurazione
precedente.

Se la modifica è già stata confermata, serve la console. Il loopback è sempre accettato, quindi l'API
risponde su `https://127.0.0.1:7443` anche quando dall'esterno tutto è chiuso:

- per aggiungere una regola di accesso: [Riaprire SSH via API](accesso-ssh-api.md);
- per tornare a una versione precedente del firewall, con il token `$T` ottenuto come in quella pagina:

```bash
B=https://127.0.0.1:7443; H="Authorization: Bearer $T"
curl -sk -H "$H" $B/api/config/versions                         # elenco, con numero e stato
curl -sk -H "$H" -X POST $B/api/config/versions/<n>/restore
curl -sk -H "$H" -X POST $B/api/firewall/commit/confirm         # entro 120 s
```

Dal loopback MADMIN non verifica che il pannello sia raggiungibile dall'esterno: provarlo da un altro
computer **prima** di confermare.

## Tornare alla versione precedente

Un aggiornamento che non torna sano entro 5 minuti viene annullato da solo, e uno interrotto da un
riavvio viene completato o annullato all'avvio successivo. Per tornare indietro a mano:

```bash
python3 /opt/madmin/updater/madmin-update rollback
```

> Il rollback rimette anche il database e i dati com'erano **prima dell'aggiornamento**: le modifiche
> fatte dopo vanno perse. Lo snapshot è conservato per 7 giorni. `--keep-database` lascia il database
> com'è, ma la versione precedente potrebbe non saperlo leggere.

Se l'istanza è collegata a un manager e MADMIN non funziona, `madmin-rescue` lo segnala al manager
ogni 5 minuti: da lì un superuser può scegliere riavvio, rollback o installazione di una release.

## Firewall chiuso all'avvio

Prima che parta la rete, `madmin-firewall-boot` carica l'ultima configurazione confermata. Se manca o
non si carica, blocca tutto il traffico in ingresso e in transito finché MADMIN non parte. È voluto, e
non lascia nessun accesso SSH di riserva: serve la console.

```bash
systemctl status madmin-firewall-boot
nft list table inet madmin | head -40
systemctl restart madmin                    # ricostruisce il firewall dal database
nft -f /var/lib/madmind/firewall.nft        # se MADMIN non parte: ultima configurazione confermata
```

## Un modulo non parte

La configurazione la scrive madmind, che riporta il motivo del rifiuto:

```bash
journalctl -u madmind -n 100 --no-pager
```

| Modulo | Servizio | Controllo |
|---|---|---|
| WireGuard | nessuno, interfacce del kernel | `wg show` |
| OpenVPN | `openvpn-server@<id>`, `openvpn-client@<id>` | `journalctl -u openvpn-server@<id>` |
| IPsec | `strongswan` | `swanctl --list-conns`, `swanctl --list-sas` |
| DNS | `named` | `dig @127.0.0.1 <nome>` |
| DHCP | `kea-dhcp4-server` | `journalctl -u kea-dhcp4-server` |
| Reverse proxy | `nginx-revproxy` | `journalctl -u nginx-revproxy`, `/var/log/nginx-revproxy` |

Non modificare a mano i file di questi servizi: madmind li riscrive alla prima modifica dal pannello e
a ogni proprio avvio.

## Comportamenti di Ubuntu 26.04 emersi dalle prove

- **`wg` legge solo sotto `/etc/wireguard`.** Il suo profilo AppArmor nega le altre cartelle: un file
  di chiave in `/root` o `/tmp` dà un errore di permesso anche a root.
- **`kea-dhcp4 -t` non serve a provare una configurazione fuori da `/etc/kea`**, sempre per AppArmor.
  La verifica la fa Kea attivo, su richiesta di madmind.
- **`swanctl` accede solo a `/etc/swanctl` e `/run/charon.vici`.** Per usarlo con un altro socket, per
  esempio con un secondo charon di prova in un namespace: `aa-exec -p unconfined -- swanctl ...`.
- **Docker sulla stessa macchina blocca il traffico in transito.** Imposta a `DROP` la policy FORWARD di
  iptables, e un pacchetto deve passare tutte le tabelle: una regola di MADMIN che lo consente non
  basta. Su un gateway Docker non dovrebbe esserci.
- **`sshd -t` e `sshd -T` possono fallire con "Missing privilege separation directory".** Con
  l'attivazione via socket `/run/sshd` esiste solo dopo la prima connessione: `mkdir -p -m 0755 /run/sshd`.
- **Cambiare la porta di SSH richiede il riavvio del socket**, non del servizio:
  `sshd -t && systemctl daemon-reload && systemctl restart ssh.socket`.
