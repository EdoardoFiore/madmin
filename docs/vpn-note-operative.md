# VPN: note operative

Comportamenti dei moduli VPN da conoscere in esercizio, emersi dalle prove tra
due macchine (2.53.0, [procedura](test-vpn-due-vm.md)) e dalla revisione di
sicurezza della 2.56.0.

## IPsec (strongSwan)

- **Start.** Avvia la fase 1 (IKE) e subito ogni Child SA abilitata. Prima
  della 2.53.0 avviava solo la fase 1: le Child SA aspettavano il primo
  pacchetto o il controllo periodico, fino a circa un minuto.
- **"No matching proposal".** Gli algoritmi IKE/ESP non coincidono con quelli
  del peer, oppure il tunnel sull'altro lato è fermo o disabilitato.
- **Tunnel fermo o disabilitato.** Dalla 2.56.0 non lascia regole attive nel
  firewall: il traffico tra le due reti non passa più in chiaro dal FORWARD.
- **Post-quantum (ML-KEM).** Proposte `aes256-sha256-x25519-ke1_mlkem768`
  (IKE) e `aes256gcm16-x25519-ke1_mlkem768` (ESP), uguali su **entrambi** i
  lati. I default restano classici. La prima Child SA nasce senza uno scambio
  di chiavi proprio: `KE1_ML_KEM_768` compare sulla riga ESP di
  `swanctl --list-sas` dal primo rekey.

## WireGuard

- **Endpoint.** Non si imposta alla creazione dell'istanza via API: senza,
  i profili client riportano l'IP pubblico rilevato. Impostarlo con
  `PATCH /instances/{id}` `{"endpoint": "host"}` (la UI lo fa), poi
  scaricare i profili.
- **NAT verso la LAN** (`nat_lan`). Si applica e si toglie in pochi
  secondi, senza riavviare l'istanza.

## OpenVPN

- **Dopo un riavvio del server** i client si ricollegano al loro
  `ping-restart` (120 s, impostato dai server MADMIN), non subito.
- **Canale di controllo post-quantum.** Su Ubuntu 26.04 (OpenSSL 3.5)
  negozia da solo X25519MLKEM768 con i client che lo offrono (OpenVPN 2.6+ su
  OpenSSL 3.5). Non serve nessuna impostazione.
- `persist-key` nei profili viene ignorato da OpenVPN 2.7 (avviso nel log).
  Resta per i client più vecchi.

## Firewall dei server WireGuard e OpenVPN

- **Connessioni verso i client.** Dalla 2.56.0 verso i client passano da sole
  soltanto le risposte. Una connessione nuova dalla LAN verso un client va
  consentita con una regola.
- **Tra client OpenVPN.** Il traffico segue le regole dei gruppi e la policy
  predefinita dell'istanza, come quello verso le LAN.
- **LAN remote di un client** (`remote_lans`). Aprono traffico nel firewall:
  per aggiungere un client che ne ha serve `wireguard.manage` o
  `openvpn.manage`, il solo permesso `.clients` non basta.

## MADMIN come client (profilo importato)

WireGuard e OpenVPN applicano al link del tunnel i DNS del profilo o quelli
spinti dal server, con dominio `~.`, come `wg-quick`. Le risoluzioni DNS di
MADMIN stesso possono quindi passare da quei server. Su un collegamento
sito-a-sito in genere non si vuole:

- WireGuard: togliere la riga `DNS =` dal profilo prima di importarlo;
- OpenVPN: sul server non spingere DNS (lista DNS vuota se il server è un
  MADMIN).

Controllo: `resolvectl status <interfaccia>`.

## LAN remote sovrapposte

La stessa LAN remota su più VPN viene accettata senza avvisi, ma il traffico
segue una sola strada. Vedi [VPN con LAN remote sovrapposte](vpn-lan-sovrapposte.md).
