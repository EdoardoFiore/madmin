# Prova VPN tra due macchine MADMIN

Prova a mano, su VM di test, di quello che i test e2e in CI non possono
mostrare: due MADMIN veri, kernel e NAT reali tra loro, un riavvio vero. Va
ripetuta dopo una modifica ai moduli VPN, all'avvio dei servizi o a
madmind. Eseguita per la 2.53.0 tra due VM Ubuntu 26.04 (A = .103, B = .105).

I test automatici restano solo in GitHub Actions. Qui si usano le VM di test e
basta.

## Topologia

- A e B sulla stessa /24 di gestione (le loro WAN). Per raggiungerle via SSH
  dopo l'installazione: [accesso SSH via API](accesso-ssh-api.md).
- Ogni VM ha una **LAN finta** in un namespace `lan`: veth `lab0`
  192.168.<n>.1/24 lato MADMIN ↔ `eth0` 192.168.<n>.10 nel namespace, con
  default via .1. Nel namespace gira un server HTTP che risponde con
  l'indirizzo del client che vede: così si distingue "senza NAT" (indirizzo
  originale) da "con NAT" (indirizzo di MADMIN).
- Un client **road-warrior** gira in un namespace `rw` su A, dietro il NAT di A
  (veth 10.79.0.0/24, default via A).

LAN finta (`labnet.sh <n>`, da rilanciare dopo ogni riavvio, non è
persistente):

```bash
#!/bin/bash
# labnet.sh <octet>: namespace "lan" dietro lab0 (192.168.<octet>.1/24), echo server su .10:18080
set -e
O=$1
ip netns del lan 2>/dev/null || true; ip link del lab0 2>/dev/null || true
ip netns add lan
ip link add lab0 type veth peer name eth0 netns lan
ip addr add 192.168.$O.1/24 dev lab0; ip link set lab0 up
ip -n lan addr add 192.168.$O.10/24 dev eth0; ip -n lan link set eth0 up; ip -n lan link set lo up
ip -n lan route add default via 192.168.$O.1
cat > /root/echo.py <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = self.client_address[0].encode(); self.send_response(200)
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer((sys.argv[1], int(sys.argv[2])), H).serve_forever()
PY
setsid ip netns exec lan python3 /root/echo.py 192.168.$O.10 18080 < /dev/null > /dev/null 2>&1 &
sleep 1; ip netns exec lan curl -s --max-time 3 http://192.168.$O.10:18080/; echo
```

Client WireGuard road-warrior nel namespace `rw` (`rwsetup.sh <profilo.conf>`).
Le chiavi vanno sotto `/etc/wireguard`, perché AppArmor non lascia leggere
a `wg` altre cartelle:

```bash
#!/bin/bash
set -e
P=$1
get() { sed -n "s/^$1 *= *//p" "$P" | head -1; }
ip netns del rw 2>/dev/null || true; ip link del rwh 2>/dev/null || true
ip netns add rw; ip link add rwh type veth peer name eth0 netns rw
ip addr add 10.79.0.1/24 dev rwh; ip link set rwh up
ip -n rw addr add 10.79.0.2/24 dev eth0; ip -n rw link set eth0 up; ip -n rw link set lo up
ip -n rw route add default via 10.79.0.1
umask 077; get PrivateKey > /etc/wireguard/rw.key; get PresharedKey > /etc/wireguard/rw.psk
ip -n rw link add wgrw type wireguard
ip netns exec rw wg set wgrw private-key /etc/wireguard/rw.key peer "$(get PublicKey)" preshared-key /etc/wireguard/rw.psk \
   endpoint "$(get Endpoint)" allowed-ips "$(get AllowedIPs | tr -d ' ')" persistent-keepalive 5
ip -n rw addr add "$(get Address)" dev wgrw; ip -n rw link set wgrw up
for n in $(get AllowedIPs | tr ',' ' '); do ip -n rw route add "$n" dev wgrw; done
sleep 3; ip netns exec rw wg show wgrw | grep -E "handshake|transfer"
```

Il controllo in ogni passo: `ip netns exec lan curl -s http://192.168.<altra>.10:18080/`
(o da `rw`) stampa l'indirizzo che l'altra LAN vede.

## Passi e risultati attesi

1. **IPsec sito-a-sito.** Tunnel su A e su B, Child SA LAN-A ↔ LAN-B. Avviarli
   entrambi. Subito dopo lo start, `swanctl --list-sas` mostra ESTABLISHED e
   INSTALLED, senza aspettare traffico. Da LAN-A, LAN-B vede 192.168.A.10, e
   viceversa.
2. **IPsec post-quantum.** Su entrambi i lati IKE
   `aes256-sha256-x25519-ke1_mlkem768` ed ESP
   `aes256gcm16-x25519-ke1_mlkem768`. `swanctl --list-sas` mostra
   `CURVE_25519/KE1_ML_KEM_768` sulla riga IKE. Sulla riga ESP compare dopo
   un rekey (`swanctl --rekey --child <nome>`): la prima Child SA nasce senza
   scambio di chiavi proprio. Se si avvia un lato mentre l'altro è fermo,
   l'errore è "No matching proposal ... or the tunnel is not enabled on the
   peer". È atteso.
3. **WireGuard road-warrior.** Server su B (split, rotta LAN-B), poi
   `PATCH /instances/{id}` con `endpoint` = indirizzo di B. Senza questo passo
   il profilo porta l'IP pubblico rilevato. Profilo client in `rw` su A.
   - LAN-B vede l'indirizzo VPN del client.
   - Con `nat_lan: true` vede 192.168.B.1 entro pochi secondi.
   - Rimesso a `false`, torna l'indirizzo VPN.
4. **WireGuard sito-a-sito.**
   - Su B: `PATCH /site-to-site {enabled: true, lans: [LAN-B]}`, poi client
     con `remote_lans: [LAN-A]`.
   - Profilo importato su A: `/instances/import`,
     `client_lan_interfaces: ["lab0"]`, split.
   - Le due LAN si vedono con i propri indirizzi.
5. **OpenVPN**, come 3 e 4: `openvpn --config` in `rw` e import su A. Nel log
   compare `key agreement: X25519MLKEM768`.
6. **Riavvio di B.** Tornano da soli:
   - madmin, madmind e strongSwan, con il tunnel di nuovo su;
   - i server WireGuard e OpenVPN.

   I client di A si ricollegano entro il `ping-restart`, 120 s per OpenVPN.
   Le LAN finte vanno ricreate con `labnet.sh`.
7. **LAN sovrapposte.** Se nella prova la stessa LAN remota finisce su più
   VPN, vedi [VPN con LAN remote sovrapposte](vpn-lan-sovrapposte.md).

## Pulizia

Fermare ed eliminare tunnel e istanze di prova dal pannello, poi
`ip netns del lan; ip netns del rw; ip link del lab0`. Se un client in
modalità client ha applicato DNS al link del tunnel, `resolvectl status`
torna pulito quando l'interfaccia sparisce.
