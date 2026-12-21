# VPN con LAN remote sovrapposte

MADMIN non controlla se la stessa rete remota è dichiarata in più VPN. La
configurazione viene accettata senza avvisi, ma solo una VPN porta davvero il
traffico. Questa pagina spiega quale, come accorgersene e come rimediare.

## Quale VPN vince

Sulla stessa macchina, per una destinazione nella LAN remota:

1. **IPsec** (strongSwan): se una Child SA copre la coppia LAN locale ↔ LAN
   remota, la policy del kernel (`ip xfrm policy`) cifra il pacchetto prima di
   qualsiasi rotta. Le rotte di WireGuard e OpenVPN vengono ignorate.
2. **Rotta più specifica**: tra le rotte, vince il prefisso più lungo
   (`/25` batte `/24`), qualunque sia la VPN.
3. **A parità di prefisso, metrica più bassa**:
   - WireGuard: metrica 0 (`proto 77`, installata da madmind);
   - OpenVPN: metrica 100 o più (`proto boot`, installata da OpenVPN).

   Con WireGuard e OpenVPN sulla stessa LAN remota passa quindi da WireGuard.

**Dentro una stessa istanza WireGuard** due client con la stessa LAN remota
(`remote_lans`) non possono coesistere: WireGuard assegna una rete a un solo
peer. L'ultimo client applicato la prende e il primo perde il traffico, senza
errori. In OpenVPN vale lo stesso con gli `iroute` di due client della stessa
istanza.

Esempio reale (lab del 13/12/2026, MADMIN B con IPsec, server WireGuard e
server OpenVPN tutti verso la LAN 192.168.103.0/24 di A):

```
# ip route show 192.168.103.0/24
192.168.103.0/24 dev wg_lab-wg proto 77 scope link
192.168.103.0/24 via 10.181.0.3 dev tun96 proto boot metric 100
192.168.103.0/24 via 10.181.0.2 dev tun96 proto boot metric 200
# ip xfrm policy | grep -A1 "dst 192.168.103.0/24"
src 192.168.105.0/24 dst 192.168.103.0/24
        dir out priority 375423
```

Qui il traffico passa da IPsec. Se il tunnel IPsec si ferma, passa da
WireGuard e poi da OpenVPN, ma solo se l'altro lato fa la stessa scelta (vedi
sotto).

## Perché è un problema

- **Percorsi asimmetrici.** Se A manda via IPsec e B risponde via WireGuard
  (perché su B il tunnel IPsec è giù, o la Child SA copre reti diverse), le
  risposte arrivano da un'interfaccia diversa da quella di uscita. Il firewall
  (stato delle connessioni, filtri per interfaccia) le scarta. Sintomo: il ping
  funziona in un verso e le connessioni TCP restano appese.
- **Regole firewall sbagliate.** Le regole per Child SA o per istanza VPN
  valgono solo sul tunnel che porta davvero il traffico. Una regola scritta
  sull'altra VPN non ha effetto.
- **Un failover che sembra esserci ma non c'è.** Una seconda VPN sulla stessa
  LAN non è un failover gestito: dipende dall'ordine delle rotte e dallo stato
  di entrambe le macchine.

## Verificare

Sulla macchina MADMIN (SSH, porta 22123):

```bash
# da dove esce il traffico verso un host della LAN remota
ip route get 192.168.103.10
# IPsec ha una policy per quella coppia di reti?
ip xfrm policy | grep -B1 -A1 "dst 192.168.103.0/24"
swanctl --list-sas | grep -E "INSTALLED|ESTABLISHED"
# reti assegnate ai peer WireGuard
wg show all allowed-ips | grep 192.168.103.
# rotte di tutte le VPN per quella rete
ip route show 192.168.103.0/24
```

Ripetere sull'altra macchina con la LAN locale. I due lati devono usare **la
stessa VPN** in entrambi i versi.

Dal pannello: per ogni LAN remota cercare in
- IPsec, Child SA: *reti remote*;
- WireGuard, client in modalità sito-a-sito: *LAN remote*, oppure il profilo
  importato: *AllowedIPs*;
- OpenVPN, client: *LAN remote*, oppure il profilo importato: rotte.

## Rimediare

1. **Una LAN remota, una VPN.** Scegliere il tunnel che deve portarla e
   togliere la rete dalle altre (Child SA, `remote_lans`, AllowedIPs dei
   profili client). Fare lo stesso sull'altro lato.
2. **Due sedi con la stessa rete** (per esempio 192.168.1.0/24 su entrambi i
   lati): MADMIN non ha un NAT 1:1 bidirezionale pensato per questo caso.
   Rinumerare una delle due LAN.
3. **Più client WireGuard o OpenVPN con la stessa LAN remota** sulla stessa
   istanza: lasciarla a un solo client.
4. **Serve ridondanza?** Il passaggio automatico da una VPN a un'altra non è
   gestito. Contare su un solo tunnel e sulla sua riconnessione automatica
   (IPsec: DPD e controllo periodico di MADMIN), non su due VPN diverse per
   la stessa rete.
5. Dopo la modifica ripetere i controlli di [Verificare](#verificare) su
   entrambi i lati e provare una connessione TCP nei due versi, non solo un
   ping.

## Nota: avvio da entrambi i lati (IPsec)

Se tutti e due i lati avviano lo stesso tunnel IPsec, `swanctl --list-sas`
può mostrare due IKE SA ciascuna con la sua Child SA (`reqid` uguale). Nel
lab il traffico passava regolarmente. Non è una sovrapposizione di LAN. Per
avere una sola coppia di SA, avviare il tunnel da un solo lato.
