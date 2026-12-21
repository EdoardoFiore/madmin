# Riaprire SSH via API dopo l'installazione

L'installer sposta SSH sulla porta 22123. Il firewall di default accetta in
ingresso solo la porta del pannello (7443). La sessione da cui si installa
resta aperta, ma le nuove connessioni SSH vengono rifiutate finché non si
aggiunge una regola. Dal pannello: *Firewall → Advanced → Filter → INPUT*,
`ACCEPT tcp 22123`, sopra eventuali regole `DROP` (il blocco di tutto il resto
è implicito, in fondo). Questa pagina spiega come farlo per script, per le
installazioni automatiche.

## Regole del firewall da rispettare

- Sorgenti e destinazioni delle regole sono **oggetti indirizzo**. Una regola
  con un campo `source` semplice viene rifiutata (422).
- Ogni modifica applicata va **confermata entro 120 s** (commit-confirm).
  Senza conferma il firewall torna alla configurazione precedente.
- L'account deve entrare con la sola password: con la 2FA attiva o un cambio
  password in sospeso il login restituisce un token temporaneo, che qui non
  basta.
- Conviene eseguire tutto **dalla macchina stessa**, su
  `https://127.0.0.1:7443`: il loopback è sempre accettato, anche se la
  sessione dell'installer cade.

## Procedura

```bash
B=https://127.0.0.1:7443
T=$(curl -sk -d "username=admin" --data-urlencode "password@/root/admin.pass" \
      $B/api/auth/token | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
H="Authorization: Bearer $T"

# 1. oggetto indirizzo con la rete di gestione
OID=$(curl -sk -H "$H" -H 'Content-Type: application/json' -X POST $B/api/firewall/addresses \
      -d '{"name":"mgmt","type":"cidr","value":"10.0.0.0/24","description":"rete di gestione"}' \
      | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')

# 2. regole INPUT: SSH (e, se serve, ping) dalla rete di gestione sull'interfaccia WAN
for extra in '"protocol":"tcp","port":"22123","comment":"SSH gestione"' \
             '"protocol":"icmp","comment":"ping gestione"'; do
  curl -sk -H "$H" -H 'Content-Type: application/json' -X POST $B/api/firewall/rules -d "{
    \"table_name\":\"filter\",\"chain\":\"INPUT\",\"action\":\"ACCEPT\",
    \"in_interface\":\"ens18\",\"source_refs\":[{\"object_id\":\"$OID\"}],
    \"destination_refs\":[],\"enabled\":true,$extra}"
done

# 3. applicare e confermare (entro 120 s)
curl -sk -H "$H" -X POST $B/api/firewall/apply
curl -sk -H "$H" -X POST $B/api/firewall/commit/confirm
```

Sostituire `10.0.0.0/24` con la rete da cui si amministra e `ens18` con
l'interfaccia WAN. La password admin va letta da un file con permessi 600,
non scritta sulla riga di comando. Il file non deve avere un a capo finale:
`printf '%s' '<password>' > /root/admin.pass; chmod 600 /root/admin.pass`.
Cancellarlo alla fine.

## Verifica

- Da un host della rete di gestione: `ssh -p 22123 <utente>@<server>`.
- Dal pannello, in *Firewall → Advanced → Filter → INPUT*, le due regole devono
  stare sopra eventuali regole `DROP`.
- Su una VM cloud la porta 22123 va aperta anche nel security group del
  provider.
