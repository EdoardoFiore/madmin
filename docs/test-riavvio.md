# Prova di riavvio

Prova a mano, su una VM di test, di un riavvio vero: in CI non si può fare. Va ripetuta dopo una
modifica all'ordine di avvio, al ripristino di madmind o a un hook `on_startup`.

## Preparazione

- DNS attivo, con una zona master, in ascolto su un'interfaccia LAN e su una WireGuard.
- Due istanze server WireGuard: una abilitata, una disabilitata.
- La porta SSH aperta dalla rete di gestione ([come](accesso-ssh-api.md)), con la modifica
  **confermata**: una modifica ancora in prova si perde al riavvio.

## Passi

1. `reboot`.
2. Senza aprire il pannello, controllare:

   | Comando | Risultato atteso |
   |---|---|
   | `systemctl is-active named madmind madmin` | tutti `active` |
   | `systemctl --failed` | nessuna unit di MADMIN |
   | `wg show interfaces` | solo l'istanza abilitata |
   | `grep listen-on /etc/bind/named.conf.options` | 127.0.0.1, l'indirizzo LAN e quello del tunnel (entro 15 s da quando il tunnel è su). Mai `any`, se non è scelto "tutte le interfacce" |
   | `dig @<indirizzo LAN> <record della zona>` | risponde |
   | `nft list chain inet madmin mod_dns_input` | porta 53 aperta solo sulle interfacce scelte |

3. Fermare il DNS dal pannello e riavviare di nuovo: `named` resta fermo e la porta 53 chiusa.

Per le VPN tra due macchine, il riavvio è un passo di [quella prova](test-vpn-due-vm.md).
