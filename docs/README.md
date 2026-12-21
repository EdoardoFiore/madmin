# Documentazione di MADMIN

## Uso

- [Manuale utente](manuale-utente.md): il pannello, sezione per sezione, con esempi di configurazione.

## Gestione di un'istanza

- [Recupero e diagnosi](recupero-diagnosi.md): accesso perso, aggiornamento fallito, servizio che non parte, dove guardare.
- [Riaprire SSH via API](accesso-ssh-api.md): dopo l'installazione, per script.
- [Assistenza SSH del manager](assistenza-ssh-manager.md): installare, verificare e togliere la CA SSH.
- [VPN: note operative](vpn-note-operative.md): comportamenti di IPsec, WireGuard e OpenVPN da conoscere.
- [VPN con LAN remote sovrapposte](vpn-lan-sovrapposte.md): quale VPN porta il traffico e come rimediare.

## Prove a mano su VM di test

I test automatici girano in GitHub Actions ([tests/README.md](../tests/README.md)). Queste procedure
coprono quello che lì non si può provare. Per creare una VM di test su Windows:
[VM con Multipass](multipass-staging.md) (in inglese).

| Procedura | Quando ripeterla |
|---|---|
| [Riavvio](test-riavvio.md) | Modifica all'ordine di avvio, al ripristino di madmind o a un hook `on_startup` |
| [Aggiornamento](test-aggiornamento.md) | Prima di ogni release, e sempre se c'è un passo di schema del database |
| [VPN tra due macchine](test-vpn-due-vm.md) | Modifica ai moduli VPN, all'avvio dei servizi o a madmind |

## Release

- [Pubblicare una release](PUBBLICARE-RELEASE.md): guida passo passo.
- [Releasing MADMIN](RELEASING.md) (in inglese): formati, chiavi, controlli dell'updater.

## Sviluppo

- [Architettura di MADMIN 2](madmin2/architettura.md): processi, sottosistemi, scelte di progetto.
