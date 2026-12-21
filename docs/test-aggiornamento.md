# Prova di aggiornamento

Prova a mano, su una VM di test, che la versione installata si aggiorni a quella nuova. Va fatta prima
di ogni release, e sempre se c'è un passo di schema del database.

**Perché.** Un'installazione nuova crea le tabelle dai modelli e non esegue i passi di schema: i test
in CI partono da lì, quindi un errore in un passo non lo vedono. È successo con la 2.56.0: il passo
`0006` nominava una tabella inesistente, i test erano verdi e MADMIN non partiva sull'istanza
aggiornata.

## Preparazione

- Una VM con la versione **precedente** e una configurazione realistica: alcune regole firewall, un
  modulo VPN attivo, un backup esportato.
- Uno snapshot della VM.
- Una chiave di firma di prova, **mai** quella vera:

  ```bash
  bash scripts/release-key.sh test                                      # test.key.pem, test.pub.pem
  # sulla VM, da root
  install -D -m 644 test.pub.pem /etc/madmin/release-keys.d/test.pem
  ```

  Se l'istanza si fida già di chiavi ML-DSA, serve una chiave di prova anche per quell'algoritmo
  (`--alg ml-dsa-65`) e la release va firmata con entrambe.

## Passi

1. Su Ubuntu 26.04, con la nuova versione in checkout, costruire e firmare:

   ```bash
   bash scripts/build-release.sh
   bash scripts/sign-release.sh dist/madmin-<id>.unsigned.tar test.key.pem
   ```

2. Sulla VM, da root, verificare e installare:

   ```bash
   U=/opt/madmin/updater/madmin-update
   sudo -u postgres psql madmin -c 'SELECT component, version FROM schema_version'
   python3 $U verify  madmin-<id>.release
   python3 $U install madmin-<id>.release --no-manager
   ```

   `--no-manager` serve se l'istanza è collegata a un manager che non conosce questa release.

3. Controllare:

   | Controllo | Risultato atteso |
   |---|---|
   | `python3 $U status` | `current` è la nuova release, `last_update.result` è `ok` |
   | `SELECT component, version FROM schema_version` | versione salita per ogni passo nuovo |
   | `journalctl -u madmin -b -p warning` | nessun errore |
   | Pannello | accesso, regole e modulo VPN come prima; una modifica al firewall si applica |

4. Provare il ritorno: `python3 $U rollback`. La versione precedente riparte, con il database di prima
   dell'aggiornamento.

## Se fallisce

L'updater torna da solo alla versione precedente. Il motivo è in `last_update.detail` di
`madmin-update status` e nel journal. Vedi anche [Recupero e diagnosi](recupero-diagnosi.md).

## Pulizia

Togliere la chiave di prova (`rm /etc/madmin/release-keys.d/test.pem`) o ripristinare lo snapshot.
