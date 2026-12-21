# Assistenza SSH del manager: la CA SSH

Gli operatori del MADMIN Manager entrano via SSH con un certificato firmato dalla CA SSH del manager.
Perché funzioni, `sshd` dell'istanza deve fidarsi di quella CA **e** deve esserci un accesso aperto,
con il consenso del cliente, per 24 ore al massimo.

Dalla 2.56.0 solo root può installare la CA. Il pannello non può farlo: un backend
compromesso non può quindi far accettare a `sshd` una CA scelta da altri. Di conseguenza in alcuni casi
serve un comando da root.

## Quando serve un comando

| Situazione | Cosa fare |
|---|---|
| Registrazione con token (`enroll`, `--manager-token-file`) | Niente: la CA viene installata subito |
| Registrazione con richiesta e approvazione (`register`, `--manager-url`) | `ssh-refresh`, dopo l'approvazione |
| La CA non è stata installata durante la registrazione | `ssh-refresh` |
| PKI del manager rigenerata | Nuova registrazione, vedi [sotto](#pki-del-manager-rigenerata) |
| Istanza scollegata o revocata | Niente: la CA viene tolta, vedi [sotto](#dopo-lo-scollegamento) |

I comandi si eseguono così:

```bash
cd /opt/madmin/current/backend
sudo ../venv/bin/python -m core.manager ssh-refresh
```

Se non riesce, `ssh-refresh` stampa `ERRORE: CA SSH del manager non installata` con il motivo ed esce con
codice 1. Prima della 2.56.4 scriveva sempre di essere riuscito: lì conviene [verificare](#verificare).

## Verificare

```bash
ls -l /etc/ssh/madmin_manager_ca.pub /etc/ssh/sshd_config.d/20-madmin-manager.conf
ssh-keygen -lf /etc/ssh/madmin_manager_ca.pub          # impronta, da confrontare con il manager
sudo sshd -T | grep -iE 'trustedusercakeys|authorizedprincipalsfile'
cat /etc/ssh/madmin_principals/root                    # esiste solo con un accesso aperto
```

Se manca la CA, l'apertura dell'accesso dal manager fallisce con
`OpenSSH does not trust the manager's CA yet`.

## PKI del manager rigenerata

La CA SSH del manager non si ruota da sola (`rotate-ca` riguarda la CA degli agent): cambia solo se la
PKI del manager viene rigenerata da capo, e in quel caso tutte le istanze vanno registrate di nuovo.
`ssh-refresh` non basta, perché reinstalla la CA ricevuta alla registrazione. Con un token creato sul
manager:

```bash
sudo ../venv/bin/python -m core.manager enroll --token-file <file> --force
```

## Dopo lo scollegamento

Quando l'istanza lascia il manager (dal pannello o con `unenroll`) o viene revocata, l'accesso aperto
si chiude e la CA viene tolta da `sshd`. Se la rimozione non riesce, il motivo è nel log di MADMIN
(`journalctl -u madmin | grep -i sshd`) e MADMIN riprova al riavvio successivo.

Dalla 2.56.0 alla 2.56.3 lo scollegamento dal pannello e la revoca **non** toglievano la CA. Non serve
fare nulla: dopo l'aggiornamento MADMIN la toglie al primo avvio.
