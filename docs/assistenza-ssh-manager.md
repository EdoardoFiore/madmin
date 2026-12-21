# Assistenza SSH del manager: la CA SSH

Gli operatori del MADMIN Manager entrano via SSH con un certificato firmato dalla CA SSH del manager.
Perché funzioni, `sshd` dell'istanza deve fidarsi di quella CA **e** deve esserci un accesso aperto,
con il consenso del cliente, per 24 ore al massimo.

Dalla 2.56.0 solo root può installare o togliere la CA. Il pannello non può farlo: un backend
compromesso non può quindi far accettare a `sshd` una CA scelta da altri. Di conseguenza in alcuni casi
serve un comando da root.

## Quando serve un comando

| Situazione | Cosa fare |
|---|---|
| Registrazione con token (`enroll`, `--manager-token-file`) | Niente: la CA viene installata subito |
| Registrazione con richiesta e approvazione (`register`, `--manager-url`) | `ssh-refresh`, dopo l'approvazione |
| La CA non è stata installata durante la registrazione | `ssh-refresh` |
| Il manager ha cambiato la CA SSH | Nuova registrazione, vedi [sotto](#il-manager-ha-cambiato-la-ca) |
| Istanza scollegata dal pannello | [Togliere la CA](#togliere-la-ca-dopo-lo-scollegamento) |

I comandi si eseguono così:

```bash
cd /opt/madmin/current/backend
sudo ../venv/bin/python -m core.manager ssh-refresh
```

> `ssh-refresh` scrive "CA SSH del manager ri-pinnata in sshd" anche quando non è riuscito: in quel caso
> prima compare la riga `WARNING CA SSH del manager non pinnata in sshd`. Controllare sempre.

## Verificare

```bash
ls -l /etc/ssh/madmin_manager_ca.pub /etc/ssh/sshd_config.d/20-madmin-manager.conf
ssh-keygen -lf /etc/ssh/madmin_manager_ca.pub          # impronta, da confrontare con il manager
sudo sshd -T | grep -iE 'trustedusercakeys|authorizedprincipalsfile'
cat /etc/ssh/madmin_principals/root                    # esiste solo con un accesso aperto
```

Se manca la CA, l'apertura dell'accesso dal manager fallisce con
`OpenSSH does not trust the manager's CA yet`.

## Il manager ha cambiato la CA

`ssh-refresh` reinstalla la CA salvata al momento della registrazione, non ne scarica una nuova. Per
riceverla bisogna registrare di nuovo l'istanza, con un token creato sul manager:

```bash
sudo ../venv/bin/python -m core.manager enroll --token-file <file> --force
```

## Togliere la CA dopo lo scollegamento

Scollegando l'istanza **dal pannello**, l'accesso aperto viene chiuso ma la CA resta tra quelle
accettate da `sshd`, perché il pannello non può toglierla. Lo stesso vale se è il manager a revocare
l'istanza. Senza un accesso aperto la CA da sola non fa entrare nessuno, ma conviene toglierla:

```bash
cd /opt/madmin/current/backend
sudo ../venv/bin/python -m core.manager unenroll --no-notify
```

> Il comando toglie anche il repository delle release. Se allo scollegamento si è scelto di
> **mantenere gli aggiornamenti di sicurezza**, togliere invece i file a mano:
>
> ```bash
> sudo rm -rf /etc/ssh/madmin_manager_ca.pub /etc/ssh/madmin_principals \
>             /etc/ssh/sshd_config.d/20-madmin-manager.conf
> sudo sshd -t && sudo systemctl try-reload-or-restart ssh.service
> ```

Scollegando l'istanza da root con `unenroll` la CA viene tolta subito.
