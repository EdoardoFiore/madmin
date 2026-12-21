# Pubblicare una release di MADMIN

Guida passo passo per creare una release, firmarla e distribuirla alle istanze
tramite il MADMIN Manager, dalla prima volta in poi. I dettagli tecnici
(formato, controlli dell'updater) sono in [RELEASING.md](RELEASING.md).

## In breve

Ogni release, una volta preparate le chiavi:

| # | Dove | Cosa |
|---|---|---|
| 1 | Repository | versione, CHANGELOG, tag, CI verde |
| 2 | Macchina di build | `build-release.sh` → `madmin-<id>.unsigned.tar` |
| 3 | Manager | Release → Carica release → **Scarica la bozza dell'indice** |
| 4 | Macchina offline | `sign-release.sh --index index.draft.json …` (una chiave per algoritmo) → `.release`, `index.json`, `index.json.sig` |
| 5 | Manager | Release → **Carica release** con i tre file |
| 6 | Manager | prova su un'istanza di test (**Aggiorna MADMIN**) |
| 7 | Manager + offline | **Promuovi a stable** → bozza → `sign-index.sh` → carica |
| 8 | Manager | diffusione: **Rollout** o **Aggiorna MADMIN** sulle istanze |

Ogni nuova release porta con sé il nuovo indice: firmi tutto insieme con
un comando e una passphrase. L'indice da solo si firma in quattro casi: per
promuovere a stable, per ritirare una release, per cambiarne la fine del
supporto o le vulnerabilità, e per rinnovarlo prima che scada (120 giorni;
il manager manda un'email 30, 14, 7, 3 e 1 giorno prima).

## Le tre macchine

- **Macchina di build**: Ubuntu 26.04 (le wheel Python sono legate alla sua
  versione di Python), con il checkout del repository e accesso a internet.
- **Macchina offline**: tiene le chiavi private. Mai collegata alla rete; i
  file si spostano con una chiavetta. Servono `openssl`, `python3`, `tar` e
  un checkout del repository (gli script di firma e
  `backend/core/manager/protocol.py`, con cui la bozza viene controllata).
- **Manager**: la sua interfaccia web, con un utente superuser (rw).

Il manager non firma mai niente: custodisce e distribuisce. Le istanze
verificano release e indice con le chiavi pubbliche installate su di loro,
quindi un manager compromesso non può far installare nulla che non sia
passato dalla macchina offline.

## 0. Una volta sola: le chiavi di firma

1. Sulla macchina offline, nel checkout (Ubuntu 26.04: per ML-DSA serve
   OpenSSL 3.5 o successivo):

   ```bash
   bash scripts/release-key.sh primary                     # Ed25519
   bash scripts/release-key.sh reserve                     # passphrase diversa
   bash scripts/release-key.sh --alg ml-dsa-65 pq-primary  # post-quantum (ML-DSA-65)
   bash scripts/release-key.sh --alg ml-dsa-65 pq-reserve
   ```

   La passphrase è chiesta tre volte, sempre la stessa: scelta, conferma,
   apertura della chiave per ricavarne la pubblica. Una diversa per ogni
   chiave.

   Ognuno crea `<nome>.key.pem` (privata, cifrata) e `<nome>.pub.pem`
   (pubblica) e stampa l'id della chiave (16 caratteri). Le primarie vanno
   nel vault aziendale, le riserve con il secondo metodo, indipendente. Mai
   in rete, mai nel repository, mai sul manager.

   Con chiavi dei due algoritmi la firma è **ibrida**: ogni release e ogni
   indice portano una firma Ed25519 e una ML-DSA, e le istanze le chiedono
   entrambe (per falsificarne una bisogna rompere entrambi gli algoritmi).
   Si può partire con le sole Ed25519 e aggiungere le ML-DSA più avanti, con
   una release firmata da tutte e due che porta le nuove chiavi pubbliche.

2. Le chiavi pubbliche nel repository, così le istanze le installano:

   ```bash
   cp primary.pub.pem scripts/release-keys/primary.pem
   cp reserve.pub.pem scripts/release-keys/reserve.pem
   cp pq-primary.pub.pem scripts/release-keys/pq-primary.pem
   cp pq-reserve.pub.pem scripts/release-keys/pq-reserve.pem
   git add scripts/release-keys/*.pem
   git commit -m "chore(release): release signing keys"
   ```

   Un'istanza installata da un checkout che le contiene
   (`setup-madmin.sh`) si fida di loro (`/opt/madmin/updater/keys/`). Le
   istanze già installate le ricevono con la prima release firmata da una
   chiave di cui si fidano già. Un'istanza installata **prima** che le chiavi
   esistessero non si fida di nessuna: vedi
   [sotto](#istanza-installata-prima-delle-chiavi).

3. Nel manager: **Impostazioni → Aggiornamenti → Firma delle release**,
   incolla tutte le chiavi pubbliche (primarie e riserve, dei due algoritmi) in
   *Chiavi pubbliche di firma*.
   Da quel momento il manager rifiuta release e indici non firmati da una di
   loro.

4. Le **istanze di test**, che devono ricevere anche le release *candidate*,
   si installano con `setup-madmin.sh … --channel candidate`. Su un'istanza
   già installata, da root: `echo candidate > /etc/madmin/channel`. Tutte le
   altre restano sul canale *stable*: nessun file, o `stable`.

5. Solo per una chiave di prova su un'istanza di test: la pubblica in
   `/etc/madmin/release-keys.d/<nome>.pem` (da root).

### Istanza installata prima delle chiavi

Risponde `no trusted release key` a qualsiasi release. Se si può rifare, basta
reinstallarla da un checkout che contiene le chiavi. Attenzione: da un checkout
dello **stesso commit** della release l'id è identico e l'aggiornamento risponde
`this release is already the current one`. Per provare l'aggiornamento, installare
la versione precedente (che contiene già le chiavi).

Se non si può rifare, le chiavi pubbliche si installano una volta, da root, copiando i `.pub.pem` sull'istanza:

```bash
install -d -m 755 /etc/madmin/release-keys.d
for k in primary reserve pq-primary pq-reserve; do
    install -m 644 $k.pub.pem /etc/madmin/release-keys.d/$k.pem
done
/opt/madmin/updater/madmin-update status        # "keys": le quattro chiavi
```

La prima release installata porta le stesse chiavi in
`/opt/madmin/updater/keys/`. Da quel momento vanno tolte da
`/etc/madmin/release-keys.d/`, altrimenti l'istanza continuerebbe a fidarsi di
loro anche dopo una sostituzione delle chiavi:

```bash
ls /opt/madmin/updater/keys/                    # devono esserci tutte e quattro
rm /etc/madmin/release-keys.d/{primary,reserve,pq-primary,pq-reserve}.pem
```

## 1. Preparare la versione

Nel repository, su un branch:

- `MADMIN_VERSION` in `backend/config.py` (SemVer) e la voce in
  `CHANGELOG.md`;
- `MIN_UPGRADE_FROM` (stesso file) se la release non può aggiornare le
  versioni più vecchie: quelle andranno reinstallate;
- un cambiamento allo schema del database ha il suo step in
  `backend/core/migrations/` (vedi RELEASING.md).

Commit, push, CI verde, poi tag annotato `vX.Y.Z` (sul branch di rilascio,
`feat/madmin-2` per MADMIN 2) e push del tag.

## 2. Build

Sulla macchina di build:

```bash
cd madmin
git fetch --tags && git checkout vX.Y.Z
bash scripts/build-release.sh
```

Produce `dist/madmin-<versione>+<commit>.unsigned.tar` e stampa il
manifest. La build rifiuta modifiche non committate e dipendenze con
vulnerabilità note (eccezioni motivate in `scripts/osv-waivers.txt`).
Copia l'`.unsigned.tar` sulla chiavetta.

## 3. La bozza dell'indice

Nel manager: **Release → Carica release → Scarica la bozza dell'indice**
(oppure **Indice firmato → Esporta bozza**). Il file è `index.draft.json`:
le release già nell'indice, numero di serie +1. Copialo sulla chiavetta.

Scaricala subito prima di firmare: se nel frattempo qualcuno carica un altro
indice, la tua avrebbe lo stesso numero di serie e verrebbe rifiutata (si
riesporta e si rifirma).

## 4. Firma (macchina offline)

```bash
cd madmin            # checkout della stessa versione o più recente
bash scripts/sign-release.sh --index /media/usb/index.draft.json \
    /media/usb/madmin-<id>.unsigned.tar primary.key.pem pq-primary.key.pem
```

Mostra il manifest: controlla versione, build e `payload_sha256` con
l'output della build, poi le **vulnerabilità corrette**, quindi conferma e
inserisci le passphrase (una per chiave; se due chiavi hanno la stessa,
viene chiesta una volta sola). Con le chiavi ibride si firma sempre con
una chiave per algoritmo (la primaria Ed25519 e la primaria ML-DSA; le
riserve solo se una primaria non è disponibile).

Le vulnerabilità corrette sono calcolate dallo script: la bozza del manager
contiene le vulnerabilità dei pacchetti Python di MADMIN trovate sulle
istanze (stato *Serve release MADMIN*, campo `suggested_fixes`), il
manifest le versioni dei pacchetti della release; quelle che la release
corregge (versione uguale o successiva a quella corretta) diventano i
`fixes` della release. Il livello di sicurezza segue (`--security auto`, il
default): `critical` o `high` se una di esse lo è, altrimenti `none`. Una
release con livello `high` o `critical` si installa da sola sulle istanze
(vedi §8). Per forzarlo: `--security none|high|critical`; per non annotare
nulla: `--no-fixes`. L'elenco delle vulnerabilità della flotta **non viene
mai firmato**: resta sul manager.

Accanto all'`.unsigned.tar` trovi i tre file da riportare al manager:

- `madmin-<id>.release`
- `index.json`
- `index.json.sig`

La release entra nell'indice come *candidate*, supportata per 6 mesi. Per
una fine supporto diversa, o vulnerabilità corrette che il manager non
conosce (del codice di MADMIN, componente `madmin`), modifica a mano
`index.draft.json` prima di firmare: lo script controlla la bozza con le
stesse regole delle istanze e si ferma se qualcosa non va.

## 5. Caricamento

Nel manager: **Release → Carica release**, scegli i tre file (più una nota
facoltativa) e conferma. Il manager controlla la firma della release e
dell'indice con le chiavi delle impostazioni, poi la release compare come
*candidate* e l'indice nella scheda **Indice firmato**.

Una release caricata senza indice resta **fuori indice**: le istanze che
hanno già accettato un indice non la installano finché un indice firmato non
la elenca.

## 6. Prova su un'istanza di test

**Istanze → (istanza di test) → Aggiorna MADMIN**, scegli la release. Il dettaglio
mostra i passi (download, verifica, installazione, controllo di salute). Se
MADMIN non torna sano entro il tempo del controllo (5 minuti di default),
l'istanza torna da sola alla versione precedente. Le istanze sul canale
stable rifiutano le *candidate*.

## 7. Promozione a stable

**Release → Promuovi a stable** sulla release provata:

1. **Scarica la bozza**: contiene già la release in stable;
2. sulla macchina offline:

   ```bash
   bash scripts/sign-index.sh /media/usb/index.draft.json primary.key.pem pq-primary.key.pem
   ```

   mostra il riepilogo, chiede conferma e passphrase e scrive `index.json` e
   `index.json.sig` accanto alla bozza;
3. nella stessa finestra del manager carica i due file.

Il canale lo decide l'indice firmato: senza questo passaggio il manager non
può rendere stable una release.

## 8. Diffusione

- **Rollout** (menu): a gruppi, a ondate, nelle finestre di manutenzione
  dei gruppi; le release *stable* vanno a tutte, le *candidate* solo alle
  istanze canary.
- **Aggiorna MADMIN** sulla singola istanza.

**Release di sicurezza** (firmate con `--security high|critical`, poi
promosse a stable): si installano da sole, senza rollout, su tutte le
istanze collegate (gestite, solo presenza, scollegate col repository). Di
notte, all'ora degli aggiornamenti del sistema operativo dell'istanza (03:00
se il manager non l'ha cambiata), a turni: il turno 0 (istanze con
l'etichetta `canary`, con qualsiasi valore tranne vuoto, `0`, `false`, `no`,
`off`: le stesse che vanno per prime nei rollout) la prima notte dopo `published_at`, gli altri nelle
notti successive (numero di turni in **Impostazioni** del manager). Se un
problema emerge dopo l'uscita, **Release → Sospendi diffusione** ferma le
installazioni automatiche di quella release fino a 7 giorni dalla sua
uscita (non oltre: la correzione di sicurezza deve arrivare); intanto si
ritira o si pubblica una correzione. Una release che non riparte su
un'istanza torna indietro e quell'istanza non la riprova.

**Fine supporto**: 14 giorni dopo `supported_until` l'istanza installa da
sola la release più recente, nella sua notte e nel suo turno; il cliente
può rinviare una volta di 14 giorni (Impostazioni → Manager →
Aggiornamenti). Prima della scadenza vede un avviso per 30 giorni.

**Aggiornamento dal cliente**: in MADMIN (Impostazioni → Manager →
Aggiornamenti) **Installa** su una release più recente dell'indice, oppure
**Carica .release** con un file firmato (anche senza manager: la firma e
la versione le controlla l'updater, l'indice non serve).

**Sospensione automatica**: se almeno il 10 % (Impostazioni del manager →
Sospensione automatica) delle istanze dei turni 0 e 1 che hanno provato una
release la annulla o fallisce, il manager la sospende da solo per 7 giorni e
manda un'e-mail. Si controllano i log, poi **Release → Riprendi** oppure si
ritira la release con un nuovo indice. Lo stato di tutte le istanze è nella
vista **Aggiornamenti** del manager.

**Istanze indipendenti** (senza manager): non ricevono nulla da sole. Il
cliente può scegliere un repository in Impostazioni → Manager → Repository
delle release (solo avviso, oppure sicurezza automatica; mai la fine del
supporto). Il `/repo/` di un manager serve anche loro solo se il manager lo
rende pubblico (**Impostazioni → Aggiornamenti → Repository delle release →
Pubblico**); l'indirizzo da dare è `https://<manager>:8443/repo` e la CA
quella di `https://<manager>:8443/agent/ca.pem`. Un repository qualsiasi va
bene se ha la stessa struttura (`index.json`, `index.json.sig`,
`releases/<release_id>.release`): le release e l'indice restano verificati
con le chiavi installate sull'istanza.

## Altre operazioni

**Ritirare una release** (difetto scoperto dopo il rilascio): **Release →
Ritira** → scarica la bozza → `sign-index.sh` → carica. Nessuna istanza la
installa più, né dal manager né dal rescue; quelle che la hanno già restano
così fino alla prossima release.

**Rinnovare l'indice** (ogni 120 giorni se non esce nulla, email di
promemoria): **Indice firmato → Esporta bozza** → `sign-index.sh` →
**Carica indice firmato**. Una nuova release firmata con `--index` lo
rinnova già.

**Cambiare fine supporto o vulnerabilità** di una release: esporta la bozza,
modifica `supported_until` o `fixes` della voce, firma con `sign-index.sh`,
carica.

**La prima volta con l'indice**: finché il manager non ha un indice, le
istanze accettano le release del manager anche senza. Un'istanza che ne ha
accettato uno non torna più indietro: da allora ogni release dal manager
deve essere elencata in un indice firmato.

**Installare a mano** (da root, senza manager):
`python3 /opt/madmin/updater/madmin-update install madmin-<id>.release`.
Non serve indice; serve comunque una release firmata da una chiave
installata.

## Problemi frequenti

| Messaggio | Causa | Cosa fare |
|---|---|---|
| `serial N non superiore a quello attuale` | bozza vecchia: un altro indice è stato caricato dopo | riesporta la bozza e rifirma |
| `firma non valida per nessuna delle chiavi configurate` | chiave pubblica mancante nelle impostazioni del manager, o firmata con un'altra chiave | Impostazioni → Aggiornamenti → Firma delle release |
| `release non presente nell'indice firmato` (409) | release caricata senza indice | bozza → `sign-index.sh` → carica |
| `is a candidate: this instance takes stable releases only` | istanza non di test | promuovi a stable, o `/etc/madmin/channel` = `candidate` sull'istanza di test |
| `index expired` / banner "indice scaduto" | indice non rinnovato da 120 giorni | rinnova l'indice |
| `Draft refused: …` / `Index refused: …` | bozza modificata a mano con un errore | correggi il campo indicato |
