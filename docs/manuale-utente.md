# MADMIN — Manuale Utente

> Guida all'utilizzo del portale di gestione. Versione destinata agli utenti finali del pannello web.

---

## Indice

1. [Accesso al portale](#1-accesso-al-portale)
2. [Dashboard](#2-dashboard)
3. [Gestione Utenti](#3-gestione-utenti)
4. [Firewall](#4-firewall)
5. [Interfacce di Rete](#5-interfacce-di-rete)
6. [Moduli](#6-moduli)
   - [WireGuard VPN](#61-wireguard-vpn)
   - [OpenVPN](#62-openvpn)
   - [DHCP Server](#63-dhcp-server)
   - [DNS Server](#64-dns-server)
   - [IPsec VPN (StrongSwan)](#65-ipsec-vpn-strongswan)
   - [Reverse Proxy](#66-reverse-proxy)
7. [Crontab (Attività Pianificate)](#7-crontab-attività-pianificate)
8. [Log e Audit](#8-log-e-audit)
9. [Impostazioni](#9-impostazioni)
10. [Configurazioni Comuni](#10-configurazioni-comuni)

---

## 1. Accesso al Portale

Il portale è raggiungibile via browser all'indirizzo del server su porta **7443** (HTTPS). Il certificato è auto-firmato: il browser mostrerà un avviso di sicurezza che può essere ignorato accettando il rischio.

### Login

Inserire username e password nella schermata di accesso e premere **Accedi**.

**Credenziali impostate in fase di configurazione del servizio** 

### Autenticazione a due fattori (2FA)

Se l'account ha il 2FA attivo (o se è obbligatorio globalmente), dopo aver inserito le credenziali compare un secondo campo dove inserire il codice a 6 cifre generato dall'app di autenticazione (Google Authenticator, Authy o simili), oppure uno dei codici di backup (12 caratteri).

Dopo troppi tentativi falliti l'accesso viene bloccato temporaneamente (per indirizzo e per utente).

---

## 2. Dashboard

La dashboard è la schermata principale del portale e mostra una panoramica dello stato del sistema in tempo reale.

### Sezioni principali

| Elemento | Descrizione |
|----------|-------------|
| **CPU** | Percentuale di utilizzo del processore |
| **RAM** | Utilizzo della memoria, con valore totale e libero |
| **Disco** | Spazio occupato e disponibile |
| **Uptime** | Da quanto tempo il sistema è in esecuzione |
| **Traffico di rete** | Byte inviati e ricevuti per interfaccia |
| **Widget moduli** | Ogni modulo attivo può pubblicare i propri widget (es. client VPN connessi, lease DHCP attivi) |

Il grafico del traffico si aggiorna automaticamente. I dati storici vengono conservati per le ultime 24 ore.

---

## 3. Gestione Utenti

Accessibile dal menu laterale. La sezione è divisa in due parti: il proprio profilo e la gestione degli altri utenti (riservata agli amministratori).

### Il Mio Profilo

Ogni utente può modificare le proprie impostazioni di sicurezza indipendentemente dai permessi:

**Cambio password**
- Inserire la password attuale, la nuova password e confermarla. La password deve avere almeno 12 caratteri, una lettera maiuscola, una cifra e un carattere speciale.
- Premere **Salva Password**.

**Configurazione 2FA**
- Premere **Configura 2FA** per aprire il wizard.
- Inquadrare il QR code con l'app di autenticazione oppure inserire manualmente il codice segreto mostrato.
- Inserire il codice a 6 cifre generato dall'app per verificare la configurazione.
- Vengono forniti dei **codici di backup** da conservare in un posto sicuro: permettono l'accesso in caso di perdita del dispositivo.
- Per disattivare il 2FA, premere **Rimuovi 2FA** e confermare.

---

### Gestione Utenti (solo amministratori)

La tabella mostra tutti gli utenti del sistema con stato, data di creazione e permessi assegnati.

**Creare un nuovo utente**
1. Premere **Nuovo Utente**.
2. Compilare i campi:
   - **Username**: solo lettere, numeri, trattini e underscore (3–50 caratteri)
   - **Email**: indirizzo di posta opzionale
   - **Password**: almeno 12 caratteri, con una maiuscola, una cifra e un carattere speciale
   - **Attivo**: se disattivato, l'utente non può accedere
   - **Superuser**: accesso completo a tutte le funzioni senza restrizioni
   - **Forza 2FA**: obbliga questo utente ad attivare il 2FA al prossimo accesso
3. Selezionare i **Permessi** assegnati (organizzati per sezione/modulo).
4. Premere **Salva**.

**Permessi disponibili (core)**

| Permesso | Accesso consentito |
|----------|-------------------|
| `users.view` | Visualizzare la lista utenti |
| `users.manage` | Creare, modificare, eliminare utenti |
| `permissions.manage` | Assegnare i permessi agli utenti (richiede `users.manage`) |
| `firewall.view` | Visualizzare le regole firewall |
| `firewall.manage` | Aggiungere/modificare/eliminare regole, oggetti e IP Pool |
| `network.view` | Visualizzare le interfacce di rete |
| `network.manage` | Configurare le interfacce di rete |
| `settings.view` | Visualizzare personalizzazione, porta di gestione e certificato SSL |
| `settings.manage` | Modificare personalizzazione, porta di gestione e certificato SSL |
| `smtp.view` | Visualizzare la configurazione SMTP |
| `smtp.manage` | Modificare la configurazione SMTP e inviare email di test |
| `backup.view` | Visualizzare impostazioni, storico e archivi di backup |
| `backup.manage` | Pianificare ed eseguire i backup, eliminare archivi |
| `backup.restore` | Ripristinare e scaricare archivi, impostare server remoto e passphrase (un archivio contiene utenti, hash delle password e chiavi VPN: equivale ad accesso da superuser) |
| `cron.view` | Visualizzare le attività pianificate (modificarle è riservato ai superuser) |
| `services.manage` | Avviare/fermare/riavviare i servizi |
| `modules.view` | Visualizzare i moduli installati |
| `modules.manage` | Attivare/disattivare e configurare i moduli |
| `logs.view` | Visualizzare i log di audit e di sistema |

Ogni modulo aggiunge i propri permessi (es. `wireguard.view`, `dhcp.manage`, ecc.).

**Modificare un utente**: premere l'icona matita nella riga corrispondente.
**Disabilitare un utente**: usare il toggle nella riga (l'utente non potrà accedere ma i dati rimangono).
**Eliminare un utente**: icona cestino → confermare.
**Resettare il 2FA di un utente**: pulsante dedicato nel pannello di modifica.

---

## 4. Firewall

Il firewall gestisce le regole della macchina (**nftables**, caricate da madmind in una sola transazione; al riavvio la macchina riparte con l'ultimo ruleset applicato). La pagina offre tre viste, selezionabili in alto:

| Vista | Per cosa |
|-------|----------|
| **Standard** | Uso quotidiano: regole di forward (come navigano e comunicano le reti collegate) e port forwarding, in stile FortiGate |
| **Avanzata** | Tutte le tabelle e catene gestite, comprese le regole verso la macchina stessa (INPUT) e le regole NAT personalizzate |
| **Oggetti** | Indirizzi, gruppi di indirizzi e IP Pool riutilizzabili nelle regole |

La vista scelta tra Standard e Avanzata viene ricordata per l'utente. Gli strumenti sono nel menu **⋮** accanto a **Oggetti**: **Simula pacchetto**, **Sessioni attive**, **Cattura traffico**, **Versioni** e, in Avanzata, **Anteprima ruleset**. In Avanzata il menu **⋮** accanto a **Nuova regola** contiene **Accesso gateway**, **Esporta** e **Importa**; su ogni regola restano visibili **Modifica** e il menu **⋮** con termina sessioni (DROP/REJECT), cattura, duplica ed elimina.

### Come viene valutato il traffico

- Le connessioni **già stabilite** sono sempre accettate per prime: una regola nuova o modificata vale solo per le connessioni nuove (vedi [Connessioni già aperte](#connessioni-già-aperte)).
- Le catene dei **moduli** (WireGuard, OpenVPN, IPsec, DNS) vengono valutate prima delle regole del firewall.
- **Forward** (traffico che attraversa la macchina): le regole sono raggruppate per coppia di interfacce *ingresso → uscita*. I gruppi vengono valutati nell'ordine in cui sono elencati, le regole di ogni gruppo dall'alto verso il basso: la prima che corrisponde decide. Seguono le **regole automatiche** dei port forward e infine il **Nega implicito**, che blocca tutto ciò che nessuna regola ha consentito.
- **Ingresso** (traffico verso la macchina stessa, catena INPUT, gestita in Avanzata): prima le regole automatiche dei port forward che puntano alla macchina, poi le regole nell'ordine; l'ultima regola predefinita blocca tutto il resto.

Il numero **#** accanto a ogni regola è la sua posizione reale nell'ordine di valutazione.

### Vista Standard

#### Regole firewall (forward)

Premere **Nuova regola** per aprire l'editor nel pannello laterale. Campi:

| Campo | Descrizione |
|-------|-------------|
| **Nome** | Etichetta descrittiva (opzionale) |
| **Interfaccia di ingresso / uscita** | Da dove arriva e da dove esce il traffico; *qualsiasi* se vuoto. Le due interfacce devono essere diverse |
| **Sorgente / Destinazione** | Scrivere un IP, una subnet CIDR o un intervallo (`10.0.0.1-10.0.0.20`) e premere Invio, oppure cliccare il campo e scegliere oggetti e gruppi dal pannello **Seleziona voci** a destra (dove si possono anche creare). Vuoto = qualsiasi |
| **Servizio** | Protocollo (tutti, TCP, UDP, ICMP), porta (singola, lista `80,443` o intervallo `8000:8080`) o un preset |
| **Azione** | **Consenti** o **Nega** |
| **NAT** | Solo con *Consenti*: il traffico esce con un indirizzo della macchina. Per una regola nuova si attiva da solo quando l'interfaccia di uscita è la WAN (rotta di default) |
| **IP di uscita** | Con il NAT attivo: l'IP dell'interfaccia di uscita (automatico), un altro indirizzo configurato su quell'interfaccia, oppure un IP Pool |
| **Regola attiva** | Una regola disattivata resta in elenco e mantiene il suo posto |

Un indirizzo scritto a mano, se sono più di uno o è un intervallo, viene salvato come oggetto indirizzo (visibile in **Oggetti**).

Se una regola con NAT non indica l'interfaccia di uscita, il NAT si applica solo al traffico che esce dalla rotta di default: la colonna NAT lo indica con *→ eth0*.

**Ordinare le regole**
- Trascinare una riga per spostarla nel suo gruppo, oppure usare il menu **⋮ → Sposta su / Sposta giù**.
- Trascinare l'intestazione di un gruppo per cambiare l'ordine dei gruppi. Il badge *valutato dopo N* indica che gruppi precedenti possono decidere lo stesso traffico (es. *eth1 → qualsiasi* prima di *eth1 → eth0*).

**Badge sulle regole**

| Badge | Significato |
|-------|-------------|
| *Mai raggiunta (#n)* | Una regola più in alto prende la decisione opposta su tutto il suo traffico: questa non ha effetto. Lo stesso badge compare se la regola più in alto accetta il traffico con un NAT diverso |
| *Duplicata di #n* / *Già coperta da #n* | Una regola più in alto prende già la stessa decisione |
| *Avanzata* | La regola ha condizioni visibili solo in Avanzata (stato, rate limit, log), conservate al salvataggio |
| *IP assente* | L'IP di uscita del NAT non è più configurato sull'interfaccia: le risposte non tornano |
| *NAT sostituito (#n Advanced)* | Una regola NAT personalizzata di Avanzata, valutata prima, natta diversamente questo traffico |

L'analisi è fatta da madmind sul ruleset completo, come lo valuta il kernel: anche tra gruppi diversi di Forward (es. una regola di *eth1 → qualsiasi* che copre una di *eth1 → eth0* più in basso) e tra le eccezioni gateway e le regole di Input. È prudente: gli oggetti si confrontano per nome (il contenuto di un FQDN o di una lista geo cambia da solo) e una regola con rate limit non copre mai le altre, quindi un badge mancante non garantisce che la regola sia raggiunta.

Accanto a ogni regola sono mostrati il traffico totale e un grafico delle ultime 24 ore; passando sopra l'icona compaiono pacchetti e date di primo e ultimo utilizzo.

In fondo all'elenco:
- **Regole automatiche di forward**: create dal sistema per i port forward e per l'hairpin NAT, non modificabili. Una regola *Nega* più in alto che copre il loro traffico le rende inefficaci (badge *Mai raggiunta*).
- **Nega implicito**: sempre ultimo.

Le regole NAT personalizzate create in Avanzata non compaiono qui: una riga ne segnala la presenza.

#### Port Forwarding

Inoltra una porta esterna verso un host interno. Premere **Nuovo port forward**:

| Campo | Descrizione |
|-------|-------------|
| **Interfaccia di ingresso** | Proposta la WAN. Obbligatoria se non si indica l'IP esterno |
| **Protocollo / Porta esterna** | TCP o UDP; porta obbligatoria (singola, lista o intervallo) |
| **IP esterno** | Opzionale con l'interfaccia indicata: lega il forward a uno specifico IP pubblico (utile con più IP sulla WAN) |
| **IP interno / Porta interna** | Destinazione del traffico; porta interna vuota = stessa porta. In alternativa all'IP, un oggetto indirizzo host (CIDR /32) |
| **Sorgente** | Limita il forward a determinati indirizzi di origine (opzionale) |
| **NAT hairpin** | Permette ai client LAN di raggiungere il forward usando l'IP pubblico |

Non è possibile salvare un port forward senza interfaccia di ingresso né IP esterno: intercetterebbe anche il traffico dei client LAN verso Internet su quella porta (es. un forward della 443 prenderebbe la loro navigazione HTTPS). Le porte usate dal pannello, da SSH (22123 dopo l'installazione) e dai servizi MADMIN non possono essere inoltrate; la 22 invece è libera e può essere inoltrata a un server interno.

Il traffico inoltrato viene consentito automaticamente (regole automatiche di forward). Badge:
- *Bloccato da #n*: la regola *Nega* #n blocca tutto il traffico del forward prima che venga accettato; spostarla, restringerla o aggiungere sopra una regola che lo consenta.
- *Senza interfaccia né IP esterno*: forward ripristinato da una configurazione precedente a questo controllo; indicare l'interfaccia WAN o l'IP esterno.

#### Connessioni già aperte

Le connessioni stabilite continuano anche dopo una modifica delle regole. Dopo il salvataggio MADMIN propone di chiuderle quando:
- si attiva una regola *Nega*: le connessioni che quella regola ora blocca;
- si disattiva, elimina o restringe una regola *Consenti*: le connessioni che consentiva e che nessuna regola accetta più;
- cambia il NAT di una regola: le sue connessioni, che altrimenti mantengono il vecchio indirizzo di uscita.

Prima di chiudere viene mostrata un'anteprima. Ogni connessione aperta è giudicata dalle regole caricate come se iniziasse ora, comprese quelle dei moduli (VPN, DNS). Restano sempre aperte le connessioni del proprio browser, quelle accettate da un'altra regola e quelle dal verdetto incerto (regola con limite di frequenza, interfaccia non determinabile). La stessa proposta compare dopo **Conferma** di una modifica in prova.

**Sessioni attive** (menu **⋮** accanto a **Oggetti**) elenca le connessioni aperte (IPv4) con protocollo, origine, destinazione (e indirizzo reale se c'è un port forward), stato, traffico e verdetto: *Consentita* (con la regola che la consente: un clic porta alla regola nella pagina del firewall, passando ad Avanzata se serve), *Non consentita* (prosegue solo perché già stabilita), *Incerta*, *In uscita* (aperta dalla macchina stessa). Si filtrano per indirizzo o porta e per verdetto. Le connessioni con il badge **fast path** viaggiano sul percorso veloce (vedi sotto). Il traffico locale (127.0.0.1 → 127.0.0.1: nginx verso il backend, una connessione per richiesta, PostgreSQL) è nascosto di default: **Mostra traffico locale** lo include. Con `firewall.manage` si chiude una connessione o, con anteprima, tutte quelle non consentite; le connessioni del proprio browser non si chiudono.

#### Percorso veloce (fast path)

Le connessioni TCP e UDP che attraversano la macchina (forward, NAT compreso), una volta stabilite, passano su un percorso veloce del kernel (flowtable nftables): i loro pacchetti non attraversano più le regole, che hanno già deciso sui primi pacchetti. Aumenta il traffico che la macchina riesce a instradare e riduce il carico della CPU. Riguarda le interfacce fisiche, le VLAN e i bond; restano sul percorso normale le VPN (WireGuard, OpenVPN), il traffico cifrato da IPsec, i bridge e il traffico verso la macchina stessa.

Effetti da sapere:
- i contatori delle regole forward contano solo i primi pacchetti di ogni connessione (i byte totali di una connessione si vedono in **Sessioni attive**);
- chiudere una sessione la toglie anche dal percorso veloce;
- una nuova interfaccia entra nel percorso veloce entro un minuto;
- si disattiva con `FIREWALL_FLOWTABLE=false` in `/opt/madmin/etc/madmin.env` (poi riavvio di MADMIN).

### Vista Avanzata

Mostra tutte le regole per **tabella** e **catena**:

| Tabella | Catene | Azioni | Utilizzo tipico |
|---------|--------|--------|-----------------|
| **Filter** | INPUT, FORWARD | ACCEPT, DROP, REJECT, LOG, RETURN | Consentire o bloccare il traffico |
| **NAT** | PREROUTING, POSTROUTING | DNAT, SNAT, MASQUERADE, REDIRECT, ACCEPT, RETURN | Port forwarding, SNAT, Masquerade, Redirect |

Oltre ai campi della vista Standard, l'editor offre: stato della connessione, rate limit, log (prefisso e livello), tipo di REJECT, To Ports (REDIRECT/MASQUERADE), SNAT verso un indirizzo o un IP Pool.

- La catena **FORWARD** è raggruppata per coppia di interfacce come nella vista Standard.
- Le regole automatiche (port forward, NAT delle regole, hairpin) compaiono con il lucchetto e il badge *Auto*.
- Le regole **NAT/POSTROUTING** personalizzate vengono valutate prima del NAT delle regole di forward: servono per le eccezioni.
- Le regole si riordinano trascinandole.
- **Accesso Gateway**: quali reti LAN possono raggiungere gli indirizzi della macchina sulle altre interfacce.
- **Esporta / Importa**: le regole in JSON, in aggiunta o in sostituzione di quelle esistenti. Le regole non valide vengono saltate e segnalate.

### Oggetti

- **Indirizzi**: CIDR (IP singolo o subnet), Intervallo, FQDN (risolto e aggiornato ogni notte), Paese (liste geo-IP, aggiornate ogni notte).
- **Gruppi**: insiemi di indirizzi, usabili come un singolo oggetto.
- **IP Pool**: indirizzi con cui le regole possono nattare il traffico in uscita.
  - *Overload*: un IP o un intervallo (massimo 256 indirizzi); più client condividono gli indirizzi e ognuno esce sempre con lo stesso.
  - *One-to-one*: una subnet CIDR grande quanto la sorgente della regola; ogni host esce con l'indirizzo corrispondente.
  - *Rispondi ARP*: MADMIN aggiunge gli indirizzi all'interfaccia della loro subnet, così il router del provider li raggiunge; nessun servizio della macchina risponde su questi IP. Da disattivare se il provider instrada il blocco direttamente alla macchina. Non usare indirizzi assegnati ad altri dispositivi della stessa rete.

Un oggetto modificato aggiorna subito tutte le regole che lo usano.

### Conferma delle modifiche

Una modifica che può cambiare come si raggiunge la macchina (regole di **Ingresso**/INPUT, port forward e NAT in ingresso, oggetti indirizzo, isolamento LAN) viene applicata **in prova**: in cima a ogni pagina compare un banner con il conto alla rovescia (default 2 minuti, `FIREWALL_CONFIRM_TIMEOUT` in secondi, da 10 a 3600, in `/opt/madmin/etc/madmin.env`).

- **Conferma**: la modifica diventa definitiva (ed è quella che la macchina carica al riavvio).
- **Annulla modifica**: si torna subito all'ultima configurazione confermata.
- Nessuna conferma entro il tempo: madmind torna da solo all'ultima configurazione confermata, anche se il pannello non è più raggiungibile proprio a causa della modifica. Le regole nel database vengono riportate a quella configurazione.

Più modifiche fatte durante la prova vengono confermate o annullate insieme. Le modifiche che non toccano l'accesso alla macchina (forward, NAT in uscita) sono definitive subito. Non vanno in prova il restore di un backup, le operazioni del Manager e gli aggiornamenti automatici degli oggetti FQDN/geo. Un riavvio della macchina o del servizio MADMIN (anche un aggiornamento) durante la prova riparte dalla configurazione confermata.

### Versioni

Il pulsante **Versioni** mostra ogni configurazione applicata, numerata, con autore e stato (confermata, da confermare, annullata). **Differenze** confronta la versione con la precedente come un diff di GitHub: ogni regola è una riga in sintassi nft (la stessa dell'anteprima nell'editor), raggruppata per catena, seguita da gruppi forward, oggetti, gruppi di indirizzi e IP Pool; in verde le righe aggiunte, in rosso le rimosse, attorno qualche riga invariata. Una regola modificata appare come una riga rimossa e una aggiunta. Con `firewall.manage`, **Ripristina** riporta la configurazione del firewall (regole, oggetti, gruppi, IP Pool) a quella di una versione confermata: il ripristino diventa una nuova versione e, se cambia l'accesso alla macchina, va confermato come ogni altra modifica. Il ripristino non è possibile mentre una modifica attende conferma. Vengono conservate le ultime 100 versioni (`CONFIG_VERSIONS_KEEP` in `/opt/madmin/etc/madmin.env`, da 10 a 1000): le più vecchie vengono rimosse alla modifica successiva, tranne quelle in prova e l'ultima confermata.

### Simula pacchetto

Indica quale regola decide una nuova connessione. Inserire protocollo, IP sorgente e destinazione, porta ed eventualmente le interfacce (altrimenti dedotte dalla tabella di routing). Il risultato mostra l'eventuale port forward applicato, la catena, ogni regola valutata con l'esito, la regola che decide e, per il traffico consentito in uscita, l'indirizzo con cui esce. La simulazione è fatta da madmind sul ruleset completo, catene dei moduli comprese (VPN, IPsec, DNS: indicate come "catena modulo"); una regola con condizioni non valutabili (es. limite di frequenza) viene segnalata e saltata, e se è lei a decidere l'esito è *incerto* (giallo).

### Anteprima ruleset

Solo in Avanzata: lo script nftables che madmind carica (`table inet madmin`), con le regole e le catene dei moduli attivi, filtrabile. Non applica nessuna modifica. Nell'editor di una regola, l'anteprima mostra la stessa regola in sintassi nft.

### Cattura traffico

Mostra a schermo, in tempo reale, i pacchetti che passano per un'interfaccia (tcpdump), per il troubleshooting. Si apre con il pulsante **Cattura traffico** in alto, nella vista Standard e in Avanzata, oppure dalla riga di una regola (menu **⋮** in Standard, icona radar in Avanzata) con i campi già compilati dalla regola. Richiede il permesso `firewall.manage`.

> La cattura mostra il contenuto dei pacchetti: il traffico non cifrato, credenziali comprese, è leggibile. Ogni avvio viene registrato nell'audit log con interfaccia e filtri.

**Filtri** (tutti in AND):

| Campo | Descrizione |
|-------|-------------|
| **Interfaccia** | Una interfaccia (anche VPN, es. `wg0`, `tun0`) o *Tutte (any)* |
| **Protocollo** | TCP, UDP, ICMP, ARP o tutti |
| **Porta** | Porta sorgente o destinazione |
| **Host / Sorgente / Destinazione** | Un indirizzo IPv4 in entrambe le direzioni, solo come mittente o solo come destinatario |
| **Rete** (opzioni avanzate) | Una subnet CIDR |
| **Filtro BPF aggiuntivo** (opzioni avanzate) | Espressione in sintassi tcpdump, es. `not port 22` o `icmp or arp`. Viene verificata prima di avviare |

Opzioni avanzate: durata massima (default 60 s, massimo 600), pacchetti massimi (default 1000, massimo 100000), byte per pacchetto, indirizzi MAC (`-e`), dettagli (`-v`). **Escludi il traffico di questo pannello** è attivo di default: senza, catturando l'interfaccia da cui si accede al pannello si vedrebbe anche lo stream della cattura stessa.

**Durante la cattura**
- **Ferma** termina la cattura; **Pausa** congela lo schermo, mentre i pacchetti continuano ad arrivare e vengono mostrati alla ripresa.
- Il campo sopra l'output mostra solo le righe che contengono il testo scritto; **Pulisci** svuota lo schermo.
- La barra di stato mostra pacchetti, tempo trascorso, filtro applicato e, a fine cattura, il motivo (durata, numero di pacchetti, dimensione massima, fermata).
- A schermo arrivano al massimo 200 righe al secondo: le altre vengono contate come *non mostrate* e restano nel file pcap.

**A fine cattura**
- **Scarica testo**: le righe ricevute, in un file di testo.
- **Scarica pcap**: il file completo da aprire in Wireshark (massimo 50 MB). Resta disponibile per 30 minuti e viene eliminato a ogni riavvio del servizio.

Ogni utente ha una cattura alla volta (avviarne un'altra chiude la precedente) e sulla macchina ne girano al massimo tre insieme. Chiudendo il pannello o cambiando pagina la cattura si ferma.

---

## 5. Interfacce di Rete

Mostra tutte le interfacce fisiche del sistema con le loro statistiche in tempo reale.

### Informazioni visualizzate per interfaccia

- **Stato**: Attiva / Inattiva
- **Velocità**: in Mbps (se rilevata)
- **Tipo di configurazione**: badge DHCP o Statico (da netplan)
- **IP primario** e **IP secondari** (se presenti)
- **IPv6** (se presente)
- **MAC Address**
- **MTU**
- **Traffico**: byte e pacchetti inviati/ricevuti, contatori di errori

### Interfaccia WAN

La WAN è l'interfaccia della rotta di default, qualunque sia il suo nome. È in **sola lettura** se MADMIN è stato installato con la protezione della WAN (`--protect-wan`), che non si può togliere dal portale. Sono in sola lettura anche le interfacce della LAN gestita dall'esterno (`--provision-lan`).

### Configurare un'Interfaccia

1. Premere l'icona ingranaggio sulla scheda dell'interfaccia.
2. Scegliere tra:
   - **DHCP**: l'interfaccia ottiene IP, gateway e DNS automaticamente
   - **Statico**: compilare IP (CIDR), gateway e DNS server
3. Opzionalmente impostare un MTU personalizzato.
4. Premere **Salva**.
5. Premere **Applica Netplan** (pulsante in alto) per attivare le modifiche.

> Le modifiche alla configurazione di rete vengono salvate in `/etc/netplan/` ma non attivate finché non si preme "Applica Netplan". Questa operazione potrebbe interrompere brevemente la connettività.

---

## 6. Moduli

I moduli sono componenti opzionali che estendono le funzionalità di MADMIN. Vanno prima **attivati** dalla sezione Moduli, poi compaiono nel menu laterale.

### Attivare/Disattivare un Modulo

1. Andare su **Moduli** nel menu laterale.
2. La lista mostra tutti i moduli disponibili con versione e stato.
3. Premere **Attiva** per abilitare un modulo — il sistema installerà le dipendenze necessarie e inizializzerà il database.
4. Premere **Disattiva** per disabilitare un modulo e rimuovere i suoi dati.

> La disattivazione elimina i dati e le configurazioni del modulo. Prima MADMIN esporta un backup della configurazione; se l'esportazione fallisce, il modulo resta attivo.

---

### 6.1 WireGuard VPN

WireGuard è una VPN moderna, ad alte prestazioni, basata su crittografia a chiave pubblica.

#### Concetti base

- **Istanza**: un server WireGuard (interfaccia di rete `wg0`, `wg1`, ecc.)
- **Client**: un dispositivo che si connette al server
- **Tunnel Full**: tutto il traffico del client passa per la VPN (incluso accesso a internet)
- **Tunnel Split**: solo il traffico verso reti specifiche passa per la VPN

#### Creare un'Istanza

1. Premere **Nuova Istanza**.
2. Compilare:
   - **Nome**: identificatore dell'istanza
   - **Porta UDP**: porta di ascolto (predefinita: 51820)
   - **Subnet**: rete interna della VPN (es. `10.10.0.0/24`)
   - **Modalità tunnel**:
     - *Full Tunnel*: specificare i DNS da usare sul client
     - *Split Tunnel*: aggiungere le reti da instradare nella VPN e l'interfaccia locale di uscita
3. Premere **Crea**.

L'istanza parte con **Avvia** e si ferma con **Ferma**. Un'istanza avviata torna su da sola dopo un riavvio della macchina, prima ancora che l'interfaccia di MADMIN sia disponibile. Aggiungere o eliminare un client non interrompe i client già collegati.

#### Gestire i Client

Aprire un'istanza per accedere alla gestione client:

- **Aggiungi Client**: genera automaticamente la coppia di chiavi e assegna un IP nella subnet della VPN
- **QR Code**: scansionare con l'app WireGuard per mobile (iOS/Android)
- **Scarica Config**: scarica il file `.conf` da importare nel client desktop
- **Invia config**: invia all'indirizzo email specificato un link per visualizzare/scaricare la configurazione.
- **Attiva/Disattiva**: il client disattivato non può connettersi senza eliminarlo
- **Elimina**: rimuove il client e la sua configurazione

#### Firewall (tab "Firewall" nell'istanza)

Ogni istanza WireGuard ha un proprio firewall che controlla cosa possono fare i client connessi. Il funzionamento è basato su **gruppi**: i client vengono assegnati a gruppi, e a ciascun gruppo si applicano regole specifiche.

**Policy predefinita**
In cima alla pagina si imposta il comportamento di default per tutti i client dell'istanza: **ACCEPT** (tutto permesso, regole usate per bloccare eccezioni) o **DROP** (tutto bloccato, regole usate per aprire eccezioni). La policy si applica quando nessuna regola di gruppo fa match.

**Gruppi**
Il pannello sinistro elenca i gruppi creati, ciascuno con il numero di client membri e il numero di regole configurate. I gruppi possono essere trascinati per cambiare la priorità: i gruppi in alto vengono valutati per primi.

- **Nuovo gruppo**: crea un gruppo con nome e descrizione
- **Aggiungi client al gruppo**: selezionare client non ancora assegnati ad altri gruppi
- **Rimuovi client dal gruppo**: premere la X sul badge del client

**Regole del gruppo**
Per ciascun gruppo, il pannello destro mostra le regole associate. Le regole vengono valutate nell'ordine mostrato (trascinare per riordinare).

Campi della regola:

| Campo | Opzioni | Note |
|-------|---------|------|
| **Azione** | ACCEPT / DROP | Cosa fare quando la regola fa match |
| **Protocollo** | Tutti / TCP / UDP / ICMP | — |
| **Destinazione** | CIDR (es. `10.0.0.0/24`) | Default `0.0.0.0/0` (ovunque) |
| **Porta** | Numero porta (es. `443`) | Solo per TCP/UDP |
| **Descrizione** | Testo libero | Nota interna |

---

### 6.2 OpenVPN

OpenVPN è una VPN tradizionale basata su certificati, compatibile con un'ampia gamma di dispositivi.

#### Differenze rispetto a WireGuard

- Supporta sia **UDP** che **TCP** (utile quando UDP è bloccato)
- Usa un sistema PKI (autorità certificante interna)
- Leggermente più lento ma più compatibile con ambienti restrittivi

#### Creare un'Istanza

1. Premere **Nuova Istanza**.
2. Compilare:
   - **Nome**: identificatore
   - **Porta**: porta di ascolto (predefinita: 1194)
   - **Protocollo**: UDP (consigliato) o TCP
   - **Subnet**: rete interna VPN (es. `10.8.0.0/24`)
   - **Endpoint**: IP pubblico o dominio del server (si può rilevare automaticamente)
   - **Modalità tunnel**: Full o Split (come WireGuard)
   - **Avanzate**: cifrario crittografico, durata certificati client

#### Gestire i Client

Uguale a WireGuard: aggiunta client, download configurazione (file `.ovpn`), abilitazione/disabilitazione, eliminazione.

- Un client revocato viene disconnesso subito; il nuovo certificato serve per ricollegarsi.
- Un'istanza avviata riparte da sola dopo un riavvio della macchina. Se cambia il routing (modalità tunnel, rotte, DNS, site-to-site, LAN remote di un client) un'istanza attiva viene riavviata e i client si ricollegano da soli; aggiungere o revocare un client senza LAN remote non la riavvia.

#### Firewall (tab "Firewall" nell'istanza)

Il firewall di OpenVPN è strutturalmente identico a quello di WireGuard: stessa logica di gruppi, stessa policy predefinita per istanza, stesse opzioni di regola.

**Differenza pratica:** i client revocati (certificato revocato) non sono selezionabili come membri di un gruppo.

Per il funzionamento dettagliato di policy, gruppi e regole, fare riferimento alla sezione [Firewall WireGuard](#firewall-tab-firewall-nellistanza) — il comportamento è identico.

---

### 6.3 DHCP Server

Gestisce l'assegnazione automatica di indirizzi IP ai dispositivi della rete locale.

#### Dashboard DHCP

Mostra lo stato del servizio, il numero di subnet configurate, le prenotazioni statiche e i lease attivi.

#### Creare una Subnet

1. Premere **Nuova Subnet**.
2. Compilare:
   - **Nome**: etichetta descrittiva
   - **Interfaccia**: interfaccia di rete su cui il DHCP è attivo
   - **Rete**: indirizzo di rete in CIDR (es. `192.168.1.0/24`)
   - **Range**: IP iniziale e finale del pool dinamico (es. `192.168.1.100` → `192.168.1.200`)
   - **Gateway**: IP del router/gateway predefinito
   - **DNS**: server DNS da comunicare ai client (es. `8.8.8.8, 1.1.1.1`)
   - **Dominio**: suffisso DNS opzionale (es. `azienda.local`)
   - **Lease time**: durata dell'assegnazione IP in secondi (predefinito: 86400 = 24h)

#### Prenotazioni Statiche (IP fissi per MAC)

All'interno di una subnet, nella scheda **Prenotazioni**:
1. Premere **Aggiungi Prenotazione**.
2. Inserire il **MAC address** del dispositivo e l'**IP** da assegnare sempre.
3. Il dispositivo riceverà sempre lo stesso IP anche usando DHCP.

#### Lease Attivi

La scheda **Lease** mostra i dispositivi attualmente connessi con IP assegnato, MAC, hostname e scadenza del lease.

#### Applicare la Configurazione

Il server DHCP è Kea (da MADMIN 2.24.0; prima isc-dhcp-server, non più mantenuto in Ubuntu 26.04).

- Ogni modifica a subnet, prenotazioni e opzioni è applicata subito: il server attivo ricarica la configurazione senza interrompere il servizio e senza perdere i lease.
- **Applica Configurazione** riscrive tutto e riavvia il servizio.
- Il server avviato riparte da solo dopo un riavvio della macchina; quello fermato resta fermo.
- Un'interfaccia che non esiste ancora (es. una VLAN non ancora attiva) viene aggiunta appena compare.
- Le opzioni DHCP accettano i nomi di Kea (es. `ntp-servers`, `domain-search`, `tftp-server-name`) e un valore del tipo previsto: un'opzione di indirizzi accetta solo indirizzi IP.

---

### 6.4 DNS Server

Gestisce un server DNS interno basato su BIND9, utile per risolvere nomi interni o fare da resolver per la rete locale.

#### Modalità operative

| Modalità | Descrizione |
|----------|-------------|
| **Ricorsivo** | Risolve qualsiasi dominio da sé (root server). Se sono indicati forwarder di sistema li prova prima, e risolve da sé se non rispondono |
| **Solo Forwarder** | Gira le query ai forwarder di sistema indicati (es. 192.0.2.53); se non rispondono la risoluzione fallisce |
| **Non Ricorsivo** | Risponde solo alle zone configurate localmente |

#### Impostazioni: chi interroga e dove ascolta

- **Permetti Query**: chi può interrogare il server. *Solo reti locali* (le reti delle interfacce della macchina), *Tutti*, oppure *Personalizzata*: un elenco di indirizzi e reti separati da virgola (es. `192.0.2.0/24, 198.51.100.7`; `!` davanti esclude).
- **Interfacce in Ascolto**: *Tutte le interfacce*, oppure *Solo quelle selezionate* (anche le interfacce WireGuard e i tunnel). Il server ascolta sugli indirizzi IPv4 delle interfacce scelte e segue da solo i loro cambiamenti; un'interfaccia senza indirizzo non fa ascoltare il server ovunque: resta su 127.0.0.1 finché non ne ha uno.
- **Firewall**: con il servizio avviato la porta 53 è aperta solo sulle interfacce in ascolto (su tutte se sono scelte *tutte*). Rendere il server raggiungibile da Internet è una scelta esplicita: *Tutti* più l'interfaccia WAN in ascolto.
- **Validazione DNSSEC**: scarta le risposte con firma non valida. Non cifra il traffico DNS.
- Le due scelte sono indipendenti e restano come salvate. Un valore che BIND non accetta viene rifiutato con il motivo e non cambia nulla.

#### Creare una Zona

1. Andare su **Zone** → **Nuova Zona**.
2. Scegliere il tipo:
   - **Master**: zona autoritativa gestita localmente (per domini interni)
   - **Forward**: delega le query per un dominio a server DNS specifici
   - **Stub**: prende i name server del dominio dai server indicati e li interroga direttamente
3. Inserire il nome della zona (es. `example.test`) e una descrizione opzionale. Per una zona inversa, **Zona inversa da subnet** compila il nome da una rete IPv4 /8, /16 o /24 (es. `192.0.2.0/24` → `2.0.192.in-addr.arpa`).

#### Name server e SOA (zone master)

Da **Modifica** di una zona master:

- **Server primario (SOA MNAME)** ed **Email responsabile (SOA RNAME)**, es. `ns1.example.test` e `hostmaster@example.test`;
- **Name server (NS)**: uno per riga, `nome [IPv4] [IPv6]` (es. `ns1.example.test 192.0.2.53`). Gli indirizzi si indicano solo per i nomi dentro la zona; un nome dentro la zona senza indirizzo (qui o come record A) viene rifiutato.

Lasciati vuoti, una zona usa `ns1.<zona>`; una zona inversa usa `localhost`, senza record aggiuntivi. In una zona inversa i record sono PTR: nome = ultimo ottetto (es. `10`), valore = nome dell'host (es. `host.example.test`).

#### Gestire i Record DNS

All'interno di una zona:

| Tipo Record | Utilizzo |
|-------------|----------|
| **A** | Nome → IPv4 (es. `server` → `192.0.2.10`) |
| **AAAA** | Nome → IPv6 |
| **CNAME** | Alias (es. `www` → `server.example.test`) |
| **MX** | Mail server per il dominio |
| **TXT** | Record testuale (SPF, DKIM, ecc.) |
| **PTR** | Risoluzione inversa (IP → Nome) |
| **NS** | Name server autoritativo |
| **SRV** | Localizzazione servizi |

Per ogni record: Nome, Valore/Dato, TTL (time to live in secondi).

#### Test DNS

La scheda **Test** permette di interrogare il server DNS locale digitando un nome e selezionando il tipo di record, utile per verificare che le zone siano configurate correttamente.

- Un record che BIND rifiuterebbe (es. un CNAME con lo stesso nome di un altro record) viene rifiutato con il motivo e non viene salvato.
- Ogni modifica a zone, record o impostazioni è applicata subito: il server attivo ricarica la configurazione senza interrompere il servizio.
- Il server avviato riparte da solo dopo un riavvio della macchina; quello fermato resta fermo.

---

### 6.5 IPsec VPN (StrongSwan)

IPsec è una VPN progettata per connessioni **site-to-site** stabili e permanenti tra due sedi/router, spesso usata per collegare due reti aziendali.

#### Differenze rispetto a WireGuard/OpenVPN

- Non pensata per client mobili, ma per tunnel fissi tra router/firewall
- Standard di interoperabilità elevato (compatibile con apparati Cisco, Fortinet, MikroTik, ecc.)
- Negoziazione automatica delle chiavi (IKEv1 o IKEv2)

#### Creare un Tunnel

1. Premere **Nuovo Tunnel**.
2. Compilare:
   - **Nome**: identificatore del tunnel
   - **Rete locale**: subnet locale da esporre nel tunnel (es. `192.168.1.0/24`)
   - **Rete remota**: subnet dall'altro lato del tunnel (es. `10.0.0.0/24`)
   - **Gateway remoto**: IP pubblico dell'altro router/firewall
   - **Versione IKE**: IKEv2 (consigliato) o IKEv1 (compatibilità legacy)
   - **Autenticazione**: PSK (chiave condivisa) o Certificato
   - **Suite crittografica**: algoritmi di cifratura fase 1 e fase 2

#### Stato e Gestione

- Il tunnel può essere avviato/fermato manualmente
- La sezione **SA** (Security Associations) mostra le associazioni di sicurezza attive e le statistiche di traffico
- Un tunnel avviato resta caricato in strongSwan anche dopo un riavvio della macchina o del servizio strongSwan, e viene ricollegato automaticamente se cade. Un tunnel senza Child SA abilitate non viene caricato (non trasporterebbe traffico).
- L'avvio negozia subito la fase 1 e tutte le Child SA abilitate (dalla 2.53.0; prima le Child SA salivano col primo pacchetto o entro circa un minuto).
- "Nessuna proposta in comune" (NO_PROPOSAL_CHOSEN) significa algoritmi diversi dall'altro lato, **oppure tunnel non attivo sull'altro lato**: un peer che non ha quella connessione caricata risponde così.
- La stessa LAN remota dichiarata anche in un'altra VPN (WireGuard, OpenVPN) viene accettata senza avvisi, ma il traffico passa da IPsec: vedi [VPN con LAN remote sovrapposte](vpn-lan-sovrapposte.md).

#### Post-quantum (ML-KEM)

Con IKEv2 si può aggiungere allo scambio di chiavi un ML-KEM (campo "ML-KEM" accanto al gruppo DH, e in fase 2 accanto al PFS): la proposta diventa ad esempio `aes256-sha256-x25519-ke1_mlkem768`. Lo scambio è ibrido (X25519 + ML-KEM-768, RFC 9370): resta sicuro se anche uno solo dei due regge. Va configurato uguale **su entrambi i lati** e l'altro apparato deve supportare RFC 9370 con ML-KEM (strongSwan 6 sì; per altri vendor verificare la versione). Per la fase 2 vale solo con il PFS attivo e si applica dal primo rekey (la prima Child SA nasce con l'autenticazione, senza uno scambio proprio). Senza ML-KEM i default restano quelli di sempre.

#### Firewall (sezione "Firewall" nel dettaglio tunnel)

Il firewall IPsec controlla il traffico all'interno di ciascun tunnel, separando le regole per direzione. A differenza di WireGuard e OpenVPN (dove si ragiona per client/gruppo), qui si lavora per **Child SA** (fase 2 del tunnel, che corrisponde a una coppia di subnet locali/remote).

Se il tunnel ha più Child SA, appaiono tab separati con l'etichetta `rete-locale → rete-remota`.

**Per ogni Child SA esistono due sezioni indipendenti:**

- **Regole Outbound** (locale → remoto): traffico che parte dalla rete locale verso la rete remota
- **Regole Inbound** (remoto → locale): traffico che arriva dalla rete remota verso la rete locale

Ciascuna sezione ha la propria **policy predefinita** (ACCEPT o DROP) indipendente dall'altra.

**Campi della regola:**

| Campo | Opzioni | Note |
|-------|---------|------|
| **Direzione** | Outbound / Inbound / Entrambe | In quale direzione applicare la regola |
| **Azione** | ACCEPT / DROP | Permetti o blocca |
| **Protocollo** | Tutti / TCP / UDP / ICMP | — |
| **Porta** | Es. `80` oppure `8000-8100` | Solo per TCP/UDP; range con trattino |
| **Sorgente** | CIDR (es. `192.168.1.0/24`) | Lasciare vuoto per usare la subnet del tunnel |
| **Destinazione** | CIDR (es. `10.0.0.0/24`) | Lasciare vuoto per usare la subnet del tunnel |
| **Descrizione** | Testo libero | Nota interna |

Le regole sono riordinabili con drag-and-drop: vengono valutate dall'alto verso il basso e vince la prima che fa match.

**Esempio pratico:** bloccare l'accesso SSH (porta 22) dalla rete remota verso la rete locale, permettendo tutto il resto:

1. Policy Inbound → **ACCEPT**
2. Regola: Direzione `Inbound`, Azione `DROP`, Protocollo `TCP`, Porta `22`
3. Posizionare la regola DROP sopra qualsiasi regola ACCEPT più generica

---

### 6.6 Reverse Proxy

Il modulo Reverse Proxy gestisce un server nginx come proxy inverso per esporre servizi interni su internet (o sulla rete locale) con supporto a SSL/TLS automatico (Let's Encrypt), autenticazione HTTP e controllo accessi per IP.

> **Prerequisito:** il modulo occupa le porte **80** e **443** del sistema. Se un altro servizio (o regola DNAT) le usa già, l'attivazione viene bloccata e viene mostrato un avviso con i dettagli del conflitto.

#### Concetti base

| Termine | Descrizione |
|---------|-------------|
| **Proxy Host** | Regola di proxy: uno o più domini sorgente → un backend |
| **Backend** | Servizio interno a cui il traffico viene inoltrato (IP:porta) |
| **Lista di Accesso** | Policy riutilizzabile di autenticazione e/o regole IP |
| **Certificato** | Certificato TLS Let's Encrypt associato a un Proxy Host |

L'interfaccia è divisa in tre tab: **Proxy Hosts**, **Liste di Accesso**, **Certificati SSL/TLS**.

#### Stato del servizio

In cima alla pagina è visibile un badge con lo stato nginx (**Attivo** / **Inattivo**). Se il modulo è stato bloccato a causa di un conflitto su porta 80/443, appare un banner arancione con la spiegazione.

---

#### Proxy Hosts

##### Creare un Proxy Host

1. Premere **Nuovo Host**.
2. Nel tab **Dettagli**:
   - **Domini sorgente**: uno o più nomi di dominio (es. `app.esempio.com`). Inserire e premere Invio o virgola per aggiungerne più di uno.
   - **Schema**: `http` o `https` (protocollo verso il backend).
   - **Host/IP backend**: indirizzo del servizio interno.
   - **Porta backend**: porta del servizio interno (1–65535).
   - **Lista di Accesso**: selezionare una lista preconfigurata oppure lasciare "Pubblica".
   - **HTTP/2**: abilita HTTP/2 sul listener HTTPS.
   - **Blocca exploit**: blocca percorsi pericolosi (`../, .git, .env, /wp-admin, /xmlrpc.php`).
   - **WebSocket**: aggiunge gli header necessari per connessioni WebSocket.
   - **Cache**: abilita il bypass della cache Nginx.
3. Nel tab **SSL**:
   - Se non esiste ancora un certificato, premere **Richiedi certificato Let's Encrypt** per ottenerne uno automaticamente.
   - Dopo l'emissione è possibile abilitare **Forza HTTPS** (redirect automatico da HTTP).
4. Nel tab **Avanzate**: inserire configurazione nginx personalizzata (direttive aggiunte nel blocco `server`, dopo `location /`). Sono ammesse solo: intestazioni (`add_header`, `proxy_set_header`, `proxy_hide_header`…), timeout e buffer, `client_max_body_size`, `gzip*`, `expires`, `sub_filter*`, blocchi `location` e `if`, `set`, `rewrite` ed `error_page` verso percorsi di questo host (`/...`, `@nome`). Tutto il resto viene rifiutato, come le parentesi che chiuderebbero il blocco. Un host con una configurazione non più ammessa resta online senza di essa e mostra *Config. personalizzata sospesa* finché non la si corregge. Se nginx rifiuta la configurazione (direttiva sconosciuta, upstream il cui nome non si risolve) la modifica non viene salvata e l'errore indica file e riga.
5. Premere **Salva**.

##### Gestire i Proxy Host

| Azione | Descrizione |
|--------|-------------|
| **Modifica** (matita) | Apre il form di modifica |
| **Abilita / Disabilita** | Attiva o rimuove il vhost da nginx senza eliminarlo |
| **Richiedi / Rinnova cert** | Emette o rinnova il certificato Let's Encrypt |
| **Revoca cert** | Revoca il certificato e lo rimuove dall'host |
| **Elimina** | Rimuove host e vhost nginx (il certificato viene revocato se presente) |

La colonna **TLS** mostra se il certificato è valido, in scadenza (< 30 giorni) o assente. La colonna **Accesso** mostra il nome della lista di accesso o "Pubblica".

---

#### Liste di Accesso

Le liste di accesso sono policy riutilizzabili che combinano autenticazione HTTP Basic e regole IP allow/deny. Possono essere assegnate a uno o più Proxy Host.

##### Creare una Lista di Accesso

1. Premere **Nuova Lista**.
2. Nel tab **Dettagli**:
   - **Nome**: identificatore della lista.
   - **Satisfy Any**: se attivo, basta soddisfare autenticazione *oppure* regola IP (nginx `satisfy any`); se disattivo, devono essere soddisfatte entrambe.
   - **Passa auth al backend**: se attivo, l'header `Authorization` viene inoltrato al servizio interno.
3. Nel tab **Autorizzazioni**: aggiungere coppie username/password per l'autenticazione HTTP Basic. Alla modifica, lasciare la password vuota per mantenerla invariata.
4. Nel tab **Regole**: aggiungere regole IP.

| Campo | Opzioni | Esempio |
|-------|---------|---------|
| **Azione** | `allow` / `deny` | `allow` |
| **Indirizzo** | IP singolo o CIDR | `192.168.1.0/24` |
| **Ordine** | Numero intero | `1` |

> Se esistono regole IP, nginx aggiunge automaticamente `deny all` in fondo. Mettere prima le regole `allow` specifiche, poi eventuali `deny`.

5. Premere **Salva**.

Una lista può essere eliminata anche se è assegnata a degli host — verrà automaticamente dissociata.

---

#### Certificati SSL/TLS

Il tab **Certificati** mostra tutti i certificati emessi con:
- Domini coperti
- Provider (`Let's Encrypt` o `Custom`)
- Data di emissione e scadenza
- Stato: **Valido** / **In scadenza** (< 30 giorni) / **Scaduto**

Azioni disponibili: **Rinnova** (rilancia certbot) e **Revoca**.

> Il rinnovo automatico è gestito da certbot tramite un hook installato in `/etc/letsencrypt/renewal-hooks/deploy/`. Non è necessario rinnovare manualmente se il dominio è raggiungibile dall'esterno sulla porta 80.

---

#### Log

Il tab **Log** (permesso `reverseproxy.logs`) mostra i log di accesso e di errore, filtrabili per virtualhost:

- **Virtual host**: ogni proxy host ha i propri file di log. La voce *Reverse proxy — generale* contiene le richieste che non corrispondono a nessun host (domini sconosciuti, accesso diretto via IP, catch-all ACME) e gli errori dell'istanza nginx.
- **File**: il file corrente o uno degli archivi ruotati da logrotate (`.1`, `.2.gz`, …, conservati 14 giorni).
- **Filtri**: ricerca testuale, codice di risposta (2xx/3xx/4xx/5xx, solo log di accesso) e numero di righe (fino a 2000, dalla più recente).
- **Aggiornamento automatico** ogni 10 secondi sul file corrente.

---

#### Come funziona internamente

- Il reverse proxy gira su un'**istanza nginx dedicata** (`nginx-revproxy.service`), separata dall'nginx che serve la dashboard MADMIN sulla porta 7443: un errore nella configurazione di un proxy host non può togliere l'accesso alla dashboard.
- La configurazione dell'istanza è in `/etc/nginx-revproxy/`: `nginx.conf`, un file `sites/madmin-proxy-{id}.conf` per ogni Proxy Host abilitato e il vhost catch-all `sites/madmin-acme.conf`, che serve le challenge ACME HTTP-01 su porta 80 per tutti i domini, anche prima che il certificato esista.
- Le liste di accesso generano file htpasswd in `/etc/nginx-revproxy/htpasswd/` (cartella `0750 root:www-data`: solo i worker di nginx leggono gli hash) e snippet di configurazione in `/etc/nginx-revproxy/snippets/`.
- Tutti questi file li scrive madmind (2.25.0) dai valori del database, ricontrollati: un nome, un utente o una regola non validi restano fuori e vengono registrati nel log; un host la cui lista di accesso non è utilizzabile non viene servito (mai senza la protezione assegnata). Un host con certificato i cui file mancano (`/etc/letsencrypt/live/madmin-{id}/`) viene servito solo in HTTP finché il certificato non c'è.
- I log sono in `/var/log/nginx-revproxy/` (`madmin-proxy-{id}.access.log` / `.error.log` per host, `access.log` / `error.log` generali), ruotati da `/etc/logrotate.d/nginx-revproxy`.
- Prima di salvare una modifica a un host la configurazione viene verificata con `nginx -t` su una copia; dopo ogni modifica madmind riscrive solo i file cambiati e ricarica l'istanza (`systemctl reload nginx-revproxy`); se nginx non accetta i nuovi file vengono rimessi i precedenti. madmind conserva l'ultima configurazione e la riapplica al proprio avvio: l'istanza riparte al boot anche senza il backend.
- Installazioni precedenti, con i vhost nell'nginx di sistema, vengono migrate automaticamente all'avvio.

---

## 7. Crontab (Attività Pianificate)

Permette di pianificare l'esecuzione automatica di script a intervalli regolari. Gli script girano come root: solo un superuser può creare o modificare un'attività, `cron.view` permette di vederle.

Si possono pianificare solo gli script già presenti in `/opt/madmin/cron-scripts`. Si aggiungono via SSH, non dal portale: devono essere eseguibili, di proprietà di root e modificabili solo da root.

### Aggiungere un'Attività

1. Premere **Nuovo Job**.
2. Definire la **pianificazione** con una delle due modalità:
   - **Preset**: selezionare dall'elenco (ogni minuto, ogni ora, ogni giorno a mezzanotte, settimanale, mensile, ecc.)
   - **Personalizzato**: compilare i 5 campi cron:
     ```
     Minuto  Ora  Giorno  Mese  GiornoSettimana
     *       *    *       *     *
     ```
     Il simbolo `*` significa "sempre". Esempi:
     - `0 2 * * *` → ogni giorno alle 02:00
     - `*/15 * * * *` → ogni 15 minuti
     - `0 0 1 * *` → il primo di ogni mese a mezzanotte
3. Scegliere lo **Script** (l'icona a occhio ne mostra il contenuto) e, se servono, gli **Argomenti** separati da spazio.
4. Salvare. L'attività si abilita e si disabilita dall'elenco.

La pianificazione viene mostrata in forma leggibile (es. "Ogni giorno alle 02:00") nell'elenco.

---

## 8. Log e Audit

La sezione Log fornisce due viste complementari per monitorare le attività sul sistema.

### Log di Audit

Registra tutte le operazioni effettuate tramite il portale (chi ha fatto cosa e quando).

**Filtri disponibili:**
- **Categoria**: Solo scritture (creazione/modifica/eliminazione), Tutte le operazioni, Solo letture
- **Utente**: filtrare per specifico utente
- **Ricerca**: parola chiave nel percorso API
- **Periodo**: data di inizio e fine

**Colonne:**
- Timestamp
- Utente
- Operazione (metodo HTTP + percorso)
- Codice risposta (verde = successo, rosso = errore)
- Durata in millisecondi
- IP del client

Premere su una riga per visualizzare il **payload** della richiesta (dati inviati) o i dettagli dell'errore se presente.

**Esporta CSV**: scarica i log filtrati in formato foglio di calcolo.

---

### Log di Sistema

Mostra i log del servizio MADMIN in tempo reale (equivalente a `journalctl`).

**Opzioni:**
- **Righe**: quante righe mostrare (100 / 200 / 500 / 1000)
- **Filtro**: cerca testo specifico nei log
- **Nascondi AUDIT**: nasconde le righe di audit per vedere solo eventi di sistema

**Colori:**
- Rosso: errori critici
- Arancione: avvisi
- Ciano: log di audit
- Grigio scuro: log di accesso HTTP

---

## 9. Impostazioni

Configurazioni globali del portale. Alcune richiedono il permesso `settings.manage`.

### Personalizzazione

- **Nome azienda**: testo mostrato nel menu e nell'intestazione (predefinito: MADMIN)
- **Colore primario**: colore dell'interfaccia (picker cromatico), propagato via variabile CSS
- **Tema**: chiaro o scuro (Dark Mode)

### Backup

- **Esporta backup**: scarica un archivio con la configurazione del sistema (utenti, firewall, impostazioni, dati e file dei moduli)
- **Importa backup**: ripristina una configurazione da un archivio precedente, con anteprima di cosa verrà importato. Serve anche per passare da MADMIN 1.x a MADMIN 2 (nuova macchina, poi importazione). Per gli aggiornamenti successivi vedi [Aggiornamenti](#manager-assistenza-e-backup). Se è impostata una passphrase, un archivio non cifrato viene rifiutato
- **Backup pianificati**: backup automatici giornalieri o settimanali, conservati in locale e caricati su un server remoto **SFTP** o **FTPS**, con retention in giorni
- **Passphrase di cifratura archivi**: se impostata (minimo 12 caratteri) gli archivi vengono cifrati; senza passphrase non si ripristinano, va conservata fuori dalla macchina
- **Chiave del server SFTP**: registrata alla prima connessione; se il server ne presenta una diversa la connessione viene rifiutata

Le password (SMTP, server remoto) e i segreti 2FA sono legati alla chiave dell'installazione: importando un archivio su una nuova installazione vanno reinseriti e il 2FA va riconfigurato.

Le chiavi delle VPN (chiavi WireGuard, PSK IPsec, chiavi e password dei profili OpenVPN importati) sono conservate cifrate con una chiave che ha solo il servizio madmind della macchina. Un archivio cifrato con la passphrase contiene anche quella chiave: ripristinato su un'altra installazione, le VPN ripartono come prima. Un archivio senza passphrase si ripristina con le VPN solo sulla stessa macchina: altrove le chiavi non sono leggibili, l'importazione lo segnala e le VPN interessate vanno riconfigurate (nuove chiavi, PSK, profili).

### Sicurezza

- **2FA obbligatoria globalmente**: se attivo, tutti gli utenti devono configurare il 2FA
- **Durata token**: minuti di validità della sessione (predefinito: 720 = 12h)
- **Porta di gestione**: la porta HTTPS del pannello. Al cambio, MADMIN mostra le regole firewall INPUT che aprono la porta attuale, le copia per la nuova porta prima di spostare il pannello e chiede cosa fare delle vecchie (disattivarle o lasciarle). Richiede anche il permesso `firewall.manage`

### Audit

- **Retention log**: quanti giorni conservare i log di audit (i log più vecchi vengono eliminati automaticamente)

### Syslog esterno

Inoltra l'audit log a un server syslog (RFC 5424) via UDP, TCP o TLS: host, porta, facility, nome applicazione, quali eventi inoltrare (tutti, solo errori) e se includere le letture. Con TLS si può indicare il certificato CA e la verifica del server. **Invia test** manda un messaggio di prova. Modificare la destinazione richiede i permessi `settings.manage` e `logs.view`.

### Gestione sistema

Richiede il permesso `services.manage`.

- **Reload MADMIN** (giallo): riavvia solo il servizio MADMIN, in pochi secondi. Serve dopo l'attivazione o la disattivazione di un modulo; il traffico non si ferma.
- **Riavvia firewall** (rosso, nella freccia accanto a Reload MADMIN): riavvia l'intera macchina. Va confermato con la password, e con il codice 2FA se attivo. Traffico, VPN e pannello si fermano per qualche minuto. Se è installato un kernel più recente parte in prova: senza manager MADMIN lo conferma da solo quando la macchina è tornata in salute (servizi attivi, interfacce di rete fisiche di nuovo su) per 5 minuti; altrimenti dopo 15 minuti la macchina si riavvia con il kernel precedente.

Gli aggiornamenti di sicurezza del sistema (kernel compreso) si installano ogni notte e il riavvio non è mai automatico. Quando un aggiornamento richiede il riavvio, ogni pagina mostra il banner **Riavvio necessario** con il motivo e, a chi ha il permesso, il pulsante **Riavvia firewall**. **Più tardi** lo nasconde fino al prossimo accesso.

---

### Manager: assistenza e backup

Se l'istanza è collegata a un MADMIN Manager, in **Impostazioni** (solo superuser) la scheda **Manager**, sopra Gestione sistema, mostra il collegamento e l'assistenza; i backup conservati dal manager sono nella scheda **Backup**, come gli altri archivi.

**Assistenza.** Gli operatori del manager non entrano senza il tuo consenso:

- **Consenti assistenza**: scegli pannello (un superuser temporaneo), shell root via SSH o entrambi, per quanto (da 1 a 24 ore) e, se vuoi, il motivo: l'operatore lo vede e non deve indicarlo di nuovo. Si conferma con la password, e con il codice 2FA se attivo. Gli accessi aperti dall'operatore finiscono al più tardi con il consenso.
- Quando un operatore chiede assistenza, su ogni pagina compare un avviso con il suo nome e il motivo: **Consenti** apre la stessa finestra, con il motivo dell'operatore già scritto; **Rifiuta** lo comunica al manager.
- Finché il consenso è attivo un avviso rosso dice fino a quando: **Revoca** chiude subito gli accessi aperti, senza chiedere la password.
- **Sempre consentita** (pannello e/o SSH): gli operatori entrano senza chiedere, finché non la disattivi. Ogni accesso resta registrato negli eventi.

**Condivisione.** Decidi tu cosa vede il manager:

- **Gestita**: il manager vede e gestisce l'istanza (inventario, statistiche, backup, aggiornamenti; l'assistenza sempre col tuo consenso).
- **Solo presenza**: il manager vede solo nome, versione e indirizzo, con un report ogni 15 minuti, e installa le licenze dei moduli. Niente assistenza, backup sul manager, inventario o comandi. Passando a solo presenza il consenso e gli accessi aperti finiscono subito; tornare a Gestita chiede la password.

**Scollegare l'istanza.** **Scollega dal manager…** (password e 2FA) offre due scelte:

- **Mantieni gli aggiornamenti di sicurezza**: l'istanza lascia il manager, che resta solo il repository da cui scaricare le release. Il manager non riceve più nulla dall'istanza. Dalla scheda si può poi **Rimuovere il repository**.
- **Isola completamente**: nessun legame con il manager (istanza indipendente); gli aggiornamenti si installano a mano.

Scollegando dal pannello, la CA SSH del manager resta installata finché non la toglie root: vedi [Assistenza SSH del manager](assistenza-ssh-manager.md).

Con licenze attive dal manager lo scollegamento è rifiutato: i moduli con licenza non si caricherebbero più; vanno revocate prima dal manager. Dalla shell di root: `python -m core.manager unenroll [--keep-repo] [--force]`, `python -m core.manager repo-forget`. Se una licenza non viene rinnovata dal manager, un avviso compare 7 giorni prima della scadenza.

**Backup sul manager.** Il manager conserva i backup della configurazione ma non li ripristina: lo fai da Impostazioni → Backup → Backup sul manager con **Ripristina** (password e 2FA; la configurazione attuale viene sostituita e MADMIN si riavvia). Dalla shell di root: `python -m core.manager backups` e `python -m core.manager restore --latest` (dalla directory `backend` con il venv). Una reinstallazione con il token del manager può ripristinare subito l'ultimo backup: `setup-madmin.sh ... --manager-token-file <file> --manager-restore latest`.

**Aggiornamenti.** La scheda mostra la sezione **Aggiornamenti**; con un manager (o con il repository tenuto dopo lo scollegamento): versione installata, data di fine supporto (avviso 30 giorni prima), release più recenti con livello di sicurezza e vulnerabilità corrette, validità dell'indice delle release. L'indice è firmato con le chiavi di release e l'istanza lo verifica con le proprie: il manager non può farle installare una release che l'indice non elenca, una ritirata o una più vecchia. **Controlla ora** lo scarica subito (altrimenti ogni 6 ore). Le istanze di prova ricevono anche le release *candidate* solo se installate con `setup-madmin.sh --channel candidate` (file `/etc/madmin/channel`, di root).

**Aggiornamenti automatici.** Con un repository (manager, o quello tenuto dopo lo scollegamento) le release di sicurezza si installano da sole di notte, all'ora degli aggiornamenti automatici del sistema operativo (03:00 se non impostata), nel turno dell'istanza: la sezione dice quale release e quando, e il giorno prima compare un avviso su ogni pagina. Alla fine del supporto della versione installata, dopo 14 giorni di tolleranza, si installa la release più recente; **Rinvia di 14 giorni** sposta questo aggiornamento una sola volta. Durante l'aggiornamento MADMIN si riavvia; se non riparte correttamente l'updater torna da solo alla versione precedente e quella release non viene riprovata.

**Istanza indipendente: repository delle release.** Un'istanza non collegata a un manager non riceve aggiornamenti da sola. In Impostazioni → Manager → **Scegli repository** si indica un repository pubblico delle release (indirizzo `https://`, per un MADMIN Manager `https://<manager>:8443/repo`; la CA del server è facoltativa) e cosa fare: **Nessun controllo** (si controlla e si installa da qui), **Solo avviso** (un avviso su ogni pagina quando esce una release di sicurezza) o **Sicurezza automatica** (le release di sicurezza si installano da sole di notte). La fine del supporto non è mai obbligatoria: compare solo l'avviso. Prima di salvare MADMIN scarica l'indice e ne verifica la firma con le chiavi installate; il repository non può far installare release non firmate. Il repository vede l'indirizzo dell'istanza a ogni controllo; quello in uso è indicato in Impostazioni → Manager. Servono password e, se attivo, codice 2FA, anche per rimuoverlo. Collegando l'istanza a un manager il repository personalizzato viene tolto.

**Installare a mano.** **Installa** accanto a una release più recente la scarica dal repository e la installa subito (password e, se attivo, codice 2FA). **Carica .release** installa un file di release firmato, anche senza manager: firma, versione e sistema operativo vengono controllati prima dell'installazione; non si può tornare a una versione precedente.

## 10. Configurazioni Comuni

Esempi tipici con il firewall del portale. Negli esempi `eth0` è la WAN e `eth1` la LAN.

---

### 10.1 Navigazione Internet della LAN

**Scenario:** i dispositivi della rete `192.168.1.0/24` su `eth1` devono uscire su Internet con l'IP pubblico della macchina.

**Dove:** vista **Standard** → **Nuova regola**

| Campo | Valore |
|-------|--------|
| Interfaccia di ingresso | `eth1` |
| Interfaccia di uscita | `eth0` |
| Sorgente | `192.168.1.0/24` (o vuoto) |
| Azione | Consenti |
| NAT | attivo (si attiva da solo scegliendo la WAN) |
| IP di uscita | IP dell'interfaccia di uscita |

Con l'IP dell'interfaccia il NAT segue automaticamente un eventuale cambio di IP pubblico (MASQUERADE).

---

### 10.2 Port forwarding verso un server interno

**Scenario:** le connessioni sull'IP pubblico alla porta 8080 devono arrivare al server interno `192.168.1.10` sulla porta 80.

**Dove:** vista **Standard** → **Port Forwarding** → **Nuovo port forward**

| Campo | Valore |
|-------|--------|
| Interfaccia di ingresso | `eth0` |
| Protocollo | TCP |
| Porta esterna | `8080` |
| IP interno | `192.168.1.10` |
| Porta interna | `80` |

Il traffico inoltrato viene consentito automaticamente. Attivare **NAT hairpin** se anche i client LAN devono usare l'IP pubblico. Se compare il badge *Bloccato da #n*, una regola *Nega* lo blocca.

---

### 10.3 Uscire con un IP pubblico specifico

**Scenario A:** il server `192.168.1.50` deve uscire su Internet con l'IP secondario `1.2.3.4` invece di quello principale.

1. Aggiungere `1.2.3.4` all'interfaccia `eth0` dalla sezione [Interfacce di Rete](#5-interfacce-di-rete).
2. Vista **Standard** → **Nuova regola**, **sopra** la regola generica di navigazione:

| Campo | Valore |
|-------|--------|
| Interfaccia di ingresso / uscita | `eth1` → `eth0` |
| Sorgente | `192.168.1.50` |
| Azione | Consenti |
| NAT | attivo |
| IP di uscita | `1.2.3.4` |

Ogni connessione esce con il NAT della prima regola che la consente: se la regola generica fosse più in alto, questa riceverebbe il badge *Mai raggiunta*.

**Scenario B:** una subnet deve uscire con un blocco di IP pubblici. Creare un **IP Pool** in **Oggetti** e sceglierlo come *IP di uscita* della regola.

---

### 10.4 Bloccare un IP o una rete

**Traffico che attraversa la macchina** (es. impedire a `192.168.1.66` di uscire): vista **Standard**, regola con sorgente `192.168.1.66`, azione **Nega**, posizionata **sopra** le regole che la consentirebbero. Dopo il salvataggio MADMIN propone di chiudere le connessioni già aperte.

**Traffico verso la macchina stessa** (es. bloccare `1.2.3.4` in ingresso): vista **Avanzata** → Filter → INPUT, regola con sorgente `1.2.3.4` e azione `DROP`, sopra le regole ACCEPT.

---

### 10.5 Aprire un servizio della macchina

**Scenario:** consentire SSH dalla WAN verso la macchina. L'installazione sposta SSH sulla porta **22123** (la 22 resta libera per un port forwarding verso un server interno) e il firewall di default non la apre: senza questa regola SSH risponde solo alle sessioni già aperte.

**Dove:** vista **Avanzata** → Filter → INPUT

| Campo | Valore |
|-------|--------|
| Protocollo | `tcp` |
| Porta | `22123` |
| Interfaccia In | `eth0` |
| Azione | `ACCEPT` |

La regola deve stare **sopra** eventuali regole DROP che bloccano lo stesso traffico (altrimenti riceve il badge *Mai raggiunta*); il blocco di tutto il resto è implicito, in fondo alla catena. La modifica va poi confermata dal banner. Le connessioni già stabilite sono accettate automaticamente: non serve una regola ESTABLISHED. Le porte dei moduli VPN vengono aperte dai moduli stessi.

---

*MADMIN 2, per Ubuntu 26.04. Altri documenti: [indice](README.md).*
