# Mac Internet Recovery Cache

Server HTTP locale e strumenti diagnostici per Internet Recovery dei Mac Intel, con **Internet via Ethernet e Wi-Fi dedicato al Mac**.

Il progetto nasce da un tentativo di recupero di un **MacBook Air A2179 del 2020, Intel con T2 (MacBookAir9,1)**, usando un ThinkPad con CachyOS e scheda MediaTek MT7921. Il Mac aveva mostrato errori 2003F/2004F e download interrotti. Un tentativo ha completato l’invio di **888.615.275 byte, 85 blocchi, in circa 26 minuti e 51 secondi**, raggiungendo sul Mac la scelta della lingua e le schermate iniziali di Recovery.

**Stato aggiornato: il recupero completo non è confermato.** Nella schermata successiva il Mac richiedeva una connessione Wi-Fi, senza reti selezionabili secondo quanto riferito dall’utilizzatore; dopo il riavvio è tornato a Internet Recovery. Il trasferimento completo e l’avvio di Recovery sono un risultato parziale, non una conferma di attivazione o reinstallazione di macOS. Il problema successivo del Wi-Fi è ancora in diagnosi. La prima descrizione del progetto indicava erroneamente un recupero concluso.

È una configurazione sperimentale verificata su quel caso, non un ripristino DFU e non un emulatore del chip T2. La versione pubblicata rende configurabili i percorsi della copia locale che ha completato il download. Non contiene immagini Apple, account, numeri di serie o catture della sessione originale.

## Come funziona

```text
Apple / Internet ← router ← Ethernet del ThinkPad
                                 │
                       server HTTP locale
                                 │
                      hotspot Wi-Fi Mac-Recovery
                                 │
                              MacBook
```

Il Mac contatta normalmente `osrecovery.apple.com` per ottenere i metadati. Il DNS dell’hotspot indirizza **soltanto `oscdn.apple.com`** al server locale, che serve i file originali `BaseSystem.chunklist` e `BaseSystem.dmg` già presenti sul disco. Percorso, immagine e chunklist devono corrispondere a quelli richiesti dal Mac.

Il server gestisce richieste HTTP Range multiple e risponde con `206 multipart/byteranges`, compresa la ripresa con intervalli non contigui. Il limite configurato è 36 Mbps; la velocità effettiva dipende dal ricevitore e dalla rete. Le pause non causano un arresto automatico del server. Dopo un reset TCP del Mac serve una nuova richiesta del Mac: il server non può forzare la prosecuzione di una connessione terminata.

## Requisiti

- Linux con NetworkManager, `sudo`, Python **3.11 o successivo** e Fish.
- Comandi `nmcli`, `ip`, `ss`, `iw`, `tcpdump`, `dig`, `ethtool`, `journalctl`, `sysctl`, `curl`. `systemd-inhibit` viene usato quando disponibile.
- Ethernet collegata al router e una scheda Wi-Fi capace di creare un hotspot con interfaccia virtuale. L’interfaccia client prevista è `wlan0`, quella hotspot `ap0`.
- Almeno 4 GiB liberi nella cartella del progetto per i log e la cattura.
- Una copia integra dell’immagine Recovery richiesta dal proprio Mac e della relativa chunklist firmata. **Non sono incluse nel repository.**

Per ottenere e verificare immagini Apple esiste lo strumento esterno [macrecovery di OpenCorePkg](https://github.com/acidanthera/OpenCorePkg/tree/master/Utilities/macrecovery). Seguire le sue istruzioni usando i parametri del proprio modello. Una verifica della dimensione non sostituisce la verifica della firma della chunklist e degli hash di tutti i blocchi.

## Preparazione

### 1. Configurazione e immagini

```fish
git clone https://github.com/theinizializer/mac-internet-recovery-cache.git
cd mac-internet-recovery-cache
cp config.example.toml config.toml
```

Modifica `config.toml` e colloca entrambi i file in `content_root/image_relative_dir`. La struttura sotto `content_root` deve riprodurre il percorso HTTP richiesto dal Mac. Imposta anche le dimensioni esatte dei due file. I valori di esempio corrispondono al prodotto Apple `093-10615` della prova che ha completato il download: non presumere che vadano bene per un altro Mac o per una diversa versione di Recovery.

La porta locale prevista è `10.42.0.1:80`; il profilo e la sottorete sono intenzionalmente fissi in questa versione. Per un uso diverso occorre adattare la configurazione di rete e il codice che la verifica.

### 2. Profilo hotspot

Se il profilo `Mac-Recovery` non esiste, crealo una volta. I comandi seguenti sono per **Fish**:

```fish
sudo nmcli connection add type wifi ifname ap0 con-name Mac-Recovery ssid Mac-Recovery
sudo nmcli connection modify Mac-Recovery \
    connection.autoconnect no \
    802-11-wireless.mode ap \
    802-11-wireless.band a \
    802-11-wireless.channel 36 \
    802-11-wireless-security.key-mgmt wpa-psk \
    ipv4.method shared ipv4.addresses 10.42.0.1/24 \
    ipv6.method disabled
read --silent --prompt-str 'Password per Mac-Recovery (almeno 8 caratteri): ' recovery_wifi_password
sudo nmcli connection modify Mac-Recovery 802-11-wireless-security.psk "$recovery_wifi_password"
set --erase recovery_wifi_password
```

Il comando di avvio crea `ap0` se manca. Per sospendere le scansioni rilascia temporaneamente a NetworkManager la gestione della sola interfaccia client `wlan0` e la porta nello stato down; la radio resta disponibile per `ap0`. Se il driver non supporta questa configurazione, la prova non può essere considerata validata su quell’hardware.

### 3. DNS della rete condivisa

Crea `/etc/NetworkManager/dnsmasq-shared.d/apple-recovery.conf` con questa sola riga:

```text
address=/oscdn.apple.com/10.42.0.1
```

Non reindirizzare `osrecovery.apple.com`: il Mac deve poter contattare Apple. La configurazione sarà letta alla prossima attivazione dell’hotspot; non riavviare la rete durante un download.

### 4. Firewall UFW, se attivo

Sostituisci `enp1s0` con la tua interfaccia Ethernet. Queste regole permettono DHCP, DNS e HTTP sull’hotspot, e l’inoltro della sua sottorete verso Ethernet:

```fish
sudo ufw allow in on ap0 proto udp to any port 67
sudo ufw allow in on ap0 proto udp to 10.42.0.1 port 53
sudo ufw allow in on ap0 proto tcp to 10.42.0.1 port 53
sudo ufw allow in on ap0 proto tcp to 10.42.0.1 port 80
sudo ufw route allow in on ap0 out on enp1s0 from 10.42.0.0/24 to any comment 'Mac Recovery Ethernet'
```

**L’ultima regola è necessaria anche se il ThinkPad naviga normalmente.** Nel caso analizzato UFW autorizzava la vecchia uscita USB del telefono, ma bloccava quella Ethernet: il Mac riceveva indirizzo e DNS, poi i SYN verso Apple venivano scartati e compariva 2003F senza richieste al server locale.

Lo script non cambia le regole del firewall. Se UFW è abilitato, richiede la regola esplicita mostrata sopra e ne controlla anche la presenza nel firewall attivo quando parte come root. Non è un verificatore generale di tutte le possibili policy iptables/nftables: altri firewall o catene possono ancora interferire.

## Avvio della prova

Collega prima il ThinkPad a Internet tramite Ethernet. Esegui:

```fish
fish avvia-prova-recovery-ethernet.fish --check
fish avvia-prova-recovery-ethernet.fish
```

Per un’interfaccia Ethernet diversa:

```fish
fish avvia-prova-recovery-ethernet.fish --uplink eno1
```

Aspetta **`PRONTO`**, poi collega il Mac alla rete `Mac-Recovery` durante Internet Recovery. Il terminale del server deve restare aperto. Il comando usa `sudo` per creare l’interfaccia, catturare i pacchetti e aprire la porta 80.

In un secondo terminale, senza root, puoi vedere l’avanzamento:

```fish
python3 progresso-recovery.py
```

- L’indicatore stima il progresso dai byte confermati dal TCP del Mac. Include un piccolo overhead HTTP e **non misura la verifica crittografica o l’avvio di Recovery**.
- `PAUSA TCP` significa che le conferme non avanzano da almeno 15 secondi; il server continua ad attendere.
- L’accesso ad Apple via Ethernet viene controllato periodicamente. Se cade, viene segnalato e il server locale continua; il client Wi-Fi resta sospeso.
- Eventuali nuove scansioni Wi-Fi vengono registrate e segnalate.
- `Ctrl+C` nel monitor chiude solo il monitor. Nel terminale della prova ferma i processi creati e ripristina le impostazioni Wi-Fi precedenti. Il ripristino non può eseguirsi dopo SIGKILL o perdita di alimentazione; lo stato precedente è salvato in `work/recovery-network-*.json`.

## Diagnostica e limiti

Ogni prova salva `server.log`, `status.jsonl`, `telemetry.jsonl`, eventi Wi-Fi, log kernel/NetworkManager e `packets.pcap` in `work/recovery-probes/`. Le catture possono contenere cookie temporanei e identificativi del Mac: mantienile locali. La cartella `work/` e i file immagine sono esclusi da Git.

`client-recovery.py` può analizzare le richieste della propria cattura e verificare trasferimenti HTTP. Per i test `local` e `apple` configura il percorso del verificatore OpenCorePkg in `config.toml`:

```fish
python3 client-recovery.py inspect --capture /percorso/packets.pcap
python3 client-recovery.py local --capture /percorso/packets.pcap
python3 client-recovery.py apple --capture /percorso/packets.pcap --full-image
```

Il client Apple usa l’identità del modello presente nella cattura e una sessione nuova; non crea account e non stampa i cookie. La cattura deve essere Ethernet PCAP little endian e contenere lo scambio iniziale entro i primi 500 pacchetti. Una VM o un client Linux non riproducono il firmware, il chip T2 o il Wi-Fi del Mac reale.

L’arresto precedente all’85% non è stato attribuito con certezza a una sola causa. La prova che ha completato il download ha usato una connessione Internet stabile, la sospensione delle scansioni e la regola di inoltro corretta. Un successo con queste condizioni non dimostra quale fattore causasse ogni errore precedente.

## Test

I test non richiedono Apple, immagini reali o privilegi root. Usano una piccola immagine sintetica, socket loopback e comandi di rete simulati:

```fish
python3 -m unittest discover -s tests -v
```

Coprono risposte HTTP complete e a intervalli, framing multipart, riprese non contigue, rifiuto di range non validi, controlli Ethernet/UFW e ripristino della configurazione dopo un errore. GitHub Actions li esegue su Python 3.11 e 3.13.

## Licenza

[MIT](LICENSE). La licenza riguarda il codice di questo progetto. OpenCorePkg e il software Apple restano soggetti alle rispettive licenze. Progetto indipendente, non affiliato ad Apple.
