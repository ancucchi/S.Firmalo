# S.Firmalo

**S.Firmalo** è un'applicazione web client-side minimalista progettata per estrarre i documenti originali contenuti nei file firmati digitalmente (`.p7m`) e marcati temporalmente (`.tsd`), verificandone automaticamente l'integrità e la validità delle firme crittografiche e delle marche temporali direttamente in locale, senza inviare alcun file o dato personale a server esterni.

---

## A cosa serve

Nel lavoro quotidiano con documenti della Pubblica Amministrazione, atti societari, fatture, contratti e PEC si ricevono spesso buste crittografiche CAdES (`.p7m`) o contenitori RFC 5544 con marca temporale (`.tsd`), talvolta annidati tra loro (ad esempio `contratto.pdf.p7m.tsd` oppure `.p7m` doppi) o racchiusi all'interno di cartelle e archivi compressi multipli.

**S.Firmalo** permette di:
- **Estrarre immediatamente il documento originale** (PDF, XML, DOC, TXT o qualsiasi altro payload incapsulato) eliminando automaticamente i suffissi di busta e gestendo correttamente eventuali omonimie secondo gli standard Windows (`nome (2).pdf` prima dell'estensione).
- **Verificare automaticamente ogni firma digitale e marca temporale**, controllando la corrispondenza dell'impronta hash sul documento estratto (`messageDigest` / `MessageImprint`), la validità matematica della firma crittografica (`RSA PKCS#1 v1.5`, `RSA-PSS`, `ECDSA`) e la validità temporale del certificato al momento della firma o marcatura.
- **Generare su richiesta un report dettagliato in formato PDF** per ogni file elaborato (`<nomefile>_report.pdf`), completo di dati del firmatario, codice fiscale/seriale, ente certificatore (CA), algoritmi utilizzati, date di validità ed esito dei controlli.
- **Elaborare in blocco cartelle e archivi compressi** (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.tgz`, `.tar.gz`), preservando l'intera struttura delle sottocartelle anche in fase di scaricamento.

---

## Come funziona

L'intero processo avviene localmente nella memoria del browser (o nella WebView locale di Windows se compilato in versione portable con Tauri):

1. **Caricamento flessibile:** Puoi selezionare singoli file `.p7m` / `.tsd`, trascinare elementi nella finestra, caricare archivi compressi (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`) oppure selezionare un'intera cartella completa di sottocartelle.
2. **Decompressione ricorsiva e cartella temporanea:** Quando viene caricato un archivio compresso (o una cartella che ne contiene), l'app richiede l'allocazione di una cartella temporanea (area isolata in memoria oppure cartella reale su dispositivo). Se all'interno di un archivio vengono trovati altri file compressi, la decompressione prosegue ricorsivamente fino al rilevamento ed elaborazione di tutti i file `.p7m` e `.tsd`, registrando ogni passaggio nel log.
3. **Analisi ASN.1 e verifica crittografica:** Ogni busta viene normalizzata (DER binario, BER a lunghezza indefinita o testo Base64/PEM) tramite `asn1js` e `pkijs`. Su connessioni sicure (`HTTPS`, `localhost`, `Tauri`) viene utilizzata l'API nativa `WebCrypto`; sulle reti intranet servite in semplice `HTTP`, entra automaticamente in funzione un motore crittografico di fallback in puro JavaScript (`@noble/hashes` + `@noble/curves` + RSA) che consente comunque la verifica completa senza blocchi.
4. **Esportazione e tracciamento:** Puoi scaricare i singoli documenti estratti, i singoli report PDF, un archivio ZIP con l'intera cartella elaborata o salvare direttamente su una directory locale del dispositivo. Attivando **"Chiedi dove salvare"** (preattivo su Tauri), è possibile scegliere la cartella di destinazione prima del salvataggio. Ogni operazione ed eventuale anomalia non bloccante vengono registrate nel **Log delle Operazioni**, esportabile in `.txt` e dotato dell'indicazione della destinazione.

---

## Sicurezza e Privacy

- **Zero upload esterni:** Lettura file, decompressione, verifica crittografica e generazione dei PDF avvengono al 100% sul dispositivo dell'utente.
- **Protezione anti Zip-Slip e limiti di sicurezza:** I percorsi relativi degli archivi vengono sanificati scartando sequenze di path traversal (`../`), percorsi assoluti e metadati di sistema (`__MACOSX`), applicando limiti su numero massimo di file, dimensione decompressa e profondità di annidamento.
- **Gestione non bloccante degli errori:** File corrotti, archivi protetti da password o firme detached senza payload vengono segnalati con avvisi dedicati senza interrompere l'elaborazione dei restanti documenti.

---


*Made by Ancucchi*