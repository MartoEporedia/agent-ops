# Agent Ops Brief · guida per il pilota

Per agenzie che gestiscono siti su Linux e Docker. Un operatore prepara un riepilogo per cliente, discute le priorità e fissa una verifica successiva. Il pacchetto funziona senza account, database, telemetria o servizi esterni.

## Prima prova

Apri agent-ops-brief.html in un browser moderno con JavaScript. La prima schermata mostra un caso simulato. Prova **Esporta HTML** per il report statico o **Stampa / PDF** in formato A4 senza intestazioni del browser. Se il browser aziendale blocca i file locali, usa un ambiente di distribuzione interno autorizzato.

Per ricostruire il file dai sorgenti esegui `make brief` dalla radice con Node.js 22+ e make. Il risultato è in build/. Per aggiornare anche il contatore di copertura, compila il componente Go del repository e segui le procedure di rilascio, firma e installazione di agent-ops. Il pacchetto del pilota non installa software sul server.

## Procedura per ogni cliente

1. Conferma autorizzazione scritta, server, pagina HTTPS, responsabile e modalità di consegna. Usa un ambiente di lavoro separato per cliente. Premi **Nuovo cliente**.
2. Inserisci il nome da stampare. Importa una copia autorizzata di history.jsonl dalla directory dei report di agent-ops (normalmente /var/lib/ops/reports). Puoi usare anche una riga di `ops scan-summary`. Massimo 400 righe e 8 MiB. Il file originale può includere nomi interni e rimane riservato.
3. Per una pagina HTML HTTPS usa un file JSON con le intestazioni della risposta finale già osservata, senza cookie o identificativi. Sostituisci i dati di esempio con quelli reali. Usa la data UTC della rilevazione. Includi tutte e quattro le intestazioni se presenti. Ometti quelle assenti.

```json
{
  "site": "negozio.example",
  "observed": "2026-01-15T10:00:00Z",
  "headers": {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff"
  }
}
```

4. Confronta gli aggregati con il report tecnico `ops html`. Verifica manualmente che entrambi i file appartengano al cliente. Il formato non attesta la provenienza. Inserisci referente, scadenza e intervento concordato. Questi campi compaiono nel report, quindi evita dati sensibili.
5. Consegna solo il PDF o l’HTML statico tramite il canale concordato. Il documento contiene nome, dominio, note, date e metriche. Verifica prima di inviarlo. Conserva evidenze e report secondo gli accordi e chiudi la pagina dopo ogni cliente.
6. Alla scadenza importa nuove evidenze e confronta solo rilevazioni con lo stesso perimetro. Registra le eccezioni ancora aperte.

## Interpretazione

Le barre mostrano fino a 30 scansioni in ordine temporale. Per orari identici prevale l’ultima riga. I conteggi seguono le regole del report tecnico, compresi raggruppamenti ed esclusioni. KEV ha priorità anche con copertura parziale. Un controllo riuscito può rappresentare anche l’elenco di un registro. Il numero di controlli non misura la percentuale di sistemi coperti.

I dati server oltre 48 ore, i dati web oltre 7 giorni, le scansioni fallite e lo storico precedente al campo checked generano avvisi. Sono soglie operative del pilota. Verifica anche l’aggiornamento dei database Trivy e KEV sul server. L’app non controlla il contenuto originale delle scansioni.

La verifica web considera durata HSTS positiva, presenza CSP, nosniff e una lista limitata di politiche Referrer-Policy. Non valuta efficacia della CSP, certificati, autenticazione, percorsi diversi o logica applicativa. Non effettua richieste al sito. Le conclusioni richiedono revisione tecnica.
