# Sigylo app (Tauri)

[English](README.md) · **Italiano**

La stessa interfaccia di sigylo.net e lo stesso motore Rust/Wasm, ma installati sul dispositivo: quando l'app gira nessun codice arriva da un server, quindi chi controlla l'hosting non può servire una pagina diversa a chi usa l'app. I link creati nell'app restano `https://sigylo.net/#/…` e si aprono in qualunque browser; un link ricevuto si incolla nel riquadro in cima e si apre con il motore dell'app, in memoria: la sua chiave non entra mai nell'indirizzo della webview, quindi la cronologia della webview su disco non la registra.

## Cosa può fare la pagina

- **Niente rete:** la CSP della pagina permette solo il bundle dell'app (`'self'`) e l'IPC di Tauri. `fetch` verso qualunque indirizzo fallisce. La CSP non copre una connessione aperta prima di una richiesta (`rel=preconnect`): su Linux la webview ha anche un proxy che non esiste, quindi non esce nemmeno quella. Su Windows e macOS non è chiusa: potrebbe usarla solo uno script già in esecuzione nella pagina.
- **Due comandi soltanto** (`capabilities/main.json`, dichiarati in `build.rs`): `relay`, che accetta solo le chiamate dell'API del relay (segreti, file, richieste e account; il token di sessione solo dove serve, come `Authorization: Bearer`) e le manda solo a `https://sigylo.net/api` (niente redirect, niente cookie, corpo massimo 100 KiB, risposta massima 128 KiB; i blocchi dei file, in base64url, fino a 1 MiB + 16 byte). Ogni chiamata porta un id casuale: quando Tauri ripete una chiamata di cui la pagina ha perso la risposta, l'app restituisce la prima risposta invece di chiedere al relay di bruciare il segreto due volte. L'altro comando è `open_page`, che apre nel browser di sistema solo i termini, l'informativa o le versioni pubblicate dell'app. Nessun permesso di Tauri o dei plugin è concesso alla pagina, e `window.__TAURI__` non esiste.
- **Niente navigazione:** la webview non lascia mai il bundle (`src/navigation.rs`).
- **I file salvati** vanno nella cartella dei download, mai sopra un file già presente e mai attraverso un collegamento; la pagina dice se il file è stato salvato.
- **Nessun aggiornamento da sola:** il codice cambia solo installando una nuova versione. L'app mostra la sua versione e apre le [versioni pubblicate](https://github.com/pietrangelo/Sigylo/releases), dove si annunciano le correzioni. Il Microsoft Store aggiorna da sé la propria copia.

## Cosa resta sul dispositivo

L'app conserva la chiave che firma le tue risposte (da cui nasce il tuo codice mittente), i pass del dispositivo per il tuo account e l'ultima versione vista del suo elenco. Stanno nella memoria della webview, in chiaro, come quella del browser: chi può leggere i tuoi file può leggerli.

| Sistema | Cartella |
| --- | --- |
| Linux | `~/.local/share/net.sigylo.app` (la apre solo il suo proprietario) |
| macOS | `~/Library/WebKit/net.sigylo.app` |
| Windows | `%LOCALAPPDATA%\net.sigylo.app` (nella versione dello Store sta dentro il pacchetto e si elimina con lui) |

Tranne che nella versione dello Store, disinstallare lascia la cartella: elimina anche quella prima di cedere il computer. «Il mio codice mittente» permette di sostituire il codice con uno nuovo.

## Come l'app raggiunge il relay

Le chiamate le fa il guscio Rust, non la webview: TLS con rustls e con le autorità di certificazione incluse nell'app. Non usa quelle del sistema: un proxy aziendale che apre il traffico TLS non funziona, e un cambio di autorità richiede una nuova versione. Un proxy si prende solo dall'ambiente (`HTTPS_PROXY`), non dalle impostazioni di sistema. Lo scambio di chiavi di questo TLS non è post-quantum; i segreti al suo interno sono comunque sigillati in modo post-quantum.

## Comandi

```bash
(cd web && npm ci && npm run build:app)   # client per l'app in web/dist-app
cd app
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo tauri dev                           # avvia l'app (serve tauri-cli 2: cargo install tauri-cli --locked)
cargo tauri build                         # installer per il sistema corrente
bash ../scripts/app-smoke.sh              # l'app vera in un display virtuale, guidata via WebDriver
```

Su Linux servono le librerie della webview: `libwebkit2gtk-4.1-dev build-essential file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev` (per lo smoke test anche `xvfb webkit2gtk-driver` e `cargo install tauri-driver --locked`).

## Rilascio

`.github/workflows/app-release.yml` costruisce gli installer per Linux, macOS (Apple silicon e Intel) e Windows e li allega a una release GitHub in bozza, per un tag `app-v*` su un commit di `main` la cui CI è passata, o a mano da `main`. Un tag inviato insieme al suo commit aspetta la CI su quel commit: il rilascio si ferma se la CI fallisce, se non parte entro 5 minuti o se non è passata entro un'ora. Le build (`cargo tauri build -- --locked`) non ricevono un token di scrittura; solo l'ultimo job, che non costruisce nulla, allega i loro installer alla bozza. Per Linux sono pacchetti `deb` e `rpm`: non c'è l'AppImage, perché per crearla lo strumento di Tauri scarica programmi senza controllarli. Le build non sono firmate: macOS e Windows mostreranno un avviso finché non si aggiungono i certificati (Apple Developer ID, firma del codice per Windows) come segreti del repository.

La build Windows produce anche `Sigylo_<versione>.0_x64.msix` per il Microsoft Store (artefatto del workflow `sigylo-msix`, creato da `msix/pack.ps1` a partire da `msix/AppxManifest.xml`). Porta l'identità che Partner Center ha riservato a Sigylo e si carica lì senza firma: la firma la mette lo Store. Non è allegato alla release, perché un MSIX non firmato non si installa.

## Mobile

Il crate è già pronto per iOS e Android (`#[tauri::mobile_entry_point]`, `staticlib`/`cdylib`). Per generare i progetti nativi serve la toolchain della piattaforma: `cargo tauri android init` (Android SDK e NDK) oppure `cargo tauri ios init` (macOS con Xcode), poi `cargo tauri android dev` / `cargo tauri ios dev`. La pubblicazione negli store richiede gli account sviluppatore del titolare.
