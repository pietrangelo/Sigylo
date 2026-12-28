# Sigylo

[English](README.md) · **Italiano**

Il sigillo digitale per i tuoi segreti. Scrivi una password, scegli se deve distruggersi alla prima lettura o a una scadenza, invia il link. Il segreto viene cifrato nel tuo browser; il server conserva solo dati illeggibili e li distrugge come hai deciso.

Indirizzo di produzione: **https://sigylo.net**.

Da cosa non protegge: [limiti noti](docs/known-limits.md) (in inglese). Hai trovato una debolezza? [SECURITY.md](SECURITY.md).

## Come funziona

- **Link:** una chiave casuale di 256 bit, solo nel frammento `#` del link, che i browser non mandano mai ai server. Facoltativa una passphrase (Argon2id) da inviare per un altro canale.
- **Richiesta, post-quantistica:** chi deve ricevere crea una coppia di chiavi ibrida X25519 + ML-KEM-768 sul proprio dispositivo; chi invia sigilla con quella chiave. Nessuna chiave di lettura viaggia mai.
- **File fino a 10 MiB:** un manifest sigillato come qualsiasi segreto porta la chiave del file; il file viaggia in blocchi da 1 MiB autenticati con posizione e numero totale, e un file a lettura unica va solo a chi l'ha aperto, blocco per blocco. I blocchi stanno su Cloudflare R2 (UE) sotto nomi casuali.
- **Relay cieco:** un Cloudflare Worker in Rust custodisce buste opache: il registro sta in un Durable Object nell'UE, le buste su R2. Burn-after-reading atomico, scadenza da 5 minuti a 7 giorni, revoca da parte del mittente.
- **Account facoltativi:** login OPAQUE (la password non lascia mai il dispositivo). Account, portachiavi sigillati e sessioni stanno in un Durable Object a sé nell'UE; i login in corso e i contatori dei tentativi solo nella sua memoria. Nessun database: tutto gira su Cloudflare.

Tutto questo vale finché la pagina che ricevi è quella pubblicata. Se non vuoi dipendere dall'hosting, usa l'app installabile, che non scarica la pagina dalla rete.

![Architettura di sistema e applicativa di Sigylo](docs/architecture.svg)

## Avvio rapido

```bash
cargo test --workspace
cargo run -p architecture-guard
(cd web && npm ci && npm run build && npm test)
bash scripts/e2e.sh
```

App installabile (Tauri, desktop e predisposta per mobile): vedi [app/README.it.md](app/README.it.md).

Licenza del codice: AGPL-3.0-only (vedi [LICENSE](LICENSE) e [NOTICE](NOTICE)). L'uso del servizio su sigylo.net è regolato dai termini di servizio e dall'informativa sulla privacy, raggiungibili dal piè di pagina del sito.
