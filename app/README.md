# Sigylo app (Tauri)

**English** · [Italiano](README.it.md)

The same interface as sigylo.net and the same Rust/Wasm engine, but installed on the device: while the app runs no code comes from a server, so whoever controls the hosting cannot serve a different page to app users. Links created in the app stay `https://sigylo.net/#/…` and open in any browser; a received link is pasted into the box at the top and opened with the app's engine, in memory: its key never enters the webview's address, so the webview's history on disk never records it.

## What the page can do

- **No network:** the page's CSP allows only the app bundle (`'self'`) and Tauri's IPC. `fetch` to any address fails. The CSP does not cover a connection opened ahead of a request (`rel=preconnect`): on Linux the webview also gets a proxy that is not there, so not even that leaves. On Windows and macOS it is not closed: only a script already running in the page could use it.
- **Only two commands** (`capabilities/main.json`, declared in `build.rs`): `relay`, which accepts only relay API calls (secrets, files, requests and accounts; the session token only where needed, as `Authorization: Bearer`) and sends them only to `https://sigylo.net/api` (no redirects, no cookies, body at most 100 KiB, response at most 128 KiB; file chunks, in base64url, up to 1 MiB + 16 bytes). Each call carries a random id: when Tauri repeats a call whose reply the page lost, the app gives back the first reply instead of asking the relay to burn the secret twice. The other command is `open_page`, which opens only the terms, the privacy notice or the releases of the app in the system browser. No Tauri or plugin permission is granted to the page, and `window.__TAURI__` does not exist.
- **No navigation:** the webview never leaves the bundle (`src/navigation.rs`).
- **Saved files** go to the downloads folder, never over a file already there and never through a link; the page says whether the file was saved.
- **No updates of its own:** the code changes only by installing a new version. The app shows its version and opens the [releases](https://github.com/pietrangelo/Sigylo/releases), where fixes are announced. The Microsoft Store updates its copy by itself.

## What stays on the device

The app keeps the key that signs your answers (your sender code comes from it), the device passes of your account and the last version seen of its list. They are in the webview's storage, in clear, like the browser's: whoever can read your files can read them.

| System | Folder |
| --- | --- |
| Linux | `~/.local/share/net.sigylo.app` (only its owner can open it) |
| macOS | `~/Library/WebKit/net.sigylo.app` |
| Windows | `%LOCALAPPDATA%\net.sigylo.app` (for the Store version, inside its package, removed with it) |

Except for the Store version, uninstalling leaves the folder: delete it too before giving the computer away. "My sender code" can replace the code with a new one.

## How the app reaches the relay

The Rust shell makes the calls, not the webview: TLS by rustls, with the certificate authorities built into the app. It does not use the system's: a company proxy that opens TLS traffic will not work, and a change of authorities needs a new version. A proxy is taken only from the environment (`HTTPS_PROXY`), not from the system settings. The key exchange of this TLS is not post-quantum; the secrets inside are sealed post-quantum all the same.

## Commands

```bash
(cd web && npm ci && npm run build:app)   # app client in web/dist-app
cd app
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
cargo tauri dev                           # run the app (needs tauri-cli 2: cargo install tauri-cli --locked)
cargo tauri build                         # installers for the current system
bash ../scripts/app-smoke.sh              # the real app in a virtual display, driven via WebDriver
```

On Linux the webview libraries are needed: `libwebkit2gtk-4.1-dev build-essential file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev` (for the smoke test also `xvfb webkit2gtk-driver` and `cargo install tauri-driver --locked`).

## Release

`.github/workflows/app-release.yml` builds the installers for Linux, macOS (Apple silicon and Intel) and Windows and attaches them to a draft GitHub release, on an `app-v*` tag of a commit of `main` whose CI passed, or by hand from `main`. A tag pushed together with its commit waits for CI on that commit: the release stops if CI fails, does not start within 5 minutes, or has not passed within an hour. The builds (`cargo tauri build -- --locked`) get no write token; only the last job, which builds nothing, attaches their installers to the draft. On Linux they are `deb` and `rpm` packages: there is no AppImage, because the bundler makes it with programs it downloads without checking them. The builds are unsigned: macOS and Windows will show a warning until the certificates (Apple Developer ID, Windows code signing) are added as repository secrets.

The Windows build also gives `Sigylo_<version>.0_x64.msix` for the Microsoft Store (workflow artifact `sigylo-msix`, built by `msix/pack.ps1` from `msix/AppxManifest.xml`). It carries the identity Partner Center reserved for Sigylo and is uploaded there unsigned: the Store signs it. It is not attached to the release, since an unsigned MSIX does not install.

## Mobile

The crate is already set up for iOS and Android (`#[tauri::mobile_entry_point]`, `staticlib`/`cdylib`). Generating the native projects needs the platform toolchain: `cargo tauri android init` (Android SDK and NDK) or `cargo tauri ios init` (macOS with Xcode), then `cargo tauri android dev` / `cargo tauri ios dev`. Publishing to the stores requires the owner's developer accounts.
