//! # Sigylo app
//!
//! A Tauri shell around the web client. The page and its Rust/Wasm sealing
//! engine are built into the app (`web/dist-app`), so no code is fetched
//! from a server when the app runs: what was installed is what seals. The
//! page cannot reach the network; it can only call the two commands below,
//! and the webview cannot navigate away from the bundle. An opened file is
//! saved to the downloads folder.

pub mod downloads;
pub mod navigation;
pub mod pages;
pub mod relay;
pub mod repeat;
#[cfg(target_os = "linux")]
pub mod storage;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};

use tauri::{AppHandle, Manager, State, Url, Webview, WebviewUrl, WebviewWindowBuilder, webview::DownloadEvent};
use tauri_plugin_opener::OpenerExt;

use relay::{Call, Failure, Relay, Reply};
use repeat::Replies;

/// Forward one call of the relay API to sigylo.net.
#[tauri::command]
async fn relay(
    relay: State<'_, Relay>,
    replies: State<'_, Replies<Result<Reply, Failure>>>,
    id: String,
    method: String,
    path: String,
    body: Option<String>,
    session: Option<String>,
) -> Result<Reply, String> {
    let call = Call::new(&method, &path, body, session).map_err(|e| format!("{e:?}"))?;
    if !relay::is_id(&id) {
        return Err("MalformedId".into());
    }
    replies.once(&id, relay.send(&call)).await.map_err(|e| format!("{e:?}"))
}

/// Open one of the app's few pages on the web in the system browser.
#[tauri::command]
fn open_page(app: AppHandle, page: String) -> Result<(), String> {
    let url = pages::page_url(&page).ok_or("UnknownPage")?;
    app.opener().open_url(url, None::<&str>).map_err(|_| "Unavailable".to_string())
}

/// The files being saved, by the address of their blob.
#[derive(Default)]
struct Saving(Mutex<HashMap<Url, PathBuf>>);

/// Tell the page whether the file it asked to save is there.
fn tell_saved(webview: &Webview, saved: bool) {
    // A page that is closing has nobody left to tell.
    let _ = webview.eval(format!("dispatchEvent(new CustomEvent('sigylo:saved', {{ detail: {saved} }}))"));
}

/// Save only what the page made, in the downloads folder, over nothing.
fn on_download(webview: Webview, event: DownloadEvent<'_>) -> bool {
    let saving = webview.state::<Saving>();
    let mut saving = saving.0.lock().unwrap_or_else(PoisonError::into_inner);
    match event {
        DownloadEvent::Requested { url, destination } => {
            if !navigation::is_app_download(&url) {
                return false;
            }
            let paths = webview.path();
            let folder = downloads::folder(paths.download_dir().ok(), paths.home_dir().ok())
                .filter(|folder| std::fs::create_dir_all(folder).is_ok());
            let (Some(folder), Some(name)) = (folder, destination.file_name()) else {
                tell_saved(&webview, false);
                return false;
            };
            *destination = downloads::free_path(&folder.join(name));
            saving.insert(url, destination.clone());
        }
        DownloadEvent::Finished { url, success, .. } => {
            // On Linux the library reports every save after a failed one as
            // failed: there, whether the file exists is the answer.
            let path = saving.remove(&url);
            let saved = if cfg!(target_os = "linux") { path.is_some_and(|path| path.is_file()) } else { success };
            tell_saved(&webview, saved);
        }
        _ => {}
    }
    true
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(Relay::production())
        .manage(Replies::<Result<Reply, Failure>>::default())
        .manage(Saving::default())
        .invoke_handler(tauri::generate_handler![relay, open_page])
        .setup(|app| {
            #[cfg(target_os = "linux")]
            storage::make_private(&app.path().app_local_data_dir()?)?;
            let builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .on_navigation(navigation::allows)
                .on_download(on_download);
            // The page's policy does not cover a connection opened ahead of a
            // request (`rel=preconnect`): this webview's only way out is a
            // proxy that is not there. The relay command does not use it.
            #[cfg(target_os = "linux")]
            let builder = builder.proxy_url(Url::parse("http://127.0.0.1:9")?);
            #[cfg(desktop)]
            let builder = builder.title("Sigylo").inner_size(720.0, 880.0).min_inner_size(360.0, 560.0);
            builder.build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Sigylo could not start");
}
