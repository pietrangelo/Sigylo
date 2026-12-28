//! When the page loses the reply to a command, Tauri sends the same command
//! again by itself. For a secret that burns when read, the first call already
//! burned it: a second one would only learn that it is gone. So the page
//! gives each call an id, and a repeated id gets the first call's reply.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::OnceCell;

/// How long a reply waits for a repeat, which comes at once if it comes.
const KEPT_FOR: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Kept<T> {
    reply: T,
    since: Instant,
}

/// The replies of the latest calls, by the id the page gave each.
#[derive(Debug)]
pub struct Replies<T> {
    kept_for: Duration,
    calls: Mutex<HashMap<String, Arc<OnceCell<Kept<T>>>>>,
}

impl<T> Default for Replies<T> {
    fn default() -> Self {
        Self::keeping(KEPT_FOR)
    }
}

impl<T> Replies<T> {
    pub fn keeping(kept_for: Duration) -> Self {
        Self { kept_for, calls: Mutex::default() }
    }
}

impl<T: Clone> Replies<T> {
    /// The reply to call `id`: from `send`, unless that id was already sent.
    /// A repeat that comes before the first reply waits for it.
    pub async fn once(&self, id: &str, send: impl Future<Output = T>) -> T {
        let call = {
            let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
            calls.retain(|_, call| call.get().is_none_or(|kept| kept.since.elapsed() < self.kept_for));
            calls.entry(id.to_string()).or_default().clone()
        };
        call.get_or_init(|| async { Kept { reply: send.await, since: Instant::now() } }).await.reply.clone()
    }
}
