//! Tauri repeats a command whose reply the page lost: the relay must not see
//! it twice, and the page must still get the reply.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use sigylo_app::repeat::Replies;

const LONG: Duration = Duration::from_secs(60);

#[tokio::test]
async fn a_repeated_call_gets_the_first_reply_and_is_not_sent() {
    let replies = Replies::keeping(LONG);
    let sent = AtomicU32::new(0);
    let send = || async { sent.fetch_add(1, Ordering::SeqCst) };
    assert_eq!(replies.once("a", send()).await, 0);
    assert_eq!(replies.once("a", send()).await, 0);
    assert_eq!(sent.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn another_call_is_sent() {
    let replies = Replies::keeping(LONG);
    assert_eq!(replies.once("a", async { 1 }).await, 1);
    assert_eq!(replies.once("b", async { 2 }).await, 2);
}

#[tokio::test]
async fn a_repeat_before_the_first_reply_waits_for_it() {
    let replies = Replies::keeping(LONG);
    let slow = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        "first"
    };
    let (first, repeat) = tokio::join!(replies.once("a", slow), replies.once("a", async { "second" }));
    assert_eq!((first, repeat), ("first", "first"));
}

#[tokio::test]
async fn a_reply_is_not_kept_for_long() {
    let replies = Replies::keeping(Duration::ZERO);
    assert_eq!(replies.once("a", async { 1 }).await, 1);
    assert_eq!(replies.once("a", async { 2 }).await, 2);
}
