//! Model-based tests: replays the ITF traces of
//! `specs/pq_request_handshake.qnt` (written by `specs/gen_traces.sh`) step
//! by step against the real stack: `Custodian` -> `RemoteVault` -> the wire
//! -> `LedgerVault` -> `Ledger`, over the in-memory ports of `mbt`.
//!
//! The relay's side of every action runs on the real code: posting and
//! fetching the request, the answer (precheck, reservation, the envelope's
//! PUT, the atomic hand-off, the discard of a refused envelope), the chunk
//! uploads into the inbox, the recipient's open, the cron. The clients'
//! decisions (`resume`, `receive`) are the model's alone; what the relay
//! answered each call must be what the model says it answered. After every
//! step the request record, the answer in the inbox, both garbage indexes,
//! the bucket and the PUTs in flight must equal the model's.

mod mbt;

use core::cell::{Cell, RefCell};
use core::pin::Pin;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use custody::{
    Answer, ChunkCount, ChunkIndex, Custodian, CustodyError, Lifetime, MAX_CHUNK_LEN, MIN_CHUNK_LEN, MIN_PAYLOAD_LEN,
    ObjectName, RecipientKeyBlob, RequestReceipt, Retention, SealedChunk, SealedPayload, UnixTime,
};
use mbt::*;
use serde_json::Value;
use vault::core::keys;
use vault::{DepositRecord, GarbageEntry, KeyValue, RemoteVault, RequestRecord};

/// The model's second 0.
const BASE: i64 = 1_800_000_000;

type Relay<'w> = Custodian<RemoteVault<&'w DoLink<'w>>, &'w Bucket, Digest, &'w Ids>;

#[derive(Debug)]
enum Outcome {
    Posted(Result<RequestReceipt, CustodyError>),
    Fetched(Result<custody::PostedRequest, CustodyError>),
    Answered(Result<custody::Receipt, CustodyError>),
    Unit(Result<(), CustodyError>),
    Opened(Result<custody::Opened, CustodyError>),
    Collected(Result<usize, CustodyError>),
}

type Fut<'r> = Pin<Box<dyn core::future::Future<Output = Outcome> + 'r>>;

fn retention_of(name: &str) -> Retention {
    if name == "burn" { Retention::BurnAfterReading } else { Retention::UntilExpiry }
}

/// The envelope answerer `a` sends on its `n`-th try, tagged so the
/// recipient's open can tell whose answer it got.
fn envelope(a: &str, n: i64) -> SealedPayload {
    let mut bytes = vec![0xE0; MIN_PAYLOAD_LEN];
    bytes[0] = a.as_bytes()[1];
    bytes[1] = n as u8;
    SealedPayload::new(bytes).unwrap()
}

/// Chunk `index` of `chunks` uploaded under object `obj`: full but for the last.
fn chunk_bytes(chunks: i64, index: i64, obj: i64) -> Vec<u8> {
    let len = if index + 1 == chunks { MIN_CHUNK_LEN } else { MAX_CHUNK_LEN };
    let mut bytes = vec![0xC0; len];
    bytes[0] = obj as u8;
    bytes[1] = index as u8;
    bytes
}

fn sender<'t>(s: &State<'t>, a: &str) -> &'t Value {
    map_get(s.var("snd"), &Value::String(a.to_string()))
}

fn call<'t>(s: &State<'t>, a: &str) -> &'t Value {
    map_get(s.var("calls"), &Value::String(a.to_string()))
}

fn stage<'t>(s: &State<'t>, a: &str) -> &'t str {
    str_of(&call(s, a)["stage"])
}

struct Harness<'r> {
    world: &'r World,
    relay: &'r Relay<'r>,
    link: &'r DoLink<'r>,
    futures: HashMap<String, Fut<'r>>,
    chunks: i64,
    receipt: Option<RequestReceipt>,
    /// What the relay answered each answerer's last call.
    replies: HashMap<String, Result<(), CustodyError>>,
}

impl<'r> Harness<'r> {
    fn start(&mut self, key: &str, future: Fut<'r>) -> Option<Outcome> {
        assert!(!self.futures.contains_key(key), "{key} is already running");
        self.futures.insert(key.to_string(), future);
        self.poll(key)
    }

    fn poll(&mut self, key: &str) -> Option<Outcome> {
        *self.world.bucket.actor.borrow_mut() = key.to_string();
        let future = self.futures.get_mut(key).unwrap_or_else(|| panic!("{key} is not running"));
        match future.as_mut().poll(&mut core::task::Context::from_waker(core::task::Waker::noop())) {
            core::task::Poll::Ready(out) => {
                self.futures.remove(key);
                Some(out)
            }
            core::task::Poll::Pending => None,
        }
    }

    fn finish(&mut self, key: &str) -> Outcome {
        self.poll(key).unwrap_or_else(|| panic!("{key} is still waiting"))
    }

    fn receipt(&self) -> RequestReceipt {
        self.receipt.expect("the request was posted")
    }

    /// An answerer's call ended: keep what the relay said, as the model
    /// will judge it.
    fn replied(&mut self, a: &str, out: Outcome) {
        let result = match out {
            Outcome::Answered(r) => {
                r.map(|receipt| assert_eq!(receipt.id, self.receipt().inbox, "the receipt names the inbox"))
            }
            Outcome::Unit(r) => r,
            other => panic!("{a}: {other:?}"),
        };
        self.replies.insert(a.to_string(), result);
    }

    /// The relay's reply must be the one the model's call holds.
    fn check_reply(&self, after: &State<'_>, a: &str) {
        let want = str_of(&call(after, a)["result"]);
        let got = self.replies.get(a).unwrap_or_else(|| panic!("{a} has no reply"));
        let same = match want {
            "ok" => got.is_ok(),
            "notFound" => matches!(got, Err(CustodyError::NotFound)),
            _ => matches!(got, Err(e) if *e != CustodyError::NotFound),
        };
        assert!(same, "{a}: the relay answered {got:?}, the model {want}");
    }

    fn step(&mut self, before: &State<'_>, after: &State<'_>) {
        let relay = self.relay;
        match after.action() {
            "post" => {
                let life = Lifetime::from_seconds(before.int("reqLifetime") as u32).unwrap();
                let key = RecipientKeyBlob::new(vec![0x4B; RecipientKeyBlob::LEN]).unwrap();
                match self.start("post", Box::pin(async move { Outcome::Posted(relay.post_request(key, life).await) }))
                {
                    Some(Outcome::Posted(Ok(receipt))) => self.receipt = Some(receipt),
                    other => panic!("posting never waits on R2: {other:?}"),
                }
            }
            "fetch" => {
                let a = str_of(after.pick("a"));
                let id = self.receipt().id;
                let out =
                    self.start("fetch", Box::pin(async move { Outcome::Fetched(relay.fetch_request(&id).await) }));
                let gone = str_of(&sender(after, a)["pc"]) == "gone";
                match out {
                    Some(Outcome::Fetched(Ok(_))) if !gone => {}
                    Some(Outcome::Fetched(Err(CustodyError::NotFound))) if gone => {}
                    other => panic!("{a}'s fetch disagrees with the model: {other:?}"),
                }
            }
            "startAnswer" => {
                let a = str_of(after.pick("a"));
                let s = sender(before, a);
                let answer = Answer {
                    payload: envelope(a, int(&s["sends"]) + 1),
                    retention: retention_of(str_of(&s["retention"])),
                    lifetime: Lifetime::from_seconds(int(&s["lifetime"]) as u32).unwrap(),
                    chunks: (self.chunks > 0).then(|| ChunkCount::new(self.chunks as u16).unwrap()),
                };
                let id = self.receipt().id;
                let future: Fut<'r> =
                    Box::pin(async move { Outcome::Answered(relay.answer_request(id, answer).await) });
                let key = format!("call:{a}");
                match (self.start(&key, future), stage(after, a)) {
                    (None, "putting") => {}
                    (Some(out), "replied") => {
                        self.replied(a, out);
                        self.check_reply(after, a);
                    }
                    (out, stage) => panic!("{a}'s answer: the relay {out:?}, the model {stage}"),
                }
            }
            "land" => {
                let o = int(after.pick("o"));
                let outcome = str_of(after.pick("outcome"));
                self.world.bucket.apply_put(object_name(o as u32), outcome);
                for a in ["s1", "s2"] {
                    let c = call(before, a);
                    if str_of(&c["stage"]) == "putting" && int(&c["obj"]) == o && outcome != "ok" {
                        let out = self.finish(&format!("call:{a}"));
                        self.replied(a, out);
                        self.check_reply(after, a);
                    }
                }
            }
            "fileAnswer" | "recordChunk" => {
                let a = str_of(after.pick("a"));
                let key = format!("call:{a}");
                match stage(after, a) {
                    "replied" => {
                        let out = self.finish(&key);
                        self.replied(a, out);
                        self.check_reply(after, a);
                    }
                    "discard" => assert!(self.poll(&key).is_none(), "{a}'s refused object is deleted first"),
                    other => panic!("{a}: {other}"),
                }
            }
            "discardDelete" => {
                let a = str_of(after.pick("a"));
                let outcome = str_of(after.pick("outcome"));
                let key = format!("call:{a}");
                self.world.bucket.apply_delete(&key, outcome, &Default::default());
                // A deleted object is forgotten by the next step of the model.
                if outcome != "ok" {
                    let out = self.finish(&key);
                    self.replied(a, out);
                    self.check_reply(after, a);
                }
            }
            "discardForget" => {
                let a = str_of(after.pick("a"));
                let out = self.finish(&format!("call:{a}"));
                self.replied(a, out);
                self.check_reply(after, a);
            }
            "pushChunk" => {
                let a = str_of(after.pick("a"));
                let c = call(after, a);
                let i = int(&c["idx"]);
                let o = before.int("nextObj");
                let inbox = self.receipt().inbox;
                let (index, bytes) = (ChunkIndex::new(i as u16).unwrap(), chunk_bytes(self.chunks, i, o));
                let future: Fut<'r> = Box::pin(async move {
                    Outcome::Unit(relay.put_chunk(&inbox, index, SealedChunk::new(bytes).unwrap()).await)
                });
                match (self.start(&format!("call:{a}"), future), str_of(&c["stage"])) {
                    (None, "putting") => {}
                    (Some(out), "replied") => {
                        self.replied(a, out);
                        self.check_reply(after, a);
                    }
                    (out, stage) => panic!("{a}'s chunk {i}: the relay {out:?}, the model {stage}"),
                }
            }
            "resume" | "receive" => {}
            "open" => {
                let inbox = self.receipt().inbox;
                assert!(
                    self.start("open", Box::pin(async move { Outcome::Opened(relay.open(&inbox).await) })).is_none()
                );
                self.world.bucket.apply_get("open", "ok");
                let opened = match self.finish("open") {
                    Outcome::Opened(Ok(opened)) => opened,
                    other => panic!("the recipient's open: {other:?}"),
                };
                // The envelope is the one the model filed, from whom it says.
                let by = str_of(&before.var("dep")["by"]);
                let payload = int(&before.var("dep")["payload"]);
                let stored = self.world.bucket.objects.borrow().get(&object_name(payload as u32)).cloned();
                assert_eq!(Some(opened.payload.as_bytes().to_vec()), stored, "the payload filed");
                assert_eq!(opened.payload.as_bytes()[0], by.as_bytes()[1], "answered by {by}");
                // Its deletion after the reply is left to the cron, as in the model.
                self.link.settles.borrow_mut().clear();
            }
            "purge" => {
                let out = self
                    .start("purge", Box::pin(async move { Outcome::Unit(relay.purge_expired().await.map(|_| ())) }));
                assert!(matches!(out, Some(Outcome::Unit(Ok(())))), "purging never waits on R2");
            }
            "listGarbage" => {
                let future: Fut<'r> =
                    Box::pin(async move { Outcome::Collected(relay.collect_garbage(|| false).await) });
                let out = self.start("cron", future);
                match str_of(&after.var("cron")["pc"]) {
                    "listed" => {
                        assert!(out.is_none(), "the cron deletes the listed batch");
                        assert_eq!(self.world.bucket.parked_delete("cron"), names(&after.var("cron")["objs"]));
                    }
                    _ => assert!(matches!(out, Some(Outcome::Collected(Ok(0)))), "nothing was due"),
                }
            }
            "gcDelete" => {
                let outcome = str_of(after.pick("outcome"));
                self.world.bucket.apply_delete("cron", outcome, &Default::default());
                if outcome != "ok" {
                    assert!(matches!(self.finish("cron"), Outcome::Collected(Err(_))), "the cron run stops");
                }
            }
            "gcForget" => assert!(matches!(self.finish("cron"), Outcome::Collected(Ok(n)) if n > 0)),
            "tick" => {
                let d = int(after.pick("d"));
                self.world.clock.0.set(self.world.clock.0.get() + d);
            }
            "evict" => {
                let keys: Vec<String> =
                    self.futures.keys().filter(|k| k.starts_with("call:") || *k == "cron").cloned().collect();
                for key in keys {
                    self.futures.remove(&key);
                    self.world.bucket.forget_calls_of(&key);
                    if let Some(a) = key.strip_prefix("call:") {
                        self.replies.insert(a.to_string(), Err(CustodyError::VaultUnavailable));
                    }
                }
            }
            other => panic!("unknown action {other}"),
        }
        // Deletions after a reply (LedgerVault::settle) are left to the cron.
        self.link.settles.borrow_mut().clear();
    }

    /// The Rust state must be the model's.
    fn check(&self, s: &State<'_>, step: usize) {
        let at = |what: &str| format!("step {step} ({}): {what}", s.action());
        let seconds = |t: UnixTime| t.0 - BASE;
        let kv = &self.world.kv;

        // The request record.
        let req = s.var("req");
        let record = self.receipt.and_then(|r| kv.get(&keys::request(&r.id)).unwrap());
        let record = record.map(|bytes| RequestRecord::decode(&bytes).expect("a request record that decodes"));
        assert_eq!(record.is_some(), req["present"] == true, "{}", at("the request is there"));
        if let Some(record) = record {
            assert_eq!(seconds(record.expires_at), int(&req["expiresAt"]), "{}", at("request expiry"));
            assert_eq!(record.inbox, self.receipt().inbox, "{}", at("the inbox"));
        }

        // The answer in the inbox.
        let dep = s.var("dep");
        let record = self.receipt.and_then(|r| kv.get(&keys::deposit(&r.inbox)).unwrap());
        let record = record.map(|bytes| DepositRecord::decode(&bytes).expect("a record that decodes"));
        assert_eq!(record.is_some(), dep["present"] == true, "{}", at("the answer is there"));
        if let Some(record) = record {
            assert_eq!(record.retention, retention_of(str_of(&dep["retention"])), "{}", at("retention"));
            assert_eq!(seconds(record.expires_at), int(&dep["expiresAt"]), "{}", at("expiry"));
            assert_eq!(record.payload.object, object_name(int(&dep["payload"]) as u32), "{}", at("payload"));
            assert_eq!(record.completes_at.map_or(-1, seconds), int(&dep["completesAt"]), "{}", at("completesAt"));
            assert_eq!(record.claim.is_some(), dep["claim"] == true, "{}", at("claim"));
            let slots: Vec<i64> =
                record.chunks.unwrap_or_default().iter().map(|s| s.map_or(0, |s| model_obj(&s.object))).collect();
            let model: Vec<i64> = int_map(&dep["slots"]).values().copied().collect();
            assert_eq!(slots, model, "{}", at("slots"));
        }

        // The garbage, both indexes.
        let model_garbage: BTreeMap<i64, i64> =
            int_map(s.var("garbage")).into_iter().filter(|(_, d)| *d >= 0).collect();
        let entries: BTreeMap<i64, i64> = kv
            .range("o", "p", usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(key, value)| {
                let name = ObjectName::from_slice(&hex(&key[1..])).unwrap();
                (model_obj(&name), seconds(GarbageEntry::decode(&value).unwrap().due))
            })
            .collect();
        assert_eq!(entries, model_garbage, "{}", at("garbage entries"));
        let index: BTreeMap<i64, i64> = kv
            .range(keys::GARBAGE, "h", usize::MAX)
            .unwrap()
            .into_iter()
            .map(|(key, _)| {
                let (due, name) = keys::parse_garbage(&key).unwrap();
                (model_obj(&name), seconds(due))
            })
            .collect();
        assert_eq!(index, model_garbage, "{}", at("garbage index"));

        // R2 and the PUTs in flight.
        let stored: BTreeSet<i64> = self.world.bucket.objects.borrow().keys().map(model_obj).collect();
        let model_stored: BTreeSet<i64> =
            int_map(s.var("objects")).into_iter().filter(|(_, t)| *t >= 0).map(|(o, _)| o).collect();
        assert_eq!(stored, model_stored, "{}", at("objects in R2"));
        let putting: BTreeSet<i64> = self.world.bucket.puts_in_flight().iter().map(model_obj).collect();
        let model_putting: BTreeSet<i64> =
            int_map(s.var("puts")).into_iter().filter(|(_, t)| *t >= 0).map(|(o, _)| o).collect();
        assert_eq!(putting, model_putting, "{}", at("PUTs in flight"));
        assert_eq!(seconds(UnixTime(self.world.clock.0.get())), s.int("now"), "{}", at("clock"));
    }
}

fn replay(path: &Path) -> usize {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let trace: Value = serde_json::from_str(&text).expect("ITF JSON");
    let states: Vec<State<'_>> = trace["states"].as_array().expect("states").iter().map(State::new).collect();
    let chunks = entries(states[0].var("recorded")).len() as i64;

    let world = World {
        kv: MemKv::default(),
        bucket: Bucket::default(),
        clock: ManualClock(Cell::new(BASE)),
        ids: Ids::default(),
    };
    let link = DoLink { world: &world, settles: RefCell::new(Vec::new()) };
    let relay: Relay<'_> = Custodian::new(RemoteVault::new(&link), &world.bucket, Digest, &world.ids);
    let mut harness = Harness {
        world: &world,
        relay: &relay,
        link: &link,
        futures: HashMap::new(),
        chunks,
        receipt: None,
        replies: HashMap::new(),
    };

    harness.check(&states[0], 0);
    for (n, pair) in states.windows(2).enumerate() {
        harness.step(&pair[0], &pair[1]);
        harness.check(&pair[1], n + 1);
    }
    states.len() - 1
}

#[test]
fn every_trace_of_the_request_model_replays_on_the_real_vault() {
    // MBT_TRACE=<path> replays one trace, to debug it.
    let traces = traces("pq_request_handshake");
    if std::env::var_os("MBT_TRACE").is_none() {
        assert!(!traces.is_empty(), "no trace: run specs/gen_traces.sh");
    }
    for path in traces {
        let steps = replay(&path);
        println!("{}: {steps} steps replayed", path.display());
    }
}
